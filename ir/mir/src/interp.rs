//! `#![no_std]` reference MIR interpreter with provenance-tracked memory, true tail-call frame
//! reuse, unwinding, SIMD, atomics, variadics, and host external-call hooks.

use crate::alloc_prelude::*;
use crate::const_eval::{
    EvalOutcome, eval_binary, eval_cast, eval_cmp, eval_pure_intrinsic, eval_unary,
};
use crate::error::{Error, Result};
use crate::inst::{
    AtomicRmwOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic, Terminator,
};
use crate::interp_mem::{
    AllocId, DEFAULT_MAX_AGGREGATE_ELEMENTS, DEFAULT_MAX_MEMORY_BYTES, InterpMemory, InterpValue,
    PointerVal, SharedVaArgs, TrackedValue,
};
use crate::layout::{DataLayout, Endian};
use crate::model::{BlockId, FuncId, MirModule, ValueId};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use alloc::sync::Arc;
use core::ops::{Index, IndexMut};
use stratum_utils::HashMap;

/// Configuration for [`MirInterpreter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterpConfig {
    /// Target ABI layout used for sizing, alignment, endianness, and field offsets.
    pub layout: DataLayout,
    /// Maximum number of instruction/terminator execution steps before trapping with fuel exhaustion.
    pub max_steps: u64,
    /// Maximum call stack depth (tail calls via `return_call` reuse the current frame and do not
    /// increase call depth).
    pub max_call_depth: usize,
    /// If `true`, reading uninitialized scalar memory bytes traps immediately instead of yielding
    /// deterministic zero bytes.
    pub trap_on_uninit_read: bool,
    /// Maximum total live byte memory that may be allocated on the host across globals, stack
    /// slots, `alloca`s, and materialized raw aggregate values before trapping.
    pub max_memory_bytes: usize,
    /// Maximum total number of aggregate elements materialized in a single value (arrays,
    /// vectors, structs) before trapping.
    pub max_aggregate_elements: usize,
}

/// Default maximum execution steps enforced by [`InterpConfig::default`].
pub(crate) const DEFAULT_MAX_STEPS: u64 = 1_000_000;

/// Default maximum call stack depth enforced by [`InterpConfig::default`].
pub(crate) const DEFAULT_MAX_CALL_DEPTH: usize = 256;

impl Default for InterpConfig {
    fn default() -> Self {
        Self {
            layout: DataLayout::lp64(),
            max_steps: DEFAULT_MAX_STEPS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            trap_on_uninit_read: false,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_aggregate_elements: DEFAULT_MAX_AGGREGATE_ELEMENTS,
        }
    }
}

/// Result returned by a completed MIR interpreter invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpResult {
    /// Return value of the entry function (`InterpValue::Void` for `void` functions).
    pub value: InterpValue,
    /// Total number of instruction and terminator steps executed.
    pub steps: u64,
}

/// Host callback trait for resolving calls to external (declaration-only) MIR functions.
pub trait ExternCallHandler {
    /// Invokes external function `name` with evaluated `args` and mutable access to `mem`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if the external function fails or is unknown.
    fn call(
        &mut self,
        module: &MirModule,
        name: &str,
        args: &[InterpValue],
        mem: &mut InterpMemory,
    ) -> Result<InterpValue>;
}

/// Default [`ExternCallHandler`] that rejects all unresolved external function calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopExternHandler;

impl ExternCallHandler for NoopExternHandler {
    fn call(
        &mut self,
        _module: &MirModule,
        name: &str,
        _args: &[InterpValue],
        _mem: &mut InterpMemory,
    ) -> Result<InterpValue> {
        Err(Error::Interp(format!(
            "call to unresolved external function `{name}`"
        )))
    }
}

#[derive(Debug, Clone)]
enum ReturnSite {
    Root,
    Call(Option<ValueId>),
    Invoke {
        normal: BlockTarget,
        unwind: BlockTarget,
        has_ret: bool,
    },
}

#[derive(Debug, Clone)]
struct Frame {
    id: u64,
    fid: FuncId,
    block: BlockId,
    inst_idx: usize,
    values: Vec<Option<TrackedValue>>,
    slots: Vec<AllocId>,
    dynamic_allocs: Vec<AllocId>,
    va_lists: Vec<u64>,
    stack_tokens: Vec<(usize, u64)>,
    variadic_args: Arc<SharedVaArgs>,
    return_site: ReturnSite,
}

#[derive(Debug)]
struct InterpState<H: ExternCallHandler> {
    config: InterpConfig,
    mem: InterpMemory,
    handler: H,
    frames: Vec<Frame>,
    next_frame_id: u64,
    next_stack_token: u64,
    stack_tokens: HashMap<u64, (u64, usize)>,
    steps: u64,
}

/// Stateful `#![no_std]` reference interpreter for [`MirModule`].
#[derive(Debug)]
pub struct MirInterpreter<'m, H: ExternCallHandler = NoopExternHandler> {
    module: &'m MirModule,
    state: InterpState<H>,
}

impl<'m> MirInterpreter<'m, NoopExternHandler> {
    /// Creates a new interpreter for `module` using [`NoopExternHandler`].
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if module global initialization fails.
    pub fn new(module: &'m MirModule, config: InterpConfig) -> Result<Self> {
        Self::with_handler(module, config, NoopExternHandler)
    }
}

impl<'m, H: ExternCallHandler> MirInterpreter<'m, H> {
    /// Creates a new interpreter for `module` with a custom [`ExternCallHandler`].
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if module global initialization fails.
    pub fn with_handler(module: &'m MirModule, config: InterpConfig, handler: H) -> Result<Self> {
        if !config.layout.is_valid() {
            return Err(Error::Interp("invalid interpreter DataLayout".to_string()));
        }
        validate_module_bounds(module)?;
        let mut mem = InterpMemory::with_limits(
            config.layout,
            config.trap_on_uninit_read,
            config.max_memory_bytes,
            config.max_aggregate_elements,
        );
        mem.init_module(module)?;
        Ok(Self {
            module,
            state: InterpState {
                config,
                mem,
                handler,
                frames: Vec::new(),
                next_frame_id: 1,
                next_stack_token: 0,
                stack_tokens: HashMap::default(),
                steps: 0,
            },
        })
    }

    /// Returns a shared reference to interpreter memory (useful for inspecting globals after a run).
    #[must_use]
    pub const fn memory(&self) -> &InterpMemory {
        &self.state.mem
    }

    /// Returns a mutable reference to interpreter memory.
    pub const fn memory_mut(&mut self) -> &mut InterpMemory {
        &mut self.state.mem
    }

    /// Returns a shared reference to the host external-call handler.
    #[must_use]
    pub const fn handler(&self) -> &H {
        &self.state.handler
    }

    /// Binds an external (declaration-only) module global named `name` to `val` so subsequent
    /// accesses resolve to the host-supplied value instead of trapping.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if no global named `name` exists or `val` has an incompatible type.
    pub fn bind_global(&mut self, name: &str, val: &InterpValue) -> Result<()> {
        let gid = self
            .module
            .globals()
            .find_map(|(gid, g)| (self.module.resolve(g.name).ok() == Some(name)).then_some(gid))
            .ok_or_else(|| Error::Interp(format!("global `{name}` not found")))?;
        self.state.mem.bind_global(self.module, gid, val)
    }

    /// Invokes a function in the module by name with `args`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if no function named `name` exists or execution traps.
    pub fn call_by_name(&mut self, name: &str, args: &[InterpValue]) -> Result<InterpResult> {
        let fid = self
            .module
            .find_func(name)
            .ok_or_else(|| Error::Interp(format!("entry function `{name}` not found")))?;
        self.call(fid, args)
    }

    /// Invokes function `fid` with `args` and executes until it returns or traps.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on traps, memory violations, fuel exhaustion, stack overflow, or
    /// uncaught exceptions.
    pub fn call(&mut self, fid: FuncId, args: &[InterpValue]) -> Result<InterpResult> {
        self.state.cleanup_all_frames();
        self.state.steps = 0;
        let func = self.module.get_func(fid).ok_or_else(|| {
            Error::Interp(format!("function id #{:?} is out of bounds", fid.raw()))
        })?;
        if self.state.config.max_call_depth == 0 {
            return Err(Error::Interp("maximum call depth (0) exceeded".to_string()));
        }
        let Some(entry) = func.entry else {
            let name = self.module.resolve(func.name)?;
            self.state
                .validate_call_args(self.module, fid, name, args)?;
            self.state.consume_step()?;
            let value = self
                .state
                .handler
                .call(self.module, name, args, &mut self.state.mem)?;
            self.state
                .validate_extern_return(self.module, fid, name, &value)?;
            return Ok(InterpResult {
                value,
                steps: self.state.steps,
            });
        };
        let mut tracked_args = Vec::with_capacity(args.len());
        for arg in args {
            let arg_bytes = crate::interp_mem::interp_value_mem_bytes(arg);
            if let Err(err) = self.state.mem.check_value_bytes_budget(arg_bytes) {
                for tv in tracked_args {
                    self.state.mem.release_value(tv);
                }
                return Err(err);
            }
            match self.state.mem.track_value(arg.clone()) {
                Ok(tv) => tracked_args.push(tv),
                Err(err) => {
                    for tv in tracked_args {
                        self.state.mem.release_value(tv);
                    }
                    return Err(err);
                }
            }
        }
        let frame =
            match self
                .state
                .build_frame(self.module, fid, entry, &tracked_args, ReturnSite::Root)
            {
                Ok(f) => {
                    for tv in tracked_args {
                        self.state.mem.release_value(tv);
                    }
                    f
                }
                Err(err) => {
                    for tv in tracked_args {
                        self.state.mem.release_value(tv);
                    }
                    return Err(err);
                }
            };
        self.state.frames.push(frame);
        let res = self.run_loop();
        if res.is_err() {
            self.state.cleanup_all_frames();
        }
        res
    }

    fn run_loop(&mut self) -> Result<InterpResult> {
        let module = self.module;
        let state = &mut self.state;
        loop {
            state.consume_step()?;
            let top = state.top_frame();
            let (fid, bid, idx) = (top.fid, top.block, top.inst_idx);
            let bb = module.func(fid).block(bid);
            if let Some(&iid) = bb.insts.get(idx) {
                state.exec_inst(module, fid, iid)?;
            } else {
                let term = bb.terminator.as_ref().unwrap_or(&Terminator::Unreachable);
                if let Some(res) = state.exec_terminator(module, term)? {
                    return Ok(res);
                }
            }
        }
    }
}

impl<H: ExternCallHandler> InterpState<H> {
    fn build_frame(
        &mut self,
        module: &MirModule,
        fid: FuncId,
        entry: BlockId,
        args: &[TrackedValue],
        return_site: ReturnSite,
    ) -> Result<Frame> {
        let func = module.func(fid);
        let fname = module.resolve(func.name)?;
        let (fixed_count, _, variadic) = module.func_sig_info(func.sig);
        if (!variadic && args.len() != fixed_count) || (variadic && args.len() < fixed_count) {
            return Err(Error::Interp(format!(
                "argument count mismatch calling `{fname}`: expected {fixed_count}, got {}",
                args.len()
            )));
        }

        let entry_params = &func.block(entry).params;
        let sig_params = module.func_sig_params(func.sig);
        if entry_params.len() != fixed_count {
            return Err(Error::Interp(format!(
                "entry block parameter count mismatch in `{fname}`: signature expects {fixed_count}, entry block has {}",
                entry_params.len()
            )));
        }

        let mut values: Vec<Option<TrackedValue>> = vec![None; func.values.len()];
        for (idx, ((&param, &sig_ty), arg)) in entry_params
            .iter()
            .zip(sig_params.iter())
            .zip(args.iter())
            .enumerate()
        {
            let expected_ty = func.value_ty(param);
            if expected_ty != sig_ty
                || !interp_value_matches_type(module, self.config.layout, arg.value(), expected_ty)
            {
                for slot in values.into_iter().flatten() {
                    self.mem.release_value(slot);
                }
                return Err(Error::Interp(format!(
                    "argument {idx} type mismatch calling `{fname}`"
                )));
            }
            *values.index_mut(param.index()) = Some(arg.clone());
        }
        let variadic_args = if args.len() > fixed_count {
            let tail = args.get(fixed_count..).unwrap_or(&[]);
            for (offset, arg) in tail.iter().enumerate() {
                if !interp_value_is_well_formed(module, self.config.layout, arg.value()) {
                    for slot in values.into_iter().flatten() {
                        self.mem.release_value(slot);
                    }
                    return Err(Error::Interp(format!(
                        "variadic argument {} is malformed calling `{fname}`",
                        fixed_count + offset
                    )));
                }
            }
            SharedVaArgs::new(tail.to_vec())
        } else {
            SharedVaArgs::new(Vec::new())
        };

        let mut slots = Vec::with_capacity(func.slots.len());
        for (_, slot) in &func.slots {
            match self.alloc_frame_slot(module, *slot) {
                Ok(aid) => slots.push(aid),
                Err(err) => {
                    for aid in slots {
                        self.mem.free(aid);
                    }
                    for slot_val in values.into_iter().flatten() {
                        self.mem.release_value(slot_val);
                    }
                    self.mem.release_va_args(variadic_args);
                    return Err(err);
                }
            }
        }

        let id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        Ok(Frame {
            id,
            fid,
            block: entry,
            inst_idx: 0,
            values,
            slots,
            dynamic_allocs: Vec::new(),
            va_lists: Vec::new(),
            stack_tokens: Vec::new(),
            variadic_args,
            return_site,
        })
    }

    fn alloc_frame_slot(
        &mut self,
        module: &MirModule,
        slot: crate::model::StackSlot,
    ) -> Result<AllocId> {
        let sz = self
            .config
            .layout
            .checked_size_of(module, slot.ty)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| Error::Interp("stack slot size overflow".to_string()))?;
        if let Some(a) = slot.align
            && !a.is_power_of_two()
        {
            return Err(Error::Interp(format!(
                "invalid stack slot alignment {a}: must be a non-zero power of two"
            )));
        }
        let al = slot
            .align
            .map_or_else(|| self.config.layout.align_of(module, slot.ty), u64::from)
            .max(1);
        self.mem.checked_alloc(sz, al, true, false)
    }

    fn free_frame(&mut self, frame: Frame) {
        for aid in frame.slots {
            self.mem.free(aid);
        }
        for aid in frame.dynamic_allocs {
            self.mem.free(aid);
        }
        for va_idx in frame.va_lists {
            self.mem.deactivate_va_list_owned(va_idx, frame.id);
        }
        for (_, tok) in frame.stack_tokens {
            let _ = self.stack_tokens.remove(&tok);
        }
        self.mem.release_va_args(frame.variadic_args);
        for val in frame.values.into_iter().flatten() {
            self.mem.release_value(val);
        }
    }

    fn alloc_stack_token(&mut self) -> Result<u64> {
        let (base, limit) = crate::interp_mem::stack_token_range(self.config.layout.pointer_bytes);
        let span = limit - base + 1;
        if (self.stack_tokens.len() as u64) >= span {
            return Err(Error::Interp(
                "stack_save token space exhausted for target pointer width".to_string(),
            ));
        }
        loop {
            let offset = self.next_stack_token;
            self.next_stack_token = if offset + 1 >= span { 0 } else { offset + 1 };
            let candidate = base + offset;
            if !self.stack_tokens.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
    }

    fn cleanup_all_frames(&mut self) {
        while let Some(frame) = self.frames.pop() {
            self.free_frame(frame);
        }
    }

    fn consume_step(&mut self) -> Result<()> {
        if self.steps >= self.config.max_steps {
            return Err(Error::Interp(format!(
                "interpreter step limit ({}) exceeded",
                self.config.max_steps
            )));
        }
        self.steps += 1;
        Ok(())
    }

    fn pop_frame(&mut self) -> Frame {
        self.frames.swap_remove(self.frames.len() - 1)
    }

    fn top_frame(&self) -> &Frame {
        self.frames.index(self.frames.len() - 1)
    }

    fn top_frame_mut(&mut self) -> &mut Frame {
        let idx = self.frames.len() - 1;
        self.frames.index_mut(idx)
    }

    fn read_val_ref(&self, v: ValueId) -> Result<&InterpValue> {
        self.top_frame()
            .values
            .index(v.index())
            .as_ref()
            .map(TrackedValue::value)
            .ok_or_else(|| Error::Interp(format!("use of undefined SSA value %{}", v.raw())))
    }

    fn read_val_tracked(&self, v: ValueId) -> Result<TrackedValue> {
        self.top_frame()
            .values
            .index(v.index())
            .clone()
            .ok_or_else(|| Error::Interp(format!("use of undefined SSA value %{}", v.raw())))
    }

    fn write_tracked_val(&mut self, v: ValueId, val: TrackedValue) {
        let prev = self
            .top_frame_mut()
            .values
            .index_mut(v.index())
            .replace(val);
        if let Some(old) = prev {
            self.mem.release_value(old);
        }
    }

    fn write_val(&mut self, v: ValueId, val: InterpValue) -> Result<()> {
        let tv = self.mem.track_value(val)?;
        self.write_tracked_val(v, tv);
        Ok(())
    }

    fn read_scalar_const(
        &self,
        module: &MirModule,
        v: ValueId,
    ) -> Result<crate::value::ConstValue> {
        self.interp_to_const(module, self.read_val_ref(v)?)
    }

    fn interp_to_const(
        &self,
        module: &MirModule,
        root_val: &InterpValue,
    ) -> Result<crate::value::ConstValue> {
        struct Frame<'a> {
            ty: MirTypeId,
            elements: &'a [InterpValue],
            next_idx: usize,
            out: Vec<crate::value::ConstValue>,
        }
        if let Some(cv) = root_val.to_const_value() {
            return Ok(cv);
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur = root_val;
        'outer: loop {
            let produced = if let Some(cv) = cur.to_const_value() {
                Some(cv)
            } else {
                match cur {
                    InterpValue::Undef(ty) => {
                        if self.config.trap_on_uninit_read {
                            return Err(Error::Interp("use of undef value".to_string()));
                        }
                        let z = InterpValue::zero_for_type_with_limits(
                            module,
                            self.config.layout,
                            *ty,
                            self.mem.remaining_value_bytes(),
                            self.config.max_aggregate_elements,
                        )?;
                        if let Some(cv) = z.to_const_value() {
                            Some(cv)
                        } else {
                            return Err(Error::Interp(format!(
                                "value `{cur}` cannot be used as a numeric scalar/vector operand"
                            )));
                        }
                    }
                    InterpValue::Aggregate { ty, elements } => {
                        if let Some(first) = elements.first() {
                            stack.push(Frame {
                                ty: *ty,
                                elements,
                                next_idx: 1,
                                out: Vec::with_capacity(elements.len()),
                            });
                            cur = first;
                            None
                        } else {
                            Some(crate::value::ConstValue::Aggregate {
                                ty: *ty,
                                elements: Vec::new(),
                            })
                        }
                    }
                    _ => {
                        return Err(Error::Interp(format!(
                            "value `{cur}` cannot be used as a numeric scalar/vector operand"
                        )));
                    }
                }
            };

            let Some(mut cv) = produced else {
                continue;
            };
            while let Some(mut frame) = stack.pop() {
                frame.out.push(cv);
                if let Some(next) = frame.elements.get(frame.next_idx) {
                    frame.next_idx += 1;
                    stack.push(frame);
                    cur = next;
                    continue 'outer;
                }
                cv = crate::value::ConstValue::Aggregate {
                    ty: frame.ty,
                    elements: frame.out,
                };
            }
            return Ok(cv);
        }
    }

    fn read_ptr(&self, v: ValueId) -> Result<PointerVal> {
        match self.read_val_ref(v)? {
            InterpValue::Ptr(p) => Ok(*p),
            other => Err(Error::Interp(format!(
                "expected pointer value, got `{other}`"
            ))),
        }
    }

    fn read_addr_base(&self, v: ValueId) -> Result<PointerVal> {
        match self.read_val_ref(v)? {
            InterpValue::Ptr(p) => Ok(*p),
            InterpValue::FuncPtr(fid) => {
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "virtual function address stored in raw pointer offset"
                )]
                let addr = self.mem.func_to_addr(*fid) as i64;
                Ok(PointerVal::raw_addr(addr))
            }
            other => Err(Error::Interp(format!(
                "expected pointer value, got `{other}`"
            ))),
        }
    }

    fn read_int(&self, module: &MirModule, v: ValueId) -> Result<(IntBits, u128)> {
        match self.read_val_ref(v)? {
            InterpValue::Int { bits, value } => Ok((*bits, *value)),
            InterpValue::Undef(ty) if !self.config.trap_on_uninit_read => {
                let MirType::Int(bits) = *module.ty(*ty) else {
                    return Err(Error::Interp(
                        "expected integer value, got `undef` of non-integer type".to_string(),
                    ));
                };
                Ok((bits, 0))
            }
            other => Err(Error::Interp(format!(
                "expected integer value, got `{other}`"
            ))),
        }
    }

    fn check_explicit_align(&self, ptr: PointerVal, align: u32) -> Result<()> {
        if !align.is_power_of_two() {
            return Err(Error::Interp(format!(
                "invalid explicit alignment {align}: must be a non-zero power of two"
            )));
        }
        self.check_align(ptr, u64::from(align))
    }

    fn check_align(&self, ptr: PointerVal, align: u64) -> Result<()> {
        if align > 1 {
            let addr = self.mem.ptr_to_addr(ptr);
            if !addr.is_multiple_of(align) {
                return Err(Error::Interp(format!(
                    "unaligned memory access: address 0x{addr:x} is not aligned to {align} bytes"
                )));
            }
        }
        Ok(())
    }

    fn resolve_callee(&self, module: &MirModule, callee: Callee) -> Result<FuncId> {
        match callee {
            Callee::Direct(fid) => {
                let _ = module.get_func(fid).ok_or_else(|| {
                    Error::Interp(format!(
                        "direct call target #{:?} is out of bounds",
                        fid.raw()
                    ))
                })?;
                Ok(fid)
            }
            Callee::Indirect { ptr, sig } => {
                let pv = self.read_val_ref(ptr)?;
                let target = self.mem.resolve_func_ptr(pv)?;
                let target_fn = module.get_func(target).ok_or_else(|| {
                    Error::Interp(format!(
                        "indirect call target #{:?} is out of bounds",
                        target.raw()
                    ))
                })?;
                if target_fn.sig != sig {
                    let (t_params, t_ret, t_var) = module.func_sig_info(target_fn.sig);
                    let (_, c_ret, c_var) = module.func_sig_info(sig);
                    let unprototyped_extern = target_fn.is_declaration()
                        && t_params == 0
                        && t_var
                        && !c_var
                        && t_ret == c_ret;
                    if !unprototyped_extern {
                        return Err(Error::Interp(
                            "indirect call target signature mismatch".to_string(),
                        ));
                    }
                }
                Ok(target)
            }
        }
    }

    fn validate_call_args(
        &self,
        module: &MirModule,
        target_fid: FuncId,
        name: &str,
        args: &[InterpValue],
    ) -> Result<()> {
        let refs: Vec<&InterpValue> = args.iter().collect();
        self.validate_call_args_refs(module, target_fid, name, &refs)
    }

    fn validate_call_args_refs(
        &self,
        module: &MirModule,
        target_fid: FuncId,
        name: &str,
        args: &[&InterpValue],
    ) -> Result<()> {
        let sig = module.func(target_fid).sig;
        let (fixed_count, _, variadic) = module.func_sig_info(sig);
        if (!variadic && args.len() != fixed_count) || (variadic && args.len() < fixed_count) {
            return Err(Error::Interp(format!(
                "argument count mismatch calling `{name}`: expected {fixed_count}, got {}",
                args.len()
            )));
        }
        let param_tys = module.func_sig_params(sig);
        for (idx, (&expected_ty, &arg)) in param_tys.iter().zip(args.iter()).enumerate() {
            if !interp_value_matches_type(module, self.config.layout, arg, expected_ty) {
                return Err(Error::Interp(format!(
                    "argument {idx} type mismatch calling `{name}`"
                )));
            }
        }
        if let Some(tail) = args.get(fixed_count..) {
            for (offset, &arg) in tail.iter().enumerate() {
                if !interp_value_is_well_formed(module, self.config.layout, arg) {
                    return Err(Error::Interp(format!(
                        "variadic argument {} is malformed calling `{name}`",
                        fixed_count + offset
                    )));
                }
            }
        }
        Ok(())
    }

    fn collect_extern_args(
        &self,
        module: &MirModule,
        target_fid: FuncId,
        name: &str,
        args: &[ValueId],
    ) -> Result<Vec<InterpValue>> {
        let arg_refs: Vec<&InterpValue> = args
            .iter()
            .map(|&a| self.read_val_ref(a))
            .collect::<Result<_>>()?;
        self.validate_call_args_refs(module, target_fid, name, &arg_refs)?;
        let mut remaining = self.mem.remaining_value_bytes();
        for &val in &arg_refs {
            let bytes = crate::interp_mem::interp_value_mem_bytes(val);
            remaining = remaining.checked_sub(bytes).ok_or_else(|| {
                Error::Interp(format!(
                    "host memory budget exceeded cloning external call arguments ({bytes} bytes > {remaining} bytes remaining)"
                ))
            })?;
        }
        Ok(arg_refs.into_iter().cloned().collect())
    }

    fn validate_extern_return(
        &self,
        module: &MirModule,
        target_fid: FuncId,
        name: &str,
        val: &InterpValue,
    ) -> Result<()> {
        let (_, ret_ty, _) = module.func_sig_info(module.func(target_fid).sig);
        if !interp_value_matches_type(module, self.config.layout, val, ret_ty) {
            return Err(Error::Interp(format!(
                "external function `{name}` returned `{val}`, incompatible with declared return type"
            )));
        }
        Ok(())
    }

    fn outcome_to_interp(
        &self,
        module: &MirModule,
        outcome: EvalOutcome,
        op_desc: &str,
    ) -> Result<InterpValue> {
        match outcome {
            EvalOutcome::Value(cv) => InterpValue::from_const_value(module, &self.mem, &cv),
            EvalOutcome::Trap(msg) => Err(Error::Interp(msg.to_string())),
            EvalOutcome::NonConstant => {
                Err(Error::Interp(format!("unsupported operands for {op_desc}")))
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "instruction dispatcher handles every MIR InstKind variant cleanly in one place"
    )]
    fn exec_inst(
        &mut self,
        module: &MirModule,
        fid: FuncId,
        iid: crate::model::InstId,
    ) -> Result<()> {
        let inst = module.func(fid).inst(iid);
        let res_ty = inst.result.map(|r| module.func(fid).value_ty(r));

        if let Some(res) = inst.result {
            let mut self_used = false;
            inst.kind.for_each_use(|u| {
                if u == res {
                    self_used = true;
                }
            });
            if !self_used {
                let prev = self.top_frame_mut().values.index_mut(res.index()).take();
                if let Some(old) = prev {
                    self.mem.release_value(old);
                }
            }
        }

        let produced: Option<InterpValue> = match &inst.kind {
            InstKind::Const(cv) => Some(InterpValue::from_const_value(module, &self.mem, cv)?),
            InstKind::Copy(src) => {
                if let Some(res) = inst.result {
                    let rty = res_ty.ok_or_else(|| {
                        Error::Interp("copy instruction missing result type".to_string())
                    })?;
                    let src_ty = module.func(fid).value_ty(*src);
                    let tv = self.read_val_tracked(*src)?;
                    if src_ty != rty
                        || !interp_value_matches_type(module, self.config.layout, tv.value(), rty)
                    {
                        self.mem.release_value(tv);
                        return Err(Error::Interp(
                            "copy operand does not match result type".to_string(),
                        ));
                    }
                    self.write_tracked_val(res, tv);
                } else {
                    let _ = self.read_val_ref(*src)?;
                }
                self.top_frame_mut().inst_idx += 1;
                return Ok(());
            }
            InstKind::Binary { op, lhs, rhs } => {
                let func = module.func(fid);
                for ty in [res_ty, Some(func.value_ty(*lhs)), Some(func.value_ty(*rhs))]
                    .into_iter()
                    .flatten()
                {
                    if !module.ty(ty).is_scalar() {
                        self.check_materialized_value_budget(module, ty)?;
                    }
                }
                let a = self.read_scalar_const(module, *lhs)?;
                let b = self.read_scalar_const(module, *rhs)?;
                Some(self.outcome_to_interp(module, eval_binary(module, *op, &a, &b), op.name())?)
            }
            InstKind::Unary { op, operand } => {
                let op_ty = module.func(fid).value_ty(*operand);
                for ty in [res_ty, Some(op_ty)].into_iter().flatten() {
                    if !module.ty(ty).is_scalar() {
                        self.check_materialized_value_budget(module, ty)?;
                    }
                }
                let a = self.read_scalar_const(module, *operand)?;
                Some(self.outcome_to_interp(module, eval_unary(module, *op, &a), op.name())?)
            }
            InstKind::Cmp { op, lhs, rhs } => {
                let rty = res_ty.ok_or_else(|| {
                    Error::Interp("cmp instruction missing result type".to_string())
                })?;
                let lv = self.read_val_ref(*lhs)?;
                let rv = self.read_val_ref(*rhs)?;
                Some(self.eval_interp_cmp(module, *op, lv, rv, rty)?)
            }
            InstKind::Select {
                cond,
                then_val,
                else_val,
            } => {
                let rty = res_ty.ok_or_else(|| {
                    Error::Interp("select instruction missing result type".to_string())
                })?;
                let func = module.func(fid);
                let tty = func.value_ty(*then_val);
                if tty != func.value_ty(*else_val) || tty != rty {
                    return Err(Error::Interp(
                        "select operand and result types must match".to_string(),
                    ));
                }
                let _ = self.read_val_ref(*then_val)?;
                let _ = self.read_val_ref(*else_val)?;
                let scalar_choice = match self.read_val_ref(*cond)? {
                    InterpValue::Int {
                        bits: IntBits::I1,
                        value,
                    } => Some(if *value != 0 { *then_val } else { *else_val }),
                    InterpValue::Undef(cty)
                        if !self.config.trap_on_uninit_read
                            && *module.ty(*cty) == MirType::Int(IntBits::I1) =>
                    {
                        Some(*else_val)
                    }
                    _ => None,
                };
                if let Some(chosen) = scalar_choice {
                    let tv = self.read_val_tracked(chosen)?;
                    if !interp_value_matches_type(module, self.config.layout, tv.value(), rty) {
                        self.mem.release_value(tv);
                        return Err(Error::Interp(
                            "select operand value does not match result type".to_string(),
                        ));
                    }
                    if let Some(res) = inst.result {
                        self.write_tracked_val(res, tv);
                    } else {
                        self.mem.release_value(tv);
                    }
                    self.top_frame_mut().inst_idx += 1;
                    return Ok(());
                }
                let cv = self.read_val_ref(*cond)?;
                let tv = self.read_val_ref(*then_val)?;
                let ev = self.read_val_ref(*else_val)?;
                Some(self.eval_select(module, cv, tv, ev)?)
            }
            InstKind::Cast { op, val, to } => {
                let tv = self.read_val_tracked(*val)?;
                let res = self.eval_interp_cast(module, *op, tv.value(), *to);
                self.mem.release_value(tv);
                Some(res?)
            }
            InstKind::SizeOf { ty, result_ty } => {
                if !module.ty(*ty).is_value_type() {
                    return Err(Error::Interp(
                        "sizeof target must be a value type".to_string(),
                    ));
                }
                let MirType::Int(bits) = *module.ty(*result_ty) else {
                    return Err(Error::Interp(
                        "sizeof result type must be an integer type".to_string(),
                    ));
                };
                if res_ty != Some(*result_ty) {
                    return Err(Error::Interp("sizeof result type mismatch".to_string()));
                }
                let sz = self
                    .config
                    .layout
                    .checked_size_of(module, *ty)
                    .ok_or_else(|| Error::Interp("type size overflow in sizeof".to_string()))?;
                Some(InterpValue::int(bits, u128::from(sz)))
            }
            InstKind::AlignOf { ty, result_ty } => {
                if !module.ty(*ty).is_value_type() {
                    return Err(Error::Interp(
                        "alignof target must be a value type".to_string(),
                    ));
                }
                let MirType::Int(bits) = *module.ty(*result_ty) else {
                    return Err(Error::Interp(
                        "alignof result type must be an integer type".to_string(),
                    ));
                };
                if res_ty != Some(*result_ty) {
                    return Err(Error::Interp("alignof result type mismatch".to_string()));
                }
                let al = self.config.layout.align_of(module, *ty);
                Some(InterpValue::int(bits, u128::from(al)))
            }
            InstKind::StackAddr(slot) => {
                let aid = *self.top_frame().slots.index(slot.index());
                Some(InterpValue::Ptr(PointerVal::from_alloc(aid, 0)))
            }
            InstKind::GlobalAddr(gid) => {
                let aid = self.mem.global_alloc(*gid)?;
                Some(InterpValue::Ptr(PointerVal::from_alloc(aid, 0)))
            }
            InstKind::FuncAddr(target_fid) => Some(InterpValue::FuncPtr(*target_fid)),
            InstKind::Alloca { ty, count, align } => {
                if let Some(a) = *align
                    && !a.is_power_of_two()
                {
                    return Err(Error::Interp(format!(
                        "invalid alloca alignment {a}: must be a non-zero power of two"
                    )));
                }
                let (bits, raw_cnt) = self.read_int(module, *count)?;
                let cnt = usize::try_from(raw_cnt & bits.mask())
                    .map_err(|_| Error::Interp("oversized alloca element count".to_string()))?;
                let elem_sz = self.mem.checked_type_stride(module, *ty)?;
                let total = cnt
                    .checked_mul(elem_sz)
                    .ok_or_else(|| Error::Interp("alloca size overflow".to_string()))?;
                let al = align
                    .map_or_else(|| self.config.layout.align_of(module, *ty), u64::from)
                    .max(1);
                let aid = self.mem.checked_alloc(total, al, true, false)?;
                self.top_frame_mut().dynamic_allocs.push(aid);
                Some(InterpValue::Ptr(PointerVal::from_alloc(aid, 0)))
            }
            InstKind::StackSave => {
                let mark = self.top_frame().dynamic_allocs.len();
                let token = if let Some(existing) = self
                    .top_frame()
                    .stack_tokens
                    .iter()
                    .find_map(|&(m, tok)| (m == mark).then_some(tok))
                {
                    existing
                } else {
                    let tok = self.alloc_stack_token()?;
                    let top = self.top_frame_mut();
                    let fid_id = top.id;
                    top.stack_tokens.push((mark, tok));
                    self.stack_tokens.insert(tok, (fid_id, mark));
                    tok
                };
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "opaque non-zero stack token stored in raw pointer offset"
                )]
                Some(InterpValue::Ptr(PointerVal::raw_addr(token as i64)))
            }
            InstKind::StackRestore(token_val) => {
                let ptr = self.read_ptr(*token_val)?;
                if ptr.alloc.is_some() {
                    return Err(Error::Interp("invalid stack_restore token".to_string()));
                }
                let token = self.mem.ptr_to_addr(ptr);
                let &(saved_frame_id, mark) = self.stack_tokens.get(&token).ok_or_else(|| {
                    Error::Interp("invalid or expired stack_restore token".to_string())
                })?;
                let top = self.top_frame_mut();
                if saved_frame_id != top.id {
                    return Err(Error::Interp(
                        "stack_restore token belongs to another stack frame".to_string(),
                    ));
                }
                if mark > top.dynamic_allocs.len() {
                    return Err(Error::Interp(
                        "stack_restore watermark exceeds current depth".to_string(),
                    ));
                }
                let to_free: Vec<AllocId> = top.dynamic_allocs.split_off(mark);
                let mut expired = Vec::new();
                top.stack_tokens.retain(|&(m, tok)| {
                    if m > mark {
                        expired.push(tok);
                        false
                    } else {
                        true
                    }
                });
                for aid in to_free {
                    self.mem.free(aid);
                }
                for tok in expired {
                    let _ = self.stack_tokens.remove(&tok);
                }
                None
            }
            InstKind::FieldAddr {
                base,
                record_ty,
                field,
            } => {
                let ptr = self.read_addr_base(*base)?;
                let _ = module
                    .ty(*record_ty)
                    .record_fields()
                    .get(*field)
                    .ok_or_else(|| {
                        Error::Interp("field_addr field index out of bounds".to_string())
                    })?;
                let off = self
                    .config
                    .layout
                    .field_offset(module, *record_ty, *field)
                    .ok_or_else(|| {
                        Error::Interp(
                            "field_addr requires record type with valid field".to_string(),
                        )
                    })?;
                let delta = i64::try_from(off)
                    .map_err(|_| Error::Interp("field offset overflows i64".to_string()))?;
                Some(InterpValue::Ptr(self.mem.offset_ptr(
                    ptr,
                    Some(i128::from(delta)),
                    off,
                )))
            }
            InstKind::ElemAddr {
                base,
                elem_ty,
                index,
            } => {
                let ptr = self.read_addr_base(*base)?;
                let (bits, raw_idx) = self.read_int(module, *index)?;
                let signed_idx = bits.sext(raw_idx);
                let stride = self.mem.checked_type_stride(module, *elem_ty)?;
                let exact_delta = signed_idx.checked_mul(stride as i128);
                #[expect(
                    clippy::cast_sign_loss,
                    clippy::cast_possible_truncation,
                    reason = "wrapping two's-complement byte-offset arithmetic keeps elem_addr pure"
                )]
                let wrapped_delta = (signed_idx as u128).wrapping_mul(stride as u128) as u64;
                Some(InterpValue::Ptr(self.mem.offset_ptr(
                    ptr,
                    exact_delta,
                    wrapped_delta,
                )))
            }
            InstKind::Load { ptr, ty, flags } => {
                if !module.ty(*ty).is_value_type() {
                    return Err(Error::Interp("load requires a value type".to_string()));
                }
                let p = self.read_ptr(*ptr)?;
                if let Some(a) = flags.align {
                    self.check_explicit_align(p, a)?;
                }
                Some(self.mem.load_value(module, p, *ty)?)
            }
            InstKind::AtomicLoad { ptr, ty, .. } => {
                if !module.ty(*ty).is_scalar() {
                    return Err(Error::Interp(
                        "atomic_load requires a scalar type".to_string(),
                    ));
                }
                let p = self.read_ptr(*ptr)?;
                self.check_align(p, self.config.layout.align_of(module, *ty))?;
                Some(self.mem.load_value(module, p, *ty)?)
            }
            InstKind::Store { ptr, val, flags } => {
                let p = self.read_ptr(*ptr)?;
                if let Some(a) = flags.align {
                    self.check_explicit_align(p, a)?;
                }
                let vty = module.func(fid).value_ty(*val);
                if !module.ty(vty).is_value_type() {
                    return Err(Error::Interp("store requires a value type".to_string()));
                }
                let tv = self.read_val_tracked(*val)?;
                if !interp_value_matches_type(module, self.config.layout, tv.value(), vty) {
                    self.mem.release_value(tv);
                    return Err(Error::Interp(
                        "store value does not match operand type".to_string(),
                    ));
                }
                let res = self.mem.store_value(module, p, tv.value());
                self.mem.release_value(tv);
                res?;
                None
            }
            InstKind::AtomicStore { ptr, val, .. } => {
                let p = self.read_ptr(*ptr)?;
                let vty = module.func(fid).value_ty(*val);
                if !module.ty(vty).is_scalar() {
                    return Err(Error::Interp(
                        "atomic_store requires a scalar type".to_string(),
                    ));
                }
                self.check_align(p, self.config.layout.align_of(module, vty))?;
                let tv = self.read_val_tracked(*val)?;
                if !interp_value_matches_type(module, self.config.layout, tv.value(), vty) {
                    self.mem.release_value(tv);
                    return Err(Error::Interp(
                        "atomic_store value does not match operand type".to_string(),
                    ));
                }
                let res = self.mem.store_value(module, p, tv.value());
                self.mem.release_value(tv);
                res?;
                None
            }
            InstKind::AtomicRmw { op, ptr, val, .. } => {
                let p = self.read_ptr(*ptr)?;
                let vty = module.func(fid).value_ty(*val);
                let valid_vty = match module.ty(vty) {
                    MirType::Int(_) => true,
                    MirType::Ptr => *op == AtomicRmwOp::Xchg,
                    _ => false,
                };
                if !valid_vty {
                    return Err(Error::Interp(
                        "atomic_rmw requires integer (or pointer for xchg) value type".to_string(),
                    ));
                }
                self.check_align(p, self.config.layout.align_of(module, vty))?;
                let sz = self.mem.checked_type_size(module, vty)?;
                self.mem.check_writable(p, sz)?;
                let tv = self.read_val_tracked(*val)?;
                let operand_res = if *op == AtomicRmwOp::Xchg {
                    let bytes = crate::interp_mem::interp_value_mem_bytes(tv.value());
                    self.mem.check_value_bytes_budget(bytes).and_then(|()| {
                        if interp_value_matches_type(module, self.config.layout, tv.value(), vty) {
                            Ok(tv.value().clone())
                        } else {
                            Err(Error::Interp(
                                "atomic_rmw xchg operand does not match value type".to_string(),
                            ))
                        }
                    })
                } else {
                    self.materialize_atomic_operand(module, tv.value(), "atomic_rmw")
                        .and_then(|v| {
                            if interp_value_matches_type(module, self.config.layout, &v, vty)
                                && matches!(v, InterpValue::Int { .. })
                            {
                                Ok(v)
                            } else {
                                Err(Error::Interp(
                                    "non-xchg atomic_rmw requires integer operands".to_string(),
                                ))
                            }
                        })
                };
                self.mem.release_value(tv);
                let operand = operand_res?;
                let old = self.mem.load_value(module, p, vty)?;
                let next = apply_atomic_rmw(*op, &old, &operand)?;
                self.mem.store_value(module, p, &next)?;
                Some(old)
            }
            InstKind::AtomicCmpXchg {
                ptr,
                expected,
                desired,
                ..
            } => {
                let p = self.read_ptr(*ptr)?;
                let vty = module.func(fid).value_ty(*expected);
                if !module.ty(vty).is_scalar() || vty != module.func(fid).value_ty(*desired) {
                    return Err(Error::Interp(
                        "atomic_cmpxchg requires matching scalar operand types".to_string(),
                    ));
                }
                let pair_ty = res_ty.ok_or_else(|| {
                    Error::Interp("atomic_cmpxchg instruction missing result type".to_string())
                })?;
                let MirType::Struct {
                    name,
                    fields,
                    packed,
                } = module.ty(pair_ty)
                else {
                    return Err(Error::Interp(
                        "atomic_cmpxchg result type must be a 2-field struct `{ T, i1 }`"
                            .to_string(),
                    ));
                };
                if name.is_some()
                    || *packed
                    || fields.len() != 2
                    || fields.index(0).ty != vty
                    || fields.index(0).name.is_some()
                    || fields.index(0).bit_width.is_some()
                    || *module.ty(fields.index(1).ty) != MirType::Int(IntBits::I1)
                    || fields.index(1).name.is_some()
                    || fields.index(1).bit_width.is_some()
                {
                    return Err(Error::Interp(
                        "atomic_cmpxchg result type must be an unpacked anonymous `{ T, i1 }` struct"
                            .to_string(),
                    ));
                }
                self.check_align(p, self.config.layout.align_of(module, vty))?;
                let sz = self.mem.checked_type_size(module, vty)?;
                self.mem.check_writable(p, sz)?;
                self.check_materialized_value_budget(module, pair_ty)?;
                if self.config.max_aggregate_elements < 2 {
                    return Err(Error::Interp(
                        "aggregate element budget exceeded".to_string(),
                    ));
                }
                let pair_bytes = 2_usize.saturating_mul(crate::interp_mem::INTERP_VALUE_ELEM_BYTES);
                self.mem.check_value_bytes_budget(pair_bytes)?;
                let exp_tv = self.read_val_tracked(*expected)?;
                let exp_res =
                    self.materialize_atomic_operand(module, exp_tv.value(), "atomic_cmpxchg");
                self.mem.release_value(exp_tv);
                let exp = exp_res?;
                if !interp_value_matches_type(module, self.config.layout, &exp, vty) {
                    return Err(Error::Interp(
                        "atomic_cmpxchg expected operand does not match value type".to_string(),
                    ));
                }
                let des_tv = self.read_val_tracked(*desired)?;
                if !interp_value_matches_type(module, self.config.layout, des_tv.value(), vty) {
                    self.mem.release_value(des_tv);
                    return Err(Error::Interp(
                        "atomic_cmpxchg desired operand does not match value type".to_string(),
                    ));
                }
                let old = match self.mem.load_value(module, p, vty) {
                    Ok(v) => v,
                    Err(err) => {
                        self.mem.release_value(des_tv);
                        return Err(err);
                    }
                };
                let eq = self.values_equal(&old, &exp);
                let result_pair = InterpValue::Aggregate {
                    ty: pair_ty,
                    elements: vec![old, InterpValue::bool(eq)],
                };
                let result_bytes = crate::interp_mem::interp_value_mem_bytes(&result_pair);
                if let Err(err) = self.mem.check_value_bytes_budget(result_bytes) {
                    self.mem.release_value(des_tv);
                    return Err(err);
                }
                if eq {
                    let store_res = self.mem.store_value(module, p, des_tv.value());
                    self.mem.release_value(des_tv);
                    store_res?;
                } else {
                    self.mem.release_value(des_tv);
                }
                Some(result_pair)
            }
            InstKind::Fence { .. } => None,
            InstKind::ExtractValue { agg, index } => {
                let tv = self.read_val_tracked(*agg)?;
                let res = self.exec_extract_value(module, tv.value(), *index);
                self.mem.release_value(tv);
                Some(res?)
            }
            InstKind::InsertValue { agg, val, index } => {
                let av = self.read_val_ref(*agg)?;
                let nv = self.read_val_ref(*val)?;
                Some(self.exec_insert_value(module, av, *index, nv)?)
            }
            InstKind::VecSplat { val, lanes } => {
                let v = self.read_val_ref(*val)?;
                let vty = res_ty.ok_or_else(|| {
                    Error::Interp("vec_splat instruction missing result type".to_string())
                })?;
                let MirType::Vector {
                    elem,
                    lanes: ty_lanes,
                } = *module.ty(vty)
                else {
                    return Err(Error::Interp(
                        "vec_splat requires vector result type".to_string(),
                    ));
                };
                if ty_lanes != *lanes {
                    return Err(Error::Interp(format!(
                        "vec_splat lane count mismatch: instruction has {}, result type has {ty_lanes}",
                        *lanes
                    )));
                }
                if !module.ty(elem).is_scalar() {
                    return Err(Error::Interp(
                        "vec_splat vector element must be a scalar type".to_string(),
                    ));
                }
                if !interp_value_matches_type(module, self.mem.layout(), v, elem) {
                    return Err(Error::Interp(
                        "vec_splat operand type does not match vector element type".to_string(),
                    ));
                }
                self.check_materialized_value_budget(module, vty)?;
                Some(InterpValue::Aggregate {
                    ty: vty,
                    elements: vec![v.clone(); usize::from(*lanes)],
                })
            }
            InstKind::VecExtract { vec, lane } => {
                let vv = self.read_val_ref(*vec)?;
                let (_, idx_raw) = self.read_int(module, *lane)?;
                let idx = usize::try_from(idx_raw)
                    .map_err(|_| Error::Interp("vec_extract lane index overflow".to_string()))?;
                match vv {
                    InterpValue::Aggregate { ty, elements } => {
                        let MirType::Vector { elem, .. } = *module.ty(*ty) else {
                            return Err(Error::Interp(
                                "vec_extract requires vector value".to_string(),
                            ));
                        };
                        if !module.ty(elem).is_scalar() {
                            return Err(Error::Interp(
                                "vec_extract vector element must be a scalar type".to_string(),
                            ));
                        }
                        let elem_val = elements.get(idx).ok_or_else(|| {
                            Error::Interp(format!("vec_extract lane {idx} out of bounds"))
                        })?;
                        let elem_bytes = crate::interp_mem::interp_value_mem_bytes(elem_val);
                        self.mem.check_value_bytes_budget(elem_bytes)?;
                        Some(elem_val.clone())
                    }
                    InterpValue::Undef(ty) => {
                        let MirType::Vector { elem, lanes } = *module.ty(*ty) else {
                            return Err(Error::Interp(
                                "vec_extract requires vector value".to_string(),
                            ));
                        };
                        if !module.ty(elem).is_scalar() {
                            return Err(Error::Interp(
                                "vec_extract vector element must be a scalar type".to_string(),
                            ));
                        }
                        if idx >= usize::from(lanes) {
                            return Err(Error::Interp(format!(
                                "vec_extract lane {idx} out of bounds"
                            )));
                        }
                        Some(InterpValue::Undef(elem))
                    }
                    _ => {
                        return Err(Error::Interp(
                            "vec_extract requires vector value".to_string(),
                        ));
                    }
                }
            }
            InstKind::VecInsert { vec, val, lane } => {
                let vv = self.read_val_ref(*vec)?;
                let nv = self.read_val_ref(*val)?;
                let (_, idx_raw) = self.read_int(module, *lane)?;
                let idx = usize::try_from(idx_raw)
                    .map_err(|_| Error::Interp("vec_insert lane index overflow".to_string()))?;
                let Some((ty, lanes_view)) = vector_lanes_view(module, vv) else {
                    return Err(Error::Interp(
                        "vec_insert requires vector value".to_string(),
                    ));
                };
                let MirType::Vector { elem, .. } = *module.ty(ty) else {
                    return Err(Error::Interp(
                        "vec_insert requires vector value".to_string(),
                    ));
                };
                if !module.ty(elem).is_scalar()
                    || !interp_value_matches_type(module, self.mem.layout(), nv, elem)
                {
                    return Err(Error::Interp(
                        "vec_insert operand type does not match vector element type".to_string(),
                    ));
                }
                if idx >= lanes_view.len() {
                    return Err(Error::Interp(format!(
                        "vec_insert lane {idx} out of bounds"
                    )));
                }
                self.check_materialized_value_budget(module, ty)?;
                let mut elements = lanes_view.to_vec();
                *elements.index_mut(idx) = nv.clone();
                Some(InterpValue::Aggregate { ty, elements })
            }
            InstKind::VecShuffle { lhs, rhs, mask } => {
                let lv = self.read_val_ref(*lhs)?;
                let rv = self.read_val_ref(*rhs)?;
                let vty = res_ty.ok_or_else(|| {
                    Error::Interp("vec_shuffle instruction missing result type".to_string())
                })?;
                let MirType::Vector {
                    elem: res_elem,
                    lanes: res_lanes,
                } = *module.ty(vty)
                else {
                    return Err(Error::Interp(
                        "vec_shuffle requires vector result type".to_string(),
                    ));
                };
                if mask.len() != usize::from(res_lanes) {
                    return Err(Error::Interp(format!(
                        "vec_shuffle mask length mismatch: mask has {}, result type has {res_lanes}",
                        mask.len()
                    )));
                }
                if !module.ty(res_elem).is_scalar() {
                    return Err(Error::Interp(
                        "vec_shuffle vector element must be a scalar type".to_string(),
                    ));
                }
                let (Some((lty, le)), Some((rty, re))) =
                    (vector_lanes_view(module, lv), vector_lanes_view(module, rv))
                else {
                    return Err(Error::Interp(
                        "vec_shuffle requires vector operands".to_string(),
                    ));
                };
                let (MirType::Vector { elem: lelem, .. }, MirType::Vector { elem: relem, .. }) =
                    (module.ty(lty), module.ty(rty))
                else {
                    return Err(Error::Interp(
                        "vec_shuffle requires vector operands".to_string(),
                    ));
                };
                if *lelem != res_elem || *relem != res_elem {
                    return Err(Error::Interp(
                        "vec_shuffle operand element type mismatch".to_string(),
                    ));
                }
                self.check_materialized_value_budget(module, vty)?;
                let n = le.len();
                let mut out = Vec::with_capacity(mask.len());
                for &m in mask {
                    let idx = usize::from(m);
                    let lane_val = if idx < n {
                        le.get_cloned(idx)
                    } else {
                        re.get_cloned(idx - n)
                    }
                    .ok_or_else(|| {
                        Error::Interp(format!("vec_shuffle lane {idx} out of bounds"))
                    })?;
                    out.push(lane_val);
                }
                Some(InterpValue::Aggregate {
                    ty: vty,
                    elements: out,
                })
            }
            InstKind::Call { callee, args, .. } => {
                let target_fid = self.resolve_callee(module, *callee)?;
                let (_, callee_ret_ty, _) = module.func_sig_info(module.func(target_fid).sig);
                if matches!(module.ty(callee_ret_ty), MirType::Void) {
                    if inst.result.is_some() {
                        return Err(Error::Interp(
                            "void call cannot produce a result value".to_string(),
                        ));
                    }
                } else if res_ty != Some(callee_ret_ty) {
                    return Err(Error::Interp(
                        "call result type does not match callee return type".to_string(),
                    ));
                }
                if self.frames.len() >= self.config.max_call_depth {
                    return Err(Error::Interp(format!(
                        "maximum call depth ({}) exceeded",
                        self.config.max_call_depth
                    )));
                }
                let Some(entry) = module.func(target_fid).entry else {
                    let name = module.resolve(module.func(target_fid).name)?;
                    let arg_vals = self.collect_extern_args(module, target_fid, name, args)?;
                    let ret = self.handler.call(module, name, &arg_vals, &mut self.mem)?;
                    self.validate_extern_return(module, target_fid, name, &ret)?;
                    if let Some(res) = inst.result {
                        self.write_val(res, ret)?;
                    }
                    self.top_frame_mut().inst_idx += 1;
                    return Ok(());
                };
                let arg_vals: Vec<TrackedValue> = args
                    .iter()
                    .map(|&a| self.read_val_tracked(a))
                    .collect::<Result<_>>()?;
                self.top_frame_mut().inst_idx += 1;
                let next_frame = match self.build_frame(
                    module,
                    target_fid,
                    entry,
                    &arg_vals,
                    ReturnSite::Call(inst.result),
                ) {
                    Ok(f) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        f
                    }
                    Err(err) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        return Err(err);
                    }
                };
                self.frames.push(next_frame);
                return Ok(());
            }
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaArg { ty },
                args,
            } => {
                if args.len() != 1 {
                    return Err(Error::Interp(
                        "va_arg expects exactly 1 argument".to_string(),
                    ));
                }
                if res_ty != Some(*ty) {
                    return Err(Error::Interp("va_arg result type mismatch".to_string()));
                }
                let res = inst
                    .result
                    .ok_or_else(|| Error::Interp("va_arg requires a result value".to_string()))?;
                let ap_vid = *args.index(0);
                let ap = self.read_ptr(ap_vid)?;
                let tv = self.mem.va_arg_shared(module, ap)?;
                if let Err(err) = validate_va_arg(module, self.config.layout, tv.value(), *ty) {
                    self.mem.release_value(tv);
                    return Err(err);
                }
                self.write_tracked_val(res, tv);
                self.top_frame_mut().inst_idx += 1;
                return Ok(());
            }
            InstKind::CallIntrinsic { intrinsic, args } => {
                self.exec_intrinsic(module, fid, *intrinsic, args, res_ty)?
            }
        };

        match (inst.result, produced) {
            (Some(res), Some(val)) => {
                let rty = res_ty.ok_or_else(|| {
                    Error::Interp("instruction result missing declared type".to_string())
                })?;
                if !interp_value_matches_type(module, self.config.layout, &val, rty) {
                    return Err(Error::Interp(
                        "instruction result value does not match declared type".to_string(),
                    ));
                }
                self.write_val(res, val)?;
            }
            (Some(_), None) => {
                return Err(Error::Interp(
                    "void instruction cannot produce an SSA result".to_string(),
                ));
            }
            (None, _) => {}
        }
        self.top_frame_mut().inst_idx += 1;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches all built-in memory, variadic, bit-field, and pure MIR intrinsics"
    )]
    fn exec_intrinsic(
        &mut self,
        module: &MirModule,
        fid: FuncId,
        intrinsic: Intrinsic,
        args: &[ValueId],
        res_ty: Option<MirTypeId>,
    ) -> Result<Option<InterpValue>> {
        let arg_at = |idx: usize| -> Result<ValueId> {
            args.get(idx)
                .copied()
                .ok_or_else(|| Error::Interp("missing intrinsic argument".to_string()))
        };
        match intrinsic {
            Intrinsic::MemCopy { .. } | Intrinsic::MemMove { .. } => {
                if args.len() != 3 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "memcpy/memmove expects 3 arguments and void result".to_string(),
                    ));
                }
                let dst = self.read_ptr(arg_at(0)?)?;
                let src = self.read_ptr(arg_at(1)?)?;
                let (_, len_raw) = self.read_int(module, arg_at(2)?)?;
                let len = usize::try_from(len_raw)
                    .map_err(|_| Error::Interp("memcpy/memmove length overflow".to_string()))?;
                let allow_overlap = matches!(intrinsic, Intrinsic::MemMove { .. });
                self.mem.copy_bytes(dst, src, len, allow_overlap)?;
                Ok(None)
            }
            Intrinsic::MemSet { .. } => {
                if args.len() != 3 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "memset expects 3 arguments and void result".to_string(),
                    ));
                }
                let dst = self.read_ptr(arg_at(0)?)?;
                let fill_arg = arg_at(1)?;
                if *module.ty(module.func(fid).value_ty(fill_arg)) != MirType::Int(IntBits::I8) {
                    return Err(Error::Interp(
                        "memset fill value must have type i8".to_string(),
                    ));
                }
                let (val_bits, val_raw) = self.read_int(module, fill_arg)?;
                if val_bits != IntBits::I8 {
                    return Err(Error::Interp(
                        "memset fill value must have type i8".to_string(),
                    ));
                }
                let (_, len_raw) = self.read_int(module, arg_at(2)?)?;
                let len = usize::try_from(len_raw)
                    .map_err(|_| Error::Interp("memset length overflow".to_string()))?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "memset fills low 8 bits of byte argument"
                )]
                self.mem.memset(dst, val_raw as u8, len)?;
                Ok(None)
            }
            Intrinsic::VaStart => {
                if args.len() != 1 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "va_start expects 1 argument and void result".to_string(),
                    ));
                }
                let (_, _, variadic) = module.func_sig_info(module.func(fid).sig);
                if !variadic {
                    return Err(Error::Interp(
                        "va_start called in non-variadic function".to_string(),
                    ));
                }
                let ap = self.read_ptr(arg_at(0)?)?;
                let frame_id = self.top_frame().id;
                let vargs = Arc::clone(&self.top_frame().variadic_args);
                let handle = self
                    .mem
                    .va_start_shared(module, ap, vargs, Some(frame_id))?;
                self.top_frame_mut().va_lists.push(handle);
                Ok(None)
            }
            Intrinsic::VaArg { ty } => {
                if args.len() != 1 || res_ty != Some(ty) {
                    return Err(Error::Interp(
                        "va_arg expects 1 argument and matching result type".to_string(),
                    ));
                }
                let ap = self.read_ptr(arg_at(0)?)?;
                let val = self.mem.va_arg(module, ap)?;
                validate_va_arg(module, self.config.layout, &val, ty)?;
                Ok(Some(val))
            }
            Intrinsic::VaCopy => {
                if args.len() != 2 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "va_copy expects 2 arguments and void result".to_string(),
                    ));
                }
                let dst = self.read_ptr(arg_at(0)?)?;
                let src = self.read_ptr(arg_at(1)?)?;
                let frame_id = self.top_frame().id;
                let handle = self.mem.va_copy_owned(module, dst, src, Some(frame_id))?;
                self.top_frame_mut().va_lists.push(handle);
                Ok(None)
            }
            Intrinsic::VaEnd => {
                if args.len() != 1 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "va_end expects 1 argument and void result".to_string(),
                    ));
                }
                let ap = self.read_ptr(arg_at(0)?)?;
                let frame_id = self.top_frame().id;
                let handle = self.mem.va_end_owned(module, ap, Some(frame_id))?;
                self.top_frame_mut().va_lists.retain(|&h| h != handle);
                Ok(None)
            }
            Intrinsic::BitFieldLoad {
                record_ty, field, ..
            } => {
                if args.len() != 1 {
                    return Err(Error::Interp(
                        "bitfield.load expects exactly 1 argument".to_string(),
                    ));
                }
                let base_ptr = self.read_ptr(arg_at(0)?)?;
                let fspec = module
                    .ty(record_ty)
                    .record_fields()
                    .get(field)
                    .ok_or_else(|| {
                        Error::Interp("bitfield.load field index out of bounds".to_string())
                    })?;
                if fspec.bit_width.is_none_or(|bw| bw == 0) {
                    return Err(Error::Interp(
                        "bitfield.load requires a non-zero-width bit-field".to_string(),
                    ));
                }
                let MirType::Int(field_bits) = *module.ty(fspec.ty) else {
                    return Err(Error::Interp(
                        "bitfield.load requires an integer bit-field type".to_string(),
                    ));
                };
                if res_ty != Some(fspec.ty) {
                    return Err(Error::Interp(
                        "bitfield.load result type mismatch".to_string(),
                    ));
                }
                let bf = self
                    .config
                    .layout
                    .bitfield_layout(module, record_ty, field)
                    .ok_or_else(|| {
                        Error::Interp("bitfield.load requires bit-field layout".to_string())
                    })?;
                let val = self.mem.load_bitfield(base_ptr, bf, field_bits)?;
                Ok(Some(val))
            }
            Intrinsic::BitFieldStore {
                record_ty, field, ..
            } => {
                if args.len() != 2 || res_ty.is_some() {
                    return Err(Error::Interp(
                        "bitfield.store expects 2 arguments and void result".to_string(),
                    ));
                }
                let base_ptr = self.read_ptr(arg_at(0)?)?;
                let fspec = module
                    .ty(record_ty)
                    .record_fields()
                    .get(field)
                    .ok_or_else(|| {
                        Error::Interp("bitfield.store field index out of bounds".to_string())
                    })?;
                if fspec.bit_width.is_none_or(|bw| bw == 0) {
                    return Err(Error::Interp(
                        "bitfield.store requires a non-zero-width bit-field".to_string(),
                    ));
                }
                if !matches!(module.ty(fspec.ty), MirType::Int(_)) {
                    return Err(Error::Interp(
                        "bitfield.store requires an integer bit-field type".to_string(),
                    ));
                }
                let bf = self
                    .config
                    .layout
                    .bitfield_layout(module, record_ty, field)
                    .ok_or_else(|| {
                        Error::Interp("bitfield.store requires bit-field layout".to_string())
                    })?;
                let val_tv = self.read_val_tracked(arg_at(1)?)?;
                if !interp_value_matches_type(module, self.config.layout, val_tv.value(), fspec.ty)
                {
                    self.mem.release_value(val_tv);
                    return Err(Error::Interp(
                        "bitfield.store value does not match bit-field type".to_string(),
                    ));
                }
                let res = self.mem.store_bitfield(base_ptr, bf, val_tv.value());
                self.mem.release_value(val_tv);
                res?;
                Ok(None)
            }
            pure => {
                if let Some(rty) = res_ty
                    && !module.ty(rty).is_scalar()
                {
                    self.check_materialized_value_budget(module, rty)?;
                }
                for &arg in args {
                    let aty = module.func(fid).value_ty(arg);
                    if !module.ty(aty).is_scalar() {
                        self.check_materialized_value_budget(module, aty)?;
                    }
                }
                let cargs: Vec<crate::value::ConstValue> = args
                    .iter()
                    .map(|&a| self.read_scalar_const(module, a))
                    .collect::<Result<_>>()?;
                let val = self.outcome_to_interp(
                    module,
                    eval_pure_intrinsic(module, pure, &cargs, res_ty),
                    pure.name(),
                )?;
                Ok(Some(val))
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "terminator dispatcher covers all MIR control-flow transfers, tail calls, and unwinding"
    )]
    fn exec_terminator(
        &mut self,
        module: &MirModule,
        term: &Terminator,
    ) -> Result<Option<InterpResult>> {
        match term {
            Terminator::Jump(target) => {
                self.jump_current(module, target, Vec::new())?;
                Ok(None)
            }
            Terminator::Branch {
                cond,
                then_target,
                else_target,
            } => {
                let (bits, c) = self.read_int(module, *cond)?;
                if bits != IntBits::I1 {
                    return Err(Error::Interp(
                        "branch condition must have type `i1`".to_string(),
                    ));
                }
                let chosen = if c != 0 { then_target } else { else_target };
                self.jump_current(module, chosen, Vec::new())?;
                Ok(None)
            }
            Terminator::Switch {
                scrutinee,
                default,
                cases,
            } => {
                let (_, val) = self.read_int(module, *scrutinee)?;
                let chosen = cases
                    .iter()
                    .find_map(|(k, t)| (*k == val).then_some(t))
                    .unwrap_or(default);
                self.jump_current(module, chosen, Vec::new())?;
                Ok(None)
            }
            Terminator::Return(ret_opt) => {
                let fid = self.top_frame().fid;
                let (_, ret_ty, _) = module.func_sig_info(module.func(fid).sig);
                let is_void = matches!(module.ty(ret_ty), MirType::Void);
                let ret_val = match (ret_opt, is_void) {
                    (None, true) => TrackedValue::void(),
                    (Some(v), false) => {
                        let tv = self.read_val_tracked(*v)?;
                        if !interp_value_matches_type(
                            module,
                            self.config.layout,
                            tv.value(),
                            ret_ty,
                        ) {
                            self.mem.release_value(tv);
                            return Err(Error::Interp(
                                "return value does not match function return type".to_string(),
                            ));
                        }
                        tv
                    }
                    (Some(_), true) => {
                        return Err(Error::Interp(
                            "void function cannot return a value".to_string(),
                        ));
                    }
                    (None, false) => {
                        return Err(Error::Interp(
                            "non-void function must return a value".to_string(),
                        ));
                    }
                };
                let popped = self.pop_frame();
                let site = popped.return_site.clone();
                self.free_frame(popped);
                self.deliver_return(module, site, ret_val)
            }
            Terminator::ReturnCall { callee, args } => {
                let target_fid = self.resolve_callee(module, *callee)?;
                let caller_fid = self.top_frame().fid;
                let (_, cur_ret_ty, _) = module.func_sig_info(module.func(caller_fid).sig);
                let (_, target_ret_ty, _) = module.func_sig_info(module.func(target_fid).sig);
                if cur_ret_ty != target_ret_ty {
                    return Err(Error::Interp(
                        "return_call callee return type does not match caller".to_string(),
                    ));
                }
                let Some(entry) = module.func(target_fid).entry else {
                    let tracked: Vec<TrackedValue> = args
                        .iter()
                        .map(|&a| self.read_val_tracked(a))
                        .collect::<Result<_>>()?;
                    let old = self.pop_frame();
                    let site = old.return_site.clone();
                    self.free_frame(old);
                    let name = match module.resolve(module.func(target_fid).name) {
                        Ok(n) => n,
                        Err(err) => {
                            for tv in tracked {
                                self.mem.release_value(tv);
                            }
                            return Err(err);
                        }
                    };
                    let refs: Vec<&InterpValue> = tracked.iter().map(TrackedValue::value).collect();
                    if let Err(err) = self.validate_call_args_refs(module, target_fid, name, &refs)
                    {
                        for tv in tracked {
                            self.mem.release_value(tv);
                        }
                        return Err(err);
                    }
                    let arg_vals = self.mem.extract_tracked_vec_with_budget(tracked)?;
                    let ret_val = self.handler.call(module, name, &arg_vals, &mut self.mem)?;
                    self.validate_extern_return(module, target_fid, name, &ret_val)?;
                    let tracked = self.mem.track_value(ret_val)?;
                    return self.deliver_return(module, site, tracked);
                };
                let arg_vals: Vec<TrackedValue> = args
                    .iter()
                    .map(|&a| self.read_val_tracked(a))
                    .collect::<Result<_>>()?;
                let old = self.pop_frame();
                let site = old.return_site.clone();
                self.free_frame(old);
                let replacement = match self.build_frame(module, target_fid, entry, &arg_vals, site)
                {
                    Ok(f) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        f
                    }
                    Err(err) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        return Err(err);
                    }
                };
                self.frames.push(replacement);
                Ok(None)
            }
            Terminator::Invoke {
                callee,
                args,
                normal,
                unwind,
            } => {
                let target_fid = self.resolve_callee(module, *callee)?;
                if self.frames.len() >= self.config.max_call_depth {
                    return Err(Error::Interp(format!(
                        "maximum call depth ({}) exceeded",
                        self.config.max_call_depth
                    )));
                }
                let (_, ret_ty, _) = module.func_sig_info(module.func(target_fid).sig);
                let has_ret = !matches!(module.ty(ret_ty), MirType::Void);
                let Some(entry) = module.func(target_fid).entry else {
                    let name = module.resolve(module.func(target_fid).name)?;
                    let arg_vals = self.collect_extern_args(module, target_fid, name, args)?;
                    let ret_val = self.handler.call(module, name, &arg_vals, &mut self.mem)?;
                    self.validate_extern_return(module, target_fid, name, &ret_val)?;
                    let prefix = if has_ret {
                        vec![self.mem.track_value(ret_val)?]
                    } else {
                        Vec::new()
                    };
                    self.jump_current(module, normal, prefix)?;
                    return Ok(None);
                };
                let arg_vals: Vec<TrackedValue> = args
                    .iter()
                    .map(|&a| self.read_val_tracked(a))
                    .collect::<Result<_>>()?;
                let next_frame = match self.build_frame(
                    module,
                    target_fid,
                    entry,
                    &arg_vals,
                    ReturnSite::Invoke {
                        normal: normal.clone(),
                        unwind: unwind.clone(),
                        has_ret,
                    },
                ) {
                    Ok(f) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        f
                    }
                    Err(err) => {
                        for tv in arg_vals {
                            self.mem.release_value(tv);
                        }
                        return Err(err);
                    }
                };
                self.frames.push(next_frame);
                Ok(None)
            }
            Terminator::Throw {
                exception,
                selector,
            }
            | Terminator::Resume {
                exception,
                selector,
            } => {
                let exc_val = self.read_val_tracked(*exception)?;
                let sel_val = match self.read_val_tracked(*selector) {
                    Ok(v) => v,
                    Err(err) => {
                        self.mem.release_value(exc_val);
                        return Err(err);
                    }
                };
                self.unwind_exception(module, exc_val, sel_val)?;
                Ok(None)
            }
            Terminator::Trap { code } => Err(Error::Interp(format!("executed trap(code={code})"))),
            Terminator::Unreachable => Err(Error::Interp("executed unreachable".to_string())),
        }
    }

    fn deliver_return(
        &mut self,
        module: &MirModule,
        site: ReturnSite,
        ret_val: TrackedValue,
    ) -> Result<Option<InterpResult>> {
        match site {
            ReturnSite::Root => Ok(Some(InterpResult {
                value: self.mem.release_value_and_extract(ret_val),
                steps: self.steps,
            })),
            ReturnSite::Call(res_vid) => {
                if let Some(vid) = res_vid {
                    let caller_fid = self.top_frame().fid;
                    let expected_ty = module.func(caller_fid).value_ty(vid);
                    if !interp_value_matches_type(
                        module,
                        self.config.layout,
                        ret_val.value(),
                        expected_ty,
                    ) {
                        self.mem.release_value(ret_val);
                        return Err(Error::Interp(
                            "call return value does not match call result type".to_string(),
                        ));
                    }
                    self.write_tracked_val(vid, ret_val);
                } else {
                    self.mem.release_value(ret_val);
                }
                Ok(None)
            }
            ReturnSite::Invoke {
                normal, has_ret, ..
            } => {
                let prefix = if has_ret {
                    vec![ret_val]
                } else {
                    self.mem.release_value(ret_val);
                    Vec::new()
                };
                self.jump_current(module, &normal, prefix)?;
                Ok(None)
            }
        }
    }

    fn unwind_exception(
        &mut self,
        module: &MirModule,
        exc_val: TrackedValue,
        sel_val: TrackedValue,
    ) -> Result<()> {
        loop {
            let popped = self.pop_frame();
            let site = popped.return_site.clone();
            self.free_frame(popped);
            match site {
                ReturnSite::Invoke { unwind, .. } => {
                    self.jump_current(module, &unwind, vec![exc_val, sel_val])?;
                    return Ok(());
                }
                ReturnSite::Root => {
                    let exc = self.mem.release_value_and_extract(exc_val);
                    let sel = self.mem.release_value_and_extract(sel_val);
                    return Err(Error::Interp(format!(
                        "uncaught exception ({exc}, selector={sel})"
                    )));
                }
                ReturnSite::Call(_) => {}
            }
        }
    }

    fn jump_current(
        &mut self,
        module: &MirModule,
        target: &BlockTarget,
        implicit_prefix: Vec<TrackedValue>,
    ) -> Result<()> {
        let fid = self.top_frame().fid;
        let params: Vec<ValueId> = module.func(fid).block(target.block).params.clone();
        let incoming_len = implicit_prefix.len() + target.args.len();
        if incoming_len != params.len() {
            for tv in implicit_prefix {
                self.mem.release_value(tv);
            }
            return Err(Error::Interp(format!(
                "block argument count mismatch: target expects {}, got {incoming_len}",
                params.len()
            )));
        }
        let eval_args: Vec<TrackedValue> = match target
            .args
            .iter()
            .map(|&a| self.read_val_tracked(a))
            .collect::<Result<Vec<_>>>()
        {
            Ok(v) => v,
            Err(err) => {
                for tv in implicit_prefix {
                    self.mem.release_value(tv);
                }
                return Err(err);
            }
        };
        let mut incoming: Vec<TrackedValue> = Vec::with_capacity(incoming_len);
        incoming.extend(implicit_prefix);
        incoming.extend(eval_args);
        for (idx, (&p, tv)) in params.iter().zip(incoming.iter()).enumerate() {
            let expected_ty = module.func(fid).value_ty(p);
            if !interp_value_matches_type(module, self.config.layout, tv.value(), expected_ty) {
                for v in incoming {
                    self.mem.release_value(v);
                }
                return Err(Error::Interp(format!(
                    "block argument {idx} type mismatch jumping to target block"
                )));
            }
        }
        for (p, val) in params.into_iter().zip(incoming) {
            self.write_tracked_val(p, val);
        }
        let top = self.top_frame_mut();
        top.block = target.block;
        top.inst_idx = 0;
        Ok(())
    }

    fn check_materialized_value_budget(&self, module: &MirModule, ty: MirTypeId) -> Result<()> {
        self.mem.check_materialized_value_budget(module, ty)
    }

    fn eval_interp_cmp(
        &self,
        module: &MirModule,
        op: CmpOp,
        lhs: &InterpValue,
        rhs: &InterpValue,
        res_ty: MirTypeId,
    ) -> Result<InterpValue> {
        if !module.ty(res_ty).is_scalar() {
            self.check_materialized_value_budget(module, res_ty)?;
        }
        let is_ptr_scalar = |v: &InterpValue| -> bool {
            matches!(v, InterpValue::Ptr(_) | InterpValue::FuncPtr(_))
                || matches!(v, InterpValue::Undef(ty) if matches!(module.ty(*ty), MirType::Ptr))
        };
        let to_addr = |v: &InterpValue| -> Result<u64> {
            match v {
                InterpValue::Ptr(p) => Ok(self.mem.ptr_to_addr(*p)),
                InterpValue::FuncPtr(fid) => Ok(self.mem.func_to_addr(*fid)),
                InterpValue::Undef(ty) if matches!(module.ty(*ty), MirType::Ptr) => {
                    if self.config.trap_on_uninit_read {
                        Err(Error::Interp(
                            "use of undef pointer in comparison".to_string(),
                        ))
                    } else {
                        Ok(0)
                    }
                }
                _ => Err(Error::Interp(
                    "expected pointer operand in comparison".to_string(),
                )),
            }
        };
        if is_ptr_scalar(lhs) && is_ptr_scalar(rhs) {
            if !op.supports_ptr() {
                return Err(Error::Interp(format!(
                    "comparison `{}` does not support pointer operands",
                    op.name()
                )));
            }
            if *module.ty(res_ty) != MirType::Int(IntBits::I1) {
                return Err(Error::Interp(
                    "pointer comparison requires `i1` result type".to_string(),
                ));
            }
            let a = to_addr(lhs)?;
            let b = to_addr(rhs)?;
            let ca = crate::value::ConstValue::int(IntBits::I64, u128::from(a));
            let cb = crate::value::ConstValue::int(IntBits::I64, u128::from(b));
            return self.outcome_to_interp(
                module,
                eval_cmp(module, op, &ca, &cb, res_ty),
                op.name(),
            );
        }
        let is_ptr_vec = |v: &InterpValue| -> bool {
            match v {
                InterpValue::Aggregate { ty, .. } | InterpValue::Undef(ty) => matches!(
                    module.ty(*ty),
                    MirType::Vector { elem, .. } if matches!(module.ty(*elem), MirType::Ptr)
                ),
                _ => false,
            }
        };
        if is_ptr_vec(lhs) || is_ptr_vec(rhs) {
            return self.eval_interp_ptr_vec_cmp(module, op, lhs, rhs, res_ty, is_ptr_vec);
        }
        let ca = self.interp_to_const(module, lhs)?;
        let cb = self.interp_to_const(module, rhs)?;
        self.outcome_to_interp(module, eval_cmp(module, op, &ca, &cb, res_ty), op.name())
    }

    fn eval_interp_ptr_vec_cmp(
        &self,
        module: &MirModule,
        op: CmpOp,
        lhs: &InterpValue,
        rhs: &InterpValue,
        res_ty: MirTypeId,
        is_ptr_vec: impl Fn(&InterpValue) -> bool,
    ) -> Result<InterpValue> {
        if !op.supports_ptr() {
            return Err(Error::Interp(format!(
                "comparison `{}` does not support pointer operands",
                op.name()
            )));
        }
        if !is_ptr_vec(lhs) || !is_ptr_vec(rhs) {
            return Err(Error::Interp(
                "pointer vector comparison requires both operands to be pointer vectors"
                    .to_string(),
            ));
        }
        if self.config.trap_on_uninit_read
            && (matches!(lhs, InterpValue::Undef(_)) || matches!(rhs, InterpValue::Undef(_)))
        {
            return Err(Error::Interp(
                "use of undef pointer vector in comparison".to_string(),
            ));
        }
        let (Some((_, le)), Some((_, re))) = (
            vector_lanes_view(module, lhs),
            vector_lanes_view(module, rhs),
        ) else {
            return Err(Error::Interp(
                "pointer vector comparison requires vector operands".to_string(),
            ));
        };
        if le.len() != re.len() {
            return Err(Error::Interp(format!(
                "pointer vector comparison lane count mismatch: {} vs {}",
                le.len(),
                re.len()
            )));
        }
        let MirType::Vector {
            elem: elem_res_ty,
            lanes: res_lanes,
        } = *module.ty(res_ty)
        else {
            return Err(Error::Interp(
                "pointer vector comparison requires `vec<N x i1>` result type".to_string(),
            ));
        };
        if *module.ty(elem_res_ty) != MirType::Int(IntBits::I1)
            || usize::from(res_lanes) != le.len()
        {
            return Err(Error::Interp(
                "pointer vector comparison requires `vec<N x i1>` result type matching operand lanes"
                    .to_string(),
            ));
        }
        self.check_materialized_value_budget(module, res_ty)?;
        let count = le.len();
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let l_owned;
            let r_owned;
            let l_ref = match le {
                VectorLanes::Slice(s) => s.index(idx),
                VectorLanes::Undef { elem, .. } => {
                    l_owned = InterpValue::Undef(elem);
                    &l_owned
                }
            };
            let r_ref = match re {
                VectorLanes::Slice(s) => s.index(idx),
                VectorLanes::Undef { elem, .. } => {
                    r_owned = InterpValue::Undef(elem);
                    &r_owned
                }
            };
            out.push(self.eval_interp_cmp(module, op, l_ref, r_ref, elem_res_ty)?);
        }
        Ok(InterpValue::Aggregate {
            ty: res_ty,
            elements: out,
        })
    }

    fn eval_select(
        &self,
        module: &MirModule,
        cond: &InterpValue,
        then_val: &InterpValue,
        else_val: &InterpValue,
    ) -> Result<InterpValue> {
        if matches!(cond, InterpValue::Undef(_)) && self.config.trap_on_uninit_read {
            return Err(Error::Interp("use of undef select condition".to_string()));
        }
        if let Some((cty, c_lanes)) = vector_lanes_view(module, cond)
            && let (Some((ty, t_lanes)), Some((ety, e_lanes))) = (
                vector_lanes_view(module, then_val),
                vector_lanes_view(module, else_val),
            )
        {
            let MirType::Vector { elem: c_elem, .. } = *module.ty(cty) else {
                return Err(Error::Interp(
                    "select vector condition requires `vec<N x i1>`".to_string(),
                ));
            };
            let MirType::Vector { elem: t_elem, .. } = *module.ty(ty) else {
                return Err(Error::Interp(
                    "vector select requires vector operands".to_string(),
                ));
            };
            if *module.ty(c_elem) != MirType::Int(IntBits::I1)
                || ty != ety
                || !module.ty(t_elem).is_scalar()
                || c_lanes.len() != t_lanes.len()
                || t_lanes.len() != e_lanes.len()
            {
                return Err(Error::Interp(
                    "vector select requires matching vector types and `vec<N x i1>` condition"
                        .to_string(),
                ));
            }
            self.check_materialized_value_budget(module, ty)?;
            let count = c_lanes.len();
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                let take_then = match c_lanes {
                    VectorLanes::Slice(s) => match s.index(idx) {
                        InterpValue::Int {
                            bits: IntBits::I1,
                            value,
                        } => *value != 0,
                        InterpValue::Undef(lane_ty)
                            if !self.config.trap_on_uninit_read
                                && *module.ty(*lane_ty) == MirType::Int(IntBits::I1) =>
                        {
                            false
                        }
                        InterpValue::Undef(_) if self.config.trap_on_uninit_read => {
                            return Err(Error::Interp("use of undef select condition".to_string()));
                        }
                        other => {
                            return Err(Error::Interp(format!(
                                "select vector condition lane must be `i1`, got `{other}`"
                            )));
                        }
                    },
                    VectorLanes::Undef { .. } => {
                        if self.config.trap_on_uninit_read {
                            return Err(Error::Interp("use of undef select condition".to_string()));
                        }
                        false
                    }
                };
                let chosen = if take_then {
                    t_lanes.get_cloned(idx)
                } else {
                    e_lanes.get_cloned(idx)
                }
                .ok_or_else(|| Error::Interp("select lane out of bounds".to_string()))?;
                out.push(chosen);
            }
            return Ok(InterpValue::Aggregate { ty, elements: out });
        }
        let take_then = match cond {
            InterpValue::Int {
                bits: IntBits::I1,
                value,
            } => *value != 0,
            InterpValue::Undef(cty)
                if !self.config.trap_on_uninit_read
                    && *module.ty(*cty) == MirType::Int(IntBits::I1) =>
            {
                false
            }
            other => {
                return Err(Error::Interp(format!(
                    "select condition must be `i1` or matching `vec<N x i1>`, got `{other}`"
                )));
            }
        };
        let chosen = if take_then { then_val } else { else_val };
        let bytes = crate::interp_mem::interp_value_mem_bytes(chosen);
        self.mem.check_value_bytes_budget(bytes)?;
        Ok(chosen.clone())
    }

    fn eval_ptr_to_int(
        &mut self,
        module: &MirModule,
        val: &InterpValue,
        to: MirTypeId,
    ) -> Result<InterpValue> {
        enum PendingExpose {
            None,
            Ptr(PointerVal),
            Func(FuncId),
        }

        let extract_lane = |mem: &InterpMemory,
                            trap_on_uninit: bool,
                            item: &InterpValue|
         -> Result<(PendingExpose, u64)> {
            match item {
                InterpValue::Ptr(p) => Ok((PendingExpose::Ptr(*p), mem.ptr_to_addr(*p))),
                InterpValue::FuncPtr(fid) => {
                    Ok((PendingExpose::Func(*fid), mem.func_to_addr(*fid)))
                }
                InterpValue::Undef(ty) if *module.ty(*ty) == MirType::Ptr => {
                    if trap_on_uninit {
                        return Err(Error::Interp(
                            "use of undef pointer in ptrtoint".to_string(),
                        ));
                    }
                    Ok((PendingExpose::None, 0))
                }
                _ => Err(Error::Interp(
                    "ptrtoint requires pointer operand".to_string(),
                )),
            }
        };

        match *module.ty(to) {
            MirType::Int(bits) => {
                let (expose, addr) = extract_lane(&self.mem, self.config.trap_on_uninit_read, val)?;
                match expose {
                    PendingExpose::None => {}
                    PendingExpose::Ptr(p) => self.mem.expose_ptr(p),
                    PendingExpose::Func(fid) => self.mem.expose_func(fid),
                }
                Ok(InterpValue::int(bits, u128::from(addr)))
            }
            MirType::Vector {
                elem,
                lanes: to_lanes,
            } => {
                let MirType::Int(bits) = *module.ty(elem) else {
                    return Err(Error::Interp(
                        "vector ptrtoint requires scalar integer element type".to_string(),
                    ));
                };
                if matches!(val, InterpValue::Undef(_)) && self.config.trap_on_uninit_read {
                    return Err(Error::Interp(
                        "use of undef pointer vector in ptrtoint".to_string(),
                    ));
                }
                self.check_materialized_value_budget(module, to)?;
                let Some((src_vec_ty, lanes)) = vector_lanes_view(module, val) else {
                    return Err(Error::Interp(
                        "vector ptrtoint requires pointer vector operand".to_string(),
                    ));
                };
                if !matches!(*module.ty(src_vec_ty), MirType::Vector { elem: se, .. } if *module.ty(se) == MirType::Ptr)
                    || lanes.len() != usize::from(to_lanes)
                {
                    return Err(Error::Interp(
                        "vector ptrtoint requires matching pointer vector operand".to_string(),
                    ));
                }
                // Validate every lane before exposing any pointer so a later undef/invalid lane
                // never leaks partial provenance exposure before trapping.
                let mut pending = Vec::with_capacity(lanes.len());
                for idx in 0..lanes.len() {
                    let owned;
                    let item = match lanes {
                        VectorLanes::Slice(s) => s.index(idx),
                        VectorLanes::Undef { elem: uelem, .. } => {
                            owned = InterpValue::Undef(uelem);
                            &owned
                        }
                    };
                    pending.push(extract_lane(
                        &self.mem,
                        self.config.trap_on_uninit_read,
                        item,
                    )?);
                }
                let mut out = Vec::with_capacity(pending.len());
                for (expose, addr) in pending {
                    match expose {
                        PendingExpose::None => {}
                        PendingExpose::Ptr(p) => self.mem.expose_ptr(p),
                        PendingExpose::Func(fid) => self.mem.expose_func(fid),
                    }
                    out.push(InterpValue::int(bits, u128::from(addr)));
                }
                Ok(InterpValue::Aggregate {
                    ty: to,
                    elements: out,
                })
            }
            _ => Err(Error::Interp(
                "ptrtoint requires integer or integer-vector destination type".to_string(),
            )),
        }
    }

    fn eval_int_to_ptr_scalar(&self, module: &MirModule, val: &InterpValue) -> Result<InterpValue> {
        let raw_val = match val {
            InterpValue::Int { value, .. } => *value,
            InterpValue::Undef(ty) if matches!(module.ty(*ty), MirType::Int(_)) => {
                if self.config.trap_on_uninit_read {
                    return Err(Error::Interp(
                        "use of undef integer in inttoptr".to_string(),
                    ));
                }
                0
            }
            _ => {
                return Err(Error::Interp(
                    "inttoptr requires integer operand".to_string(),
                ));
            }
        };
        let ptr_bits = self.config.layout.pointer_int_bits();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "virtual address is masked to target pointer width (at most 64 bits)"
        )]
        let addr = ptr_bits.trunc(raw_val) as u64;
        if let Some(fid) = self.mem.addr_to_exposed_func(addr) {
            Ok(InterpValue::FuncPtr(fid))
        } else {
            Ok(InterpValue::Ptr(self.mem.addr_to_ptr(addr)))
        }
    }

    fn eval_interp_cast(
        &mut self,
        module: &MirModule,
        op: CastOp,
        val: &InterpValue,
        to: MirTypeId,
    ) -> Result<InterpValue> {
        match op {
            CastOp::PtrToInt => self.eval_ptr_to_int(module, val, to),
            CastOp::IntToPtr => match *module.ty(to) {
                MirType::Ptr => self.eval_int_to_ptr_scalar(module, val),
                MirType::Vector {
                    elem,
                    lanes: to_lanes,
                } => {
                    if *module.ty(elem) != MirType::Ptr {
                        return Err(Error::Interp(
                            "vector inttoptr requires scalar pointer element type".to_string(),
                        ));
                    }
                    if matches!(val, InterpValue::Undef(_)) && self.config.trap_on_uninit_read {
                        return Err(Error::Interp(
                            "use of undef integer vector in inttoptr".to_string(),
                        ));
                    }
                    self.check_materialized_value_budget(module, to)?;
                    let Some((src_vec_ty, lanes)) = vector_lanes_view(module, val) else {
                        return Err(Error::Interp(
                            "vector inttoptr requires integer vector operand".to_string(),
                        ));
                    };
                    let MirType::Vector { elem: src_elem, .. } = *module.ty(src_vec_ty) else {
                        return Err(Error::Interp(
                            "vector inttoptr requires integer vector operand".to_string(),
                        ));
                    };
                    if !matches!(module.ty(src_elem), MirType::Int(_))
                        || lanes.len() != usize::from(to_lanes)
                    {
                        return Err(Error::Interp(
                            "vector inttoptr requires matching integer vector operand".to_string(),
                        ));
                    }
                    let mut out = Vec::with_capacity(lanes.len());
                    for idx in 0..lanes.len() {
                        let owned;
                        let item = match lanes {
                            VectorLanes::Slice(s) => s.index(idx),
                            VectorLanes::Undef { elem: uelem, .. } => {
                                owned = InterpValue::Undef(uelem);
                                &owned
                            }
                        };
                        out.push(self.eval_int_to_ptr_scalar(module, item)?);
                    }
                    Ok(InterpValue::Aggregate {
                        ty: to,
                        elements: out,
                    })
                }
                _ => Err(Error::Interp(
                    "inttoptr requires pointer or pointer-vector destination type".to_string(),
                )),
            },
            CastOp::BitCast => {
                self.check_materialized_value_budget(module, to)?;
                if self.config.trap_on_uninit_read && interp_val_has_undef(val) {
                    return Err(Error::Interp("use of undef value".to_string()));
                }
                bitcast_packed(module, self.config.layout.endian, val, to)
            }
            other => {
                if !module.ty(to).is_scalar() {
                    self.check_materialized_value_budget(module, to)?;
                }
                let cv = self.interp_to_const(module, val)?;
                self.outcome_to_interp(module, eval_cast(module, other, &cv, to), other.name())
            }
        }
    }

    fn exec_extract_value(
        &mut self,
        module: &MirModule,
        agg: &InterpValue,
        index: usize,
    ) -> Result<InterpValue> {
        match agg {
            InterpValue::Undef(ty) => match module.ty(*ty) {
                MirType::Array { elem, len } => {
                    if u64::try_from(index).is_ok_and(|i| i < *len) {
                        Ok(InterpValue::Undef(*elem))
                    } else {
                        Err(Error::Interp(
                            "extract_value index out of bounds".to_string(),
                        ))
                    }
                }
                MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                    let field = fields.get(index).ok_or_else(|| {
                        Error::Interp("extract_value field out of bounds".to_string())
                    })?;
                    if field.bit_width == Some(0) {
                        return Err(Error::Interp(
                            "cannot access zero-width bit-field in extract_value".to_string(),
                        ));
                    }
                    Ok(InterpValue::Undef(field.ty))
                }
                _ => Err(Error::Interp(
                    "extract_value requires aggregate value".to_string(),
                )),
            },
            InterpValue::Aggregate { ty, elements } => {
                let _ = Self::aggregate_slot_type(module, *ty, index)?;
                let elem = elements.get(index).ok_or_else(|| {
                    Error::Interp("extract_value index out of bounds".to_string())
                })?;
                let elem_bytes = crate::interp_mem::interp_value_mem_bytes(elem);
                self.mem.check_value_bytes_budget(elem_bytes)?;
                Ok(elem.clone())
            }
            InterpValue::Raw {
                ty,
                bytes,
                init,
                prov,
            } => {
                let fspec = module.ty(*ty).record_fields().get(index).ok_or_else(|| {
                    Error::Interp("extract_value field out of bounds".to_string())
                })?;
                if fspec.bit_width == Some(0) {
                    return Err(Error::Interp(
                        "cannot access zero-width bit-field in extract_value".to_string(),
                    ));
                }
                let field_ty = fspec.ty;
                let mut exposed = Vec::new();
                if let Some(bf) = self.config.layout.bitfield_layout(module, *ty, index) {
                    let MirType::Int(bits) = *module.ty(field_ty) else {
                        return Err(Error::Interp(
                            "bit-field must have integer type".to_string(),
                        ));
                    };
                    let val = self.mem.read_bitfield_from_with_prov(
                        bf,
                        bits,
                        bytes,
                        init,
                        prov,
                        &mut exposed,
                    )?;
                    self.mem.expose_byte_provs(&exposed);
                    return Ok(val);
                }
                let off = usize::try_from(
                    self.config
                        .layout
                        .field_offset(module, *ty, index)
                        .ok_or_else(|| {
                            Error::Interp("extract_value field out of bounds".to_string())
                        })?,
                )
                .map_err(|_| Error::Interp("extract_value field offset overflow".to_string()))?;
                let fsz = self.mem.checked_type_size(module, field_ty)?;
                let end = off
                    .checked_add(fsz)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| {
                        Error::Interp("extract_value range out of bounds".to_string())
                    })?;
                self.mem.check_materialized_value_budget(module, field_ty)?;
                let val = self.mem.decode_value_from(
                    module,
                    field_ty,
                    bytes.index(off..end),
                    init.index(off..end),
                    prov.index(off..end),
                    &mut exposed,
                )?;
                self.mem.expose_byte_provs(&exposed);
                Ok(val)
            }
            _ => Err(Error::Interp(
                "extract_value requires aggregate value".to_string(),
            )),
        }
    }

    fn aggregate_slot_type(module: &MirModule, ty: MirTypeId, index: usize) -> Result<MirTypeId> {
        let mir_ty = module.get_ty(ty).ok_or_else(|| {
            Error::Interp("insert_value aggregate type out of bounds".to_string())
        })?;
        match mir_ty {
            MirType::Array { elem, len } => {
                let count = usize::try_from(*len)
                    .map_err(|_| Error::Interp("array element count overflow".to_string()))?;
                if index >= count {
                    return Err(Error::Interp(
                        "insert_value index out of bounds".to_string(),
                    ));
                }
                Ok(*elem)
            }
            MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                let field = fields.get(index).ok_or_else(|| {
                    Error::Interp("aggregate field index out of bounds".to_string())
                })?;
                if field.bit_width == Some(0) {
                    return Err(Error::Interp(
                        "cannot access zero-width bit-field in aggregate value".to_string(),
                    ));
                }
                Ok(field.ty)
            }
            _ => Err(Error::Interp(
                "insert_value requires aggregate value".to_string(),
            )),
        }
    }

    fn write_field_into_raw(
        &self,
        module: &MirModule,
        ty: MirTypeId,
        index: usize,
        val: &InterpValue,
        raw: (
            &mut [u8],
            &mut [u8],
            &mut [Option<crate::interp_mem::ByteProv>],
        ),
    ) -> Result<()> {
        let (bytes, init, prov) = raw;
        if let Some(bf) = self.config.layout.bitfield_layout(module, ty, index) {
            self.mem.write_bitfield_into(bf, val, bytes, init, prov)
        } else {
            let off = usize::try_from(
                self.config
                    .layout
                    .field_offset(module, ty, index)
                    .ok_or_else(|| Error::Interp("insert_value field out of bounds".to_string()))?,
            )
            .map_err(|_| Error::Interp("insert_value field offset overflow".to_string()))?;
            let fsz = self.mem.value_byte_size(module, val)?;
            let end = off
                .checked_add(fsz)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| Error::Interp("insert_value range out of bounds".to_string()))?;
            self.mem.encode_value_into(
                module,
                val,
                bytes.index_mut(off..end),
                init.index_mut(off..end),
                prov.index_mut(off..end),
            )
        }
    }

    fn exec_insert_into_undef(
        &self,
        module: &MirModule,
        ty: MirTypeId,
        index: usize,
        val: &InterpValue,
    ) -> Result<InterpValue> {
        let expected_ty = Self::aggregate_slot_type(module, ty, index)?;
        if !interp_value_matches_type(module, self.mem.layout(), val, expected_ty) {
            return Err(Error::Interp(
                "insert_value operand type does not match aggregate element type".to_string(),
            ));
        }
        match module.ty(ty) {
            MirType::Array { elem, len } => {
                let count = usize::try_from(*len)
                    .map_err(|_| Error::Interp("array element count overflow".to_string()))?;
                let vec_bytes = count
                    .checked_mul(crate::interp_mem::INTERP_VALUE_ELEM_BYTES)
                    .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                let needed = vec_bytes
                    .checked_add(crate::interp_mem::interp_value_mem_bytes(val))
                    .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                self.check_materialized_value_budget(module, ty)?;
                self.mem.check_value_bytes_budget(needed)?;
                let mut elements = vec![InterpValue::Undef(*elem); count];
                *elements.index_mut(index) = val.clone();
                Ok(InterpValue::Aggregate { ty, elements })
            }
            MirType::Struct { fields, .. } if !fields.iter().any(|f| f.bit_width.is_some()) => {
                let vec_bytes = fields
                    .len()
                    .checked_mul(crate::interp_mem::INTERP_VALUE_ELEM_BYTES)
                    .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                let needed = vec_bytes
                    .checked_add(crate::interp_mem::interp_value_mem_bytes(val))
                    .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                self.check_materialized_value_budget(module, ty)?;
                self.mem.check_value_bytes_budget(needed)?;
                let mut elements: Vec<InterpValue> =
                    fields.iter().map(|f| InterpValue::Undef(f.ty)).collect();
                *elements.index_mut(index) = val.clone();
                Ok(InterpValue::Aggregate { ty, elements })
            }
            MirType::Struct { .. } | MirType::Union { .. } => {
                let sz = self.mem.checked_type_size(module, ty)?;
                self.mem.check_value_bytes_budget(sz)?;
                let mut bytes = vec![0_u8; sz];
                let mut init = vec![crate::interp_mem::INIT_NONE; sz];
                let mut prov = vec![None; sz];
                self.write_field_into_raw(
                    module,
                    ty,
                    index,
                    val,
                    (&mut bytes, &mut init, &mut prov),
                )?;
                Ok(InterpValue::Raw {
                    ty,
                    bytes,
                    init,
                    prov,
                })
            }
            _ => Err(Error::Interp(
                "insert_value requires aggregate value".to_string(),
            )),
        }
    }

    fn exec_insert_value(
        &self,
        module: &MirModule,
        agg: &InterpValue,
        index: usize,
        val: &InterpValue,
    ) -> Result<InterpValue> {
        match agg {
            InterpValue::Undef(ty) => self.exec_insert_into_undef(module, *ty, index, val),
            InterpValue::Aggregate { ty, elements } => {
                let expected_ty = Self::aggregate_slot_type(module, *ty, index)?;
                if index >= elements.len() {
                    return Err(Error::Interp(
                        "insert_value index out of bounds".to_string(),
                    ));
                }
                if !interp_value_matches_type(module, self.mem.layout(), val, expected_ty) {
                    return Err(Error::Interp(
                        "insert_value operand type does not match aggregate element type"
                            .to_string(),
                    ));
                }
                let agg_bytes = crate::interp_mem::interp_value_mem_bytes(agg);
                let old_slot_bytes =
                    crate::interp_mem::interp_value_mem_bytes(elements.index(index));
                let val_bytes = crate::interp_mem::interp_value_mem_bytes(val);
                let needed = agg_bytes
                    .saturating_sub(old_slot_bytes)
                    .checked_add(val_bytes)
                    .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                self.check_materialized_value_budget(module, *ty)?;
                self.mem.check_value_bytes_budget(needed)?;
                let mut next = Vec::with_capacity(elements.len());
                for (i, elem) in elements.iter().enumerate() {
                    if i == index {
                        next.push(val.clone());
                    } else {
                        next.push(elem.clone());
                    }
                }
                Ok(InterpValue::Aggregate {
                    ty: *ty,
                    elements: next,
                })
            }
            InterpValue::Raw {
                ty,
                bytes,
                init,
                prov,
            } => {
                let expected_ty = Self::aggregate_slot_type(module, *ty, index)?;
                if !interp_value_matches_type(module, self.mem.layout(), val, expected_ty) {
                    return Err(Error::Interp(
                        "insert_value operand type does not match aggregate field type".to_string(),
                    ));
                }
                self.mem.check_value_bytes_budget(bytes.len())?;
                let mut next_bytes = bytes.clone();
                let mut next_init = init.clone();
                let mut next_prov = prov.clone();
                self.write_field_into_raw(
                    module,
                    *ty,
                    index,
                    val,
                    (&mut next_bytes, &mut next_init, &mut next_prov),
                )?;
                Ok(InterpValue::Raw {
                    ty: *ty,
                    bytes: next_bytes,
                    init: next_init,
                    prov: next_prov,
                })
            }
            _ => Err(Error::Interp(
                "insert_value requires aggregate value".to_string(),
            )),
        }
    }

    fn materialize_atomic_operand(
        &self,
        module: &MirModule,
        val: &InterpValue,
        context: &str,
    ) -> Result<InterpValue> {
        if let InterpValue::Undef(ty) = *val {
            if self.config.trap_on_uninit_read {
                return Err(Error::Interp(format!("use of undef operand in {context}")));
            }
            return InterpValue::zero_for_type_with_limits(
                module,
                self.config.layout,
                ty,
                self.mem.remaining_value_bytes(),
                self.config.max_aggregate_elements,
            );
        }
        let bytes = crate::interp_mem::interp_value_mem_bytes(val);
        self.mem.check_value_bytes_budget(bytes)?;
        Ok(val.clone())
    }

    fn values_equal(&self, a: &InterpValue, b: &InterpValue) -> bool {
        let to_addr = |v: &InterpValue| -> Option<u64> {
            match v {
                InterpValue::Ptr(p) => Some(self.mem.ptr_to_addr(*p)),
                InterpValue::FuncPtr(fid) => Some(self.mem.func_to_addr(*fid)),
                _ => None,
            }
        };
        if let (Some(aa), Some(ab)) = (to_addr(a), to_addr(b)) {
            return aa == ab;
        }
        a == b
    }
}

#[derive(Clone, Copy)]
enum VectorLanes<'a> {
    Slice(&'a [InterpValue]),
    Undef { elem: MirTypeId, lanes: usize },
}

impl VectorLanes<'_> {
    const fn len(self) -> usize {
        match self {
            Self::Slice(s) => s.len(),
            Self::Undef { lanes, .. } => lanes,
        }
    }

    fn get_cloned(self, idx: usize) -> Option<InterpValue> {
        match self {
            Self::Slice(s) => s.get(idx).cloned(),
            Self::Undef { elem, lanes } => (idx < lanes).then_some(InterpValue::Undef(elem)),
        }
    }

    fn to_vec(self) -> Vec<InterpValue> {
        match self {
            Self::Slice(s) => s.to_vec(),
            Self::Undef { elem, lanes } => vec![InterpValue::Undef(elem); lanes],
        }
    }
}

fn vector_lanes_view<'a>(
    module: &MirModule,
    val: &'a InterpValue,
) -> Option<(MirTypeId, VectorLanes<'a>)> {
    match val {
        InterpValue::Aggregate { ty, elements }
            if matches!(module.ty(*ty), MirType::Vector { .. }) =>
        {
            Some((*ty, VectorLanes::Slice(elements.as_slice())))
        }
        InterpValue::Undef(ty) => {
            if let MirType::Vector { elem, lanes } = *module.ty(*ty) {
                Some((
                    *ty,
                    VectorLanes::Undef {
                        elem,
                        lanes: usize::from(lanes),
                    },
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn interp_val_has_undef(val: &InterpValue) -> bool {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            InterpValue::Undef(_) => return true,
            InterpValue::Aggregate { elements, .. } => {
                for elem in elements {
                    stack.push(elem);
                }
            }
            _ => {}
        }
    }
    false
}

fn validate_va_arg(
    module: &MirModule,
    layout: DataLayout,
    val: &InterpValue,
    target_ty: MirTypeId,
) -> Result<()> {
    let dst_ty = module
        .get_ty(target_ty)
        .ok_or_else(|| Error::Interp("va_arg target type is out of bounds".to_string()))?;
    match (val, dst_ty) {
        (InterpValue::Int { bits: ab, value }, MirType::Int(bits))
            if ab == bits && *value == ab.trunc(*value) =>
        {
            Ok(())
        }
        (InterpValue::Float32(_), MirType::Float(FloatKind::F32))
        | (InterpValue::Float64(_), MirType::Float(FloatKind::F64))
        | (InterpValue::Float128(_), MirType::Float(FloatKind::F128))
        | (InterpValue::Ptr(_), MirType::Ptr) => Ok(()),
        (InterpValue::FuncPtr(fid), MirType::Ptr) if module.get_func(*fid).is_some() => Ok(()),
        (v @ (InterpValue::Aggregate { .. } | InterpValue::Raw { .. }), _)
            if interp_value_matches_type(module, layout, v, target_ty) =>
        {
            Ok(())
        }
        (InterpValue::Undef(src_ty), _) if *src_ty == target_ty => Ok(()),
        _ => Err(Error::Interp(
            "va_arg type mismatch with passed variadic argument".to_string(),
        )),
    }
}

/// Computes the total fixed bit width of a scalar or vector bitcast type iteratively.
fn bitcast_fixed_bit_width(module: &MirModule, ty: MirTypeId) -> Option<usize> {
    let mut cur = ty;
    let mut mul = 1_usize;
    loop {
        match *module.get_ty(cur)? {
            MirType::Int(bits) => return mul.checked_mul(usize::from(bits.bits())),
            MirType::Float(FloatKind::F32) => return mul.checked_mul(32),
            MirType::Float(FloatKind::F64) => return mul.checked_mul(64),
            MirType::Float(FloatKind::F128) => return mul.checked_mul(128),
            MirType::Vector { elem, lanes } => {
                mul = mul.checked_mul(usize::from(lanes))?;
                cur = elem;
            }
            _ => return None,
        }
    }
}

/// Bit-exact scalar/vector reinterpretation without allocating scratch heap objects.
fn bitcast_packed(
    module: &MirModule,
    endian: Endian,
    val: &InterpValue,
    to: MirTypeId,
) -> Result<InterpValue> {
    let to_bits = bitcast_fixed_bit_width(module, to)
        .ok_or_else(|| Error::Interp("unsupported destination type for bitcast".to_string()))?;
    let mut bits_buf: Vec<u8> = vec![0; to_bits.div_ceil(8)];
    let mut bit_pos = 0_usize;
    pack_value_bits(module, val, endian, &mut bits_buf, &mut bit_pos, to_bits)?;
    if bit_pos != to_bits {
        return Err(Error::Interp(
            "bitcast total bit width mismatch".to_string(),
        ));
    }
    let mut read_pos = 0_usize;
    let res = unpack_value_bits(module, to, endian, &bits_buf, &mut read_pos)?;
    if read_pos != bit_pos {
        return Err(Error::Interp(
            "bitcast total bit width mismatch".to_string(),
        ));
    }
    Ok(res)
}

fn push_bits(val: u128, width: usize, endian: Endian, buf: &mut Vec<u8>, bit_pos: &mut usize) {
    let needed_bytes = (*bit_pos + width).div_ceil(8);
    if buf.len() < needed_bytes {
        buf.resize(needed_bytes, 0);
    }
    match endian {
        Endian::Little => {
            for i in 0..width {
                if ((val >> i) & 1) != 0 {
                    let pos = *bit_pos + i;
                    *buf.index_mut(pos / 8) |= 1_u8 << (pos % 8);
                }
            }
        }
        Endian::Big => {
            for i in 0..width {
                if ((val >> (width - 1 - i)) & 1) != 0 {
                    let pos = *bit_pos + i;
                    *buf.index_mut(pos / 8) |= 1_u8 << (7 - (pos % 8));
                }
            }
        }
    }
    *bit_pos += width;
}

fn read_bits(width: usize, endian: Endian, buf: &[u8], bit_pos: &mut usize) -> Result<u128> {
    let needed_bytes = (*bit_pos + width).div_ceil(8);
    if buf.len() < needed_bytes {
        return Err(Error::Interp(
            "bitcast source has fewer bits than target".to_string(),
        ));
    }
    let mut acc = 0_u128;
    match endian {
        Endian::Little => {
            for i in 0..width {
                let pos = *bit_pos + i;
                if (*buf.index(pos / 8) & (1_u8 << (pos % 8))) != 0 {
                    acc |= 1_u128 << i;
                }
            }
        }
        Endian::Big => {
            for i in 0..width {
                let pos = *bit_pos + i;
                if (*buf.index(pos / 8) & (1_u8 << (7 - (pos % 8)))) != 0 {
                    acc |= 1_u128 << (width - 1 - i);
                }
            }
        }
    }
    *bit_pos += width;
    Ok(acc)
}

fn pack_value_bits(
    module: &MirModule,
    val: &InterpValue,
    endian: Endian,
    buf: &mut Vec<u8>,
    bit_pos: &mut usize,
    max_bits: usize,
) -> Result<()> {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            InterpValue::Int { bits, value } => {
                let w = usize::from(bits.bits());
                if bit_pos.checked_add(w).is_none_or(|end| end > max_bits) {
                    return Err(Error::Interp(
                        "bitcast total bit width mismatch".to_string(),
                    ));
                }
                push_bits(*value, w, endian, buf, bit_pos);
            }
            InterpValue::Float32(b) => {
                if bit_pos.checked_add(32).is_none_or(|end| end > max_bits) {
                    return Err(Error::Interp(
                        "bitcast total bit width mismatch".to_string(),
                    ));
                }
                push_bits(u128::from(*b), 32, endian, buf, bit_pos);
            }
            InterpValue::Float64(b) => {
                if bit_pos.checked_add(64).is_none_or(|end| end > max_bits) {
                    return Err(Error::Interp(
                        "bitcast total bit width mismatch".to_string(),
                    ));
                }
                push_bits(u128::from(*b), 64, endian, buf, bit_pos);
            }
            InterpValue::Float128(b) => {
                if bit_pos.checked_add(128).is_none_or(|end| end > max_bits) {
                    return Err(Error::Interp(
                        "bitcast total bit width mismatch".to_string(),
                    ));
                }
                push_bits(*b, 128, endian, buf, bit_pos);
            }
            InterpValue::Undef(ty) => {
                let w = bitcast_fixed_bit_width(module, *ty).ok_or_else(|| {
                    Error::Interp("unsupported source value for bitcast".to_string())
                })?;
                let next_pos = bit_pos
                    .checked_add(w)
                    .filter(|&end| end <= max_bits)
                    .ok_or_else(|| Error::Interp("bitcast total bit width mismatch".to_string()))?;
                // Zero bits are already 0 in `buf`.
                *bit_pos = next_pos;
            }
            InterpValue::Aggregate { ty, elements } => {
                let MirType::Vector { lanes, .. } = *module.ty(*ty) else {
                    return Err(Error::Interp(
                        "unsupported source value for bitcast".to_string(),
                    ));
                };
                if elements.len() != usize::from(lanes) {
                    return Err(Error::Interp(
                        "malformed vector aggregate for bitcast".to_string(),
                    ));
                }
                for elem in elements.iter().rev() {
                    stack.push(elem);
                }
            }
            _ => {
                return Err(Error::Interp(
                    "unsupported source value for bitcast".to_string(),
                ));
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "bitcast unpacks exact fixed-width IEEE-754 bit patterns"
)]
fn unpack_value_bits(
    module: &MirModule,
    root_ty: MirTypeId,
    endian: Endian,
    buf: &[u8],
    bit_pos: &mut usize,
) -> Result<InterpValue> {
    struct Frame {
        ty: MirTypeId,
        elem: MirTypeId,
        remaining: usize,
        elements: Vec<InterpValue>,
    }

    let mut stack: Vec<Frame> = Vec::new();
    let mut cur_ty = root_ty;
    'outer: loop {
        let mut val = match *module.ty(cur_ty) {
            MirType::Int(bits) => {
                let v = read_bits(usize::from(bits.bits()), endian, buf, bit_pos)?;
                InterpValue::int(bits, v)
            }
            MirType::Float(FloatKind::F32) => {
                let v = read_bits(32, endian, buf, bit_pos)?;
                InterpValue::Float32(v as u32)
            }
            MirType::Float(FloatKind::F64) => {
                let v = read_bits(64, endian, buf, bit_pos)?;
                InterpValue::Float64(v as u64)
            }
            MirType::Float(FloatKind::F128) => {
                let v = read_bits(128, endian, buf, bit_pos)?;
                InterpValue::Float128(v)
            }
            MirType::Vector { elem, lanes } => {
                let count = usize::from(lanes);
                if count == 0 {
                    InterpValue::Aggregate {
                        ty: cur_ty,
                        elements: Vec::new(),
                    }
                } else {
                    stack.push(Frame {
                        ty: cur_ty,
                        elem,
                        remaining: count - 1,
                        elements: Vec::with_capacity(count),
                    });
                    cur_ty = elem;
                    continue;
                }
            }
            _ => {
                return Err(Error::Interp(
                    "unsupported destination type for bitcast".to_string(),
                ));
            }
        };

        while let Some(mut frame) = stack.pop() {
            frame.elements.push(val);
            if frame.remaining > 0 {
                frame.remaining -= 1;
                cur_ty = frame.elem;
                stack.push(frame);
                continue 'outer;
            }
            val = InterpValue::Aggregate {
                ty: frame.ty,
                elements: frame.elements,
            };
        }
        return Ok(val);
    }
}

fn apply_atomic_rmw(
    op: AtomicRmwOp,
    old: &InterpValue,
    operand: &InterpValue,
) -> Result<InterpValue> {
    if op == AtomicRmwOp::Xchg {
        return Ok(operand.clone());
    }
    let (InterpValue::Int { bits, value: a }, InterpValue::Int { value: b, .. }) = (old, operand)
    else {
        return Err(Error::Interp(
            "non-xchg atomic_rmw requires integer operands".to_string(),
        ));
    };
    let ua = bits.trunc(*a);
    let ub = bits.trunc(*b);
    let res = match op {
        AtomicRmwOp::Add => ua.wrapping_add(ub),
        AtomicRmwOp::Sub => ua.wrapping_sub(ub),
        AtomicRmwOp::And => ua & ub,
        AtomicRmwOp::Nand => !(ua & ub),
        AtomicRmwOp::Or => ua | ub,
        AtomicRmwOp::Xor => ua ^ ub,
        AtomicRmwOp::SMax => {
            if bits.sext(ua) >= bits.sext(ub) {
                ua
            } else {
                ub
            }
        }
        AtomicRmwOp::SMin => {
            if bits.sext(ua) <= bits.sext(ub) {
                ua
            } else {
                ub
            }
        }
        AtomicRmwOp::UMax => ua.max(ub),
        AtomicRmwOp::UMin | AtomicRmwOp::Xchg => ua.min(ub),
    };
    Ok(InterpValue::int(*bits, res))
}

fn raw_lengths_match(
    module: &MirModule,
    layout: DataLayout,
    expected: MirTypeId,
    bytes: &[u8],
    init: &[u8],
    prov: &[Option<crate::interp_mem::ByteProv>],
) -> bool {
    let expected_len = layout
        .checked_size_of(module, expected)
        .and_then(|s| usize::try_from(s).ok());
    expected_len == Some(bytes.len())
        && bytes.len() == init.len()
        && bytes.len() == prov.len()
        && prov.iter().all(|p| match p {
            None | Some(crate::interp_mem::ByteProv::Alloc(_)) => true,
            Some(crate::interp_mem::ByteProv::Func(fid)) => module.get_func(*fid).is_some(),
        })
}

pub(crate) fn interp_value_is_well_formed(
    module: &MirModule,
    layout: DataLayout,
    val: &InterpValue,
) -> bool {
    match val {
        InterpValue::Void
        | InterpValue::Float32(_)
        | InterpValue::Float64(_)
        | InterpValue::Float128(_)
        | InterpValue::Ptr(_) => true,
        InterpValue::FuncPtr(fid) => module.get_func(*fid).is_some(),
        InterpValue::Int { bits, value } => *value == bits.trunc(*value),
        InterpValue::Undef(ty) => module.get_ty(*ty).is_some(),
        InterpValue::Aggregate { ty, .. } | InterpValue::Raw { ty, .. } => {
            module.get_ty(*ty).is_some() && interp_value_matches_type(module, layout, val, *ty)
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "iterative type-conformance checker covering every MirType and InterpValue variant"
)]
pub(crate) fn interp_value_matches_type(
    module: &MirModule,
    layout: DataLayout,
    root_val: &InterpValue,
    root_expected: MirTypeId,
) -> bool {
    let mut stack = vec![(root_val, root_expected)];
    while let Some((val, expected)) = stack.pop() {
        let Some(expected_ty) = module.get_ty(expected) else {
            return false;
        };
        if let InterpValue::Undef(t) = val {
            if *t != expected {
                return false;
            }
            continue;
        }
        match expected_ty {
            MirType::Void | MirType::Func { .. } => {
                if !matches!(val, InterpValue::Void) {
                    return false;
                }
            }
            MirType::Int(bits) => {
                if !matches!(val, InterpValue::Int { bits: ab, value } if ab == bits && *value == bits.trunc(*value))
                {
                    return false;
                }
            }
            MirType::Float(FloatKind::F32) => {
                if !matches!(val, InterpValue::Float32(_)) {
                    return false;
                }
            }
            MirType::Float(FloatKind::F64) => {
                if !matches!(val, InterpValue::Float64(_)) {
                    return false;
                }
            }
            MirType::Float(FloatKind::F128) => {
                if !matches!(val, InterpValue::Float128(_)) {
                    return false;
                }
            }
            MirType::Ptr => {
                if !(matches!(val, InterpValue::Ptr(_))
                    || matches!(val, InterpValue::FuncPtr(fid) if module.get_func(*fid).is_some()))
                {
                    return false;
                }
            }
            MirType::Array { elem, len } => match val {
                InterpValue::Aggregate { ty, elements }
                    if *ty == expected && u64::try_from(elements.len()).ok() == Some(*len) =>
                {
                    for e in elements.iter().rev() {
                        stack.push((e, *elem));
                    }
                }
                _ => return false,
            },
            MirType::Vector { elem, lanes } => match val {
                InterpValue::Aggregate { ty, elements }
                    if module.get_ty(*elem).is_some_and(MirType::is_scalar)
                        && *ty == expected
                        && elements.len() == usize::from(*lanes) =>
                {
                    for e in elements.iter().rev() {
                        stack.push((e, *elem));
                    }
                }
                _ => return false,
            },
            MirType::Struct { fields, .. } => match val {
                InterpValue::Aggregate { ty, elements }
                    if !fields.iter().any(|f| f.bit_width.is_some())
                        && *ty == expected
                        && elements.len() == fields.len() =>
                {
                    for (e, f) in elements.iter().zip(fields.iter()).rev() {
                        stack.push((e, f.ty));
                    }
                }
                InterpValue::Raw {
                    ty,
                    bytes,
                    init,
                    prov,
                } if fields.iter().any(|f| f.bit_width.is_some()) => {
                    if !(*ty == expected
                        && raw_lengths_match(module, layout, expected, bytes, init, prov))
                    {
                        return false;
                    }
                }
                _ => return false,
            },
            MirType::Union { .. } => match val {
                InterpValue::Raw {
                    ty,
                    bytes,
                    init,
                    prov,
                } => {
                    if !(*ty == expected
                        && raw_lengths_match(module, layout, expected, bytes, init, prov))
                    {
                        return false;
                    }
                }
                _ => return false,
            },
        }
    }
    true
}

fn validate_const_bounds(module: &MirModule, root_cv: &crate::value::ConstValue) -> Result<()> {
    use crate::value::ConstValue;
    let mut stack = vec![root_cv];
    while let Some(cv) = stack.pop() {
        match cv {
            ConstValue::Int { .. }
            | ConstValue::Float32(_)
            | ConstValue::Float64(_)
            | ConstValue::Float128(_)
            | ConstValue::NullPtr
            | ConstValue::Bytes(_) => {}
            ConstValue::Zero(ty) | ConstValue::Undef(ty) => {
                if module.get_ty(*ty).is_none() {
                    return Err(Error::Interp("constant type id out of bounds".to_string()));
                }
            }
            ConstValue::FuncAddr(fid) => {
                if module.get_func(*fid).is_none() {
                    return Err(Error::Interp(
                        "constant func_addr id out of bounds".to_string(),
                    ));
                }
            }
            ConstValue::GlobalAddr { global, .. } => {
                if module.get_global(*global).is_none() {
                    return Err(Error::Interp(
                        "constant global_addr id out of bounds".to_string(),
                    ));
                }
            }
            ConstValue::Aggregate { ty, elements } => {
                if module.get_ty(*ty).is_none() {
                    return Err(Error::Interp(
                        "aggregate constant type id out of bounds".to_string(),
                    ));
                }
                for elem in elements.iter().rev() {
                    stack.push(elem);
                }
            }
            ConstValue::Union { ty, value, .. } => {
                if module.get_ty(*ty).is_none() {
                    return Err(Error::Interp(
                        "union constant type id out of bounds".to_string(),
                    ));
                }
                stack.push(value);
            }
        }
    }
    Ok(())
}

fn validate_callee_bounds(module: &MirModule, callee: Callee) -> Result<()> {
    match callee {
        Callee::Direct(fid) => {
            if module.get_func(fid).is_none() {
                return Err(Error::Interp(
                    "direct callee function id out of bounds".to_string(),
                ));
            }
        }
        Callee::Indirect { sig, .. } => {
            if !matches!(module.get_ty(sig), Some(MirType::Func { .. })) {
                return Err(Error::Interp(
                    "indirect callee signature must be a `MirType::Func`".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Validates that all arena indices referenced inside `module` are in bounds and all types are
/// acyclic so interpreter execution never panics on unverified or malformed modules.
#[expect(
    clippy::too_many_lines,
    reason = "checks arena bounds across types, globals, functions, blocks, instructions, and terminators"
)]
fn validate_module_bounds(module: &MirModule) -> Result<()> {
    crate::interp_mem::check_all_types_acyclic(module)?;
    for (_, ty) in module.types() {
        match ty {
            MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                for field in fields {
                    if let Some(bw) = field.bit_width {
                        let Some(MirType::Int(bits)) = module.get_ty(field.ty) else {
                            return Err(Error::Interp(
                                "bit-field must have integer type".to_string(),
                            ));
                        };
                        if bw > u32::from(bits.bits()) {
                            return Err(Error::Interp(format!(
                                "bit-field width {bw} exceeds integer type width {}",
                                bits.bits()
                            )));
                        }
                    }
                }
            }
            MirType::Func { params, ret, .. } => {
                if module.get_ty(*ret).is_none() {
                    return Err(Error::Interp(
                        "function signature return type id out of bounds".to_string(),
                    ));
                }
                for &param_ty in params {
                    if module.get_ty(param_ty).is_none() {
                        return Err(Error::Interp(
                            "function signature parameter type id out of bounds".to_string(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    for (_, g) in module.globals() {
        if module.get_ty(g.ty).is_none() {
            return Err(Error::Interp("global type id out of bounds".to_string()));
        }
        if let Some(init) = &g.init {
            validate_const_bounds(module, init)?;
        }
    }
    for (_, f) in module.funcs() {
        if !matches!(module.get_ty(f.sig), Some(MirType::Func { .. })) {
            return Err(Error::Interp(
                "function signature must be a `MirType::Func`".to_string(),
            ));
        }
        if let Some(entry) = f.entry
            && f.blocks.get(entry).is_none()
        {
            return Err(Error::Interp(
                "function entry block id out of bounds".to_string(),
            ));
        }
        for (_, slot) in &f.slots {
            if module.get_ty(slot.ty).is_none() {
                return Err(Error::Interp(
                    "stack slot type id out of bounds".to_string(),
                ));
            }
        }
        for (_, v) in &f.values {
            if module.get_ty(v.ty).is_none() {
                return Err(Error::Interp("value type id out of bounds".to_string()));
            }
        }
        for (_, bb) in &f.blocks {
            for &p in &bb.params {
                if f.values.get(p).is_none() {
                    return Err(Error::Interp(
                        "block parameter value id out of bounds".to_string(),
                    ));
                }
            }
            for &iid in &bb.insts {
                let inst = f
                    .insts
                    .get(iid)
                    .ok_or_else(|| Error::Interp("instruction id out of bounds".to_string()))?;
                if let Some(res) = inst.result
                    && f.values.get(res).is_none()
                {
                    return Err(Error::Interp(
                        "instruction result value id out of bounds".to_string(),
                    ));
                }
                let mut bad_val = false;
                inst.kind.for_each_use(|v| {
                    if f.values.get(v).is_none() {
                        bad_val = true;
                    }
                });
                if bad_val {
                    return Err(Error::Interp(
                        "instruction operand value id out of bounds".to_string(),
                    ));
                }
                match &inst.kind {
                    InstKind::Const(cv) => validate_const_bounds(module, cv)?,
                    InstKind::Cast { to, .. }
                    | InstKind::Alloca { ty: to, .. }
                    | InstKind::ElemAddr { elem_ty: to, .. }
                    | InstKind::Load { ty: to, .. }
                    | InstKind::AtomicLoad { ty: to, .. } => {
                        if module.get_ty(*to).is_none() {
                            return Err(Error::Interp(
                                "instruction type id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::SizeOf { ty, result_ty } | InstKind::AlignOf { ty, result_ty } => {
                        if module.get_ty(*ty).is_none() || module.get_ty(*result_ty).is_none() {
                            return Err(Error::Interp(
                                "sizeof/alignof type id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::FieldAddr { record_ty, .. } => {
                        if module.get_ty(*record_ty).is_none() {
                            return Err(Error::Interp(
                                "field_addr record type id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::StackAddr(slot) => {
                        if f.slots.get(*slot).is_none() {
                            return Err(Error::Interp(
                                "stack_addr slot id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::GlobalAddr(gid) => {
                        if module.get_global(*gid).is_none() {
                            return Err(Error::Interp(
                                "global_addr global id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::FuncAddr(fid) => {
                        if module.get_func(*fid).is_none() {
                            return Err(Error::Interp(
                                "func_addr function id out of bounds".to_string(),
                            ));
                        }
                    }
                    InstKind::Call { callee, .. } => validate_callee_bounds(module, *callee)?,
                    InstKind::CallIntrinsic {
                        intrinsic:
                            Intrinsic::VaArg { ty }
                            | Intrinsic::BitFieldLoad { record_ty: ty, .. }
                            | Intrinsic::BitFieldStore { record_ty: ty, .. },
                        ..
                    } if module.get_ty(*ty).is_none() => {
                        return Err(Error::Interp("intrinsic type id out of bounds".to_string()));
                    }
                    _ => {}
                }
            }
            if let Some(term) = &bb.terminator {
                let mut bad_val = false;
                term.for_each_use(|v| {
                    if f.values.get(v).is_none() {
                        bad_val = true;
                    }
                });
                if bad_val {
                    return Err(Error::Interp(
                        "terminator operand value id out of bounds".to_string(),
                    ));
                }
                let mut bad_block = false;
                term.for_each_target(|t| {
                    if f.blocks.get(t.block).is_none() {
                        bad_block = true;
                    }
                });
                if bad_block {
                    return Err(Error::Interp(
                        "terminator target block id out of bounds".to_string(),
                    ));
                }
                match term {
                    Terminator::ReturnCall { callee, .. } | Terminator::Invoke { callee, .. } => {
                        validate_callee_bounds(module, *callee)?;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// Convenience helper: interprets function `entry` in `module` using `module.data_layout()`
/// (defaulting to [`DataLayout::lp64`]) and [`NoopExternHandler`].
///
/// # Errors
/// Returns [`Error::Interp`] if `entry` is missing or execution traps.
pub fn interpret(module: &MirModule, entry: &str, args: &[InterpValue]) -> Result<InterpResult> {
    let config = InterpConfig {
        layout: module.data_layout().unwrap_or_default(),
        ..InterpConfig::default()
    };
    let mut interp = MirInterpreter::new(module, config)?;
    interp.call_by_name(entry, args)
}

/// Convenience helper: interprets function `entry` in `module` using a custom `config` and
/// [`ExternCallHandler`].
///
/// # Errors
/// Returns [`Error::Interp`] if `entry` is missing or execution traps.
pub fn interpret_with_handler<H: ExternCallHandler>(
    module: &MirModule,
    entry: &str,
    args: &[InterpValue],
    config: InterpConfig,
    handler: H,
) -> Result<InterpResult> {
    let mut interp = MirInterpreter::with_handler(module, config, handler)?;
    interp.call_by_name(entry, args)
}

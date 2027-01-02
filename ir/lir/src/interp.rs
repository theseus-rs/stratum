//! `#![no_std]` reference interpreter for [`LirModule`] across `Virtual`, `Allocated`, and `Framed`
//! compilation stages.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::frame::FrameSlotId;
use crate::inst::{
    AddrMode, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp, IntWidth, LirCallee,
    LirDataItem, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::model::{LirBlockId, LirFuncId, LirGlobalId, LirModule};
use stratum_mir::AtomicRmwOp;
use stratum_utils::HashMap;

const GLOBAL_BASE_ADDR: u64 = 0x0010_0000;
const STACK_BASE_ADDR: u64 = 0x4000_0000;
const FUNC_BASE_ADDR: u64 = 0x8000_0000;
const FUNC_ADDR_STRIDE: u64 = 16;

#[expect(
    clippy::cast_possible_truncation,
    reason = "guest memory sizes fit within host address space"
)]
const fn u64_to_usize(v: u64) -> usize {
    v as usize
}

/// Runtime scalar value used at interpreter entry/return and external call boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LirVal {
    /// 8-bit integer value.
    I8(u8),
    /// 16-bit integer value.
    I16(u16),
    /// 32-bit integer value.
    I32(u32),
    /// 64-bit integer value.
    I64(u64),
    /// Raw IEEE-754 `f32` bits.
    F32(u32),
    /// Raw IEEE-754 `f64` bits.
    F64(u64),
    /// Flat interpreter pointer address.
    Ptr(u64),
}

impl LirVal {
    /// Returns raw 64-bit representation matching register storage.
    #[must_use]
    pub const fn to_bits(self) -> u64 {
        match self {
            Self::I8(v) => v as u64,
            Self::I16(v) => v as u64,
            Self::I32(v) | Self::F32(v) => v as u64,
            Self::I64(v) | Self::F64(v) | Self::Ptr(v) => v,
        }
    }

    /// Wraps raw register bits into a typed [`LirVal`].
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional narrowing to scalar LIR register width"
    )]
    pub const fn from_bits(ty: LirType, bits: u64) -> Self {
        match ty {
            LirType::I8 => Self::I8(bits as u8),
            LirType::I16 => Self::I16(bits as u16),
            LirType::I32 => Self::I32(bits as u32),
            LirType::I64 => Self::I64(bits),
            LirType::F32 => Self::F32(bits as u32),
            LirType::F64 => Self::F64(bits),
            LirType::Ptr => Self::Ptr(bits),
        }
    }
}

/// Configuration limits for [`LirInterpreter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LirInterpConfig {
    /// Maximum executed instructions/terminators before stopping with `OutOfFuel`.
    pub max_steps: u64,
    /// Maximum call-frame nesting depth.
    pub max_depth: usize,
}

impl Default for LirInterpConfig {
    fn default() -> Self {
        Self {
            max_steps: 1_000_000,
            max_depth: 256,
        }
    }
}

/// Outcome of executing a function via [`LirInterpreter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LirInterpResult {
    /// Function returned normally with zero or more scalar return values.
    Return(Vec<LirVal>),
    /// Function executed a deterministic `trap` instruction.
    Trap(u32),
    /// Execution exceeded `max_steps`.
    OutOfFuel,
}

/// Host hook invoked when interpreting a call to an external function declaration.
pub trait LirExternHandler {
    /// Handles a call to external function `name` with scalar `args` and access to flat memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Interp`] if the external call is unsupported or fails.
    fn call(&mut self, name: &str, args: &[LirVal], mem: &mut LirInterpMem) -> Result<Vec<LirVal>>;
}

/// Default handler that rejects external calls with an explicit error.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLirExternHandler;

impl LirExternHandler for NoopLirExternHandler {
    fn call(
        &mut self,
        name: &str,
        _args: &[LirVal],
        _mem: &mut LirInterpMem,
    ) -> Result<Vec<LirVal>> {
        Err(Error::Interp(format!("unhandled external call `@{name}`")))
    }
}

#[derive(Debug, Clone)]
struct MemRegion {
    base: u64,
    data: Vec<u8>,
}

/// Flat address-space memory owned by [`LirInterpreter`].
#[derive(Debug, Default)]
pub struct LirInterpMem {
    regions: Vec<MemRegion>,
    next_stack: u64,
    big_endian: bool,
}

impl LirInterpMem {
    fn new(stack_base: u64, big_endian: bool) -> Self {
        Self {
            regions: Vec::new(),
            next_stack: stack_base,
            big_endian,
        }
    }

    fn alloc_global(&mut self, base: u64, data: Vec<u8>) {
        self.regions.push(MemRegion { base, data });
    }

    fn alloc_stack(&mut self, size: usize, align: u64) -> u64 {
        let a = align.max(1);
        let rem = self.next_stack % a;
        if rem != 0 {
            self.next_stack += a - rem;
        }
        let base = self.next_stack;
        self.next_stack += u64::try_from(size.max(1)).unwrap_or(1);
        self.regions.push(MemRegion {
            base,
            data: vec![0_u8; size.max(1)],
        });
        base
    }

    /// Reads `len` bytes starting at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Interp`] if the range falls outside any mapped region.
    #[expect(
        clippy::indexing_slicing,
        reason = "range `off..off + len` is explicitly bounds-checked against `region.base..reg_end`"
    )]
    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = addr
            .checked_add(u64::try_from(len).unwrap_or(u64::MAX))
            .ok_or_else(|| Error::Interp("memory read address overflow".to_string()))?;
        for region in &self.regions {
            let reg_end = region.base + u64::try_from(region.data.len()).unwrap_or(0);
            if addr >= region.base && end <= reg_end {
                let off = u64_to_usize(addr - region.base);
                return Ok(region.data[off..off + len].to_vec());
            }
        }
        Err(Error::Interp(format!(
            "out-of-bounds memory read at 0x{addr:x} (len {len})"
        )))
    }

    /// Writes `bytes` starting at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Interp`] if the range falls outside any mapped region.
    #[expect(
        clippy::indexing_slicing,
        reason = "range `off..off + bytes.len()` is explicitly bounds-checked against `region.base..reg_end`"
    )]
    pub fn write_bytes(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let end = addr
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| Error::Interp("memory write address overflow".to_string()))?;
        for region in &mut self.regions {
            let reg_end = region.base + u64::try_from(region.data.len()).unwrap_or(0);
            if addr >= region.base && end <= reg_end {
                let off = u64_to_usize(addr - region.base);
                region.data[off..off + bytes.len()].copy_from_slice(bytes);
                return Ok(());
            }
        }
        Err(Error::Interp(format!(
            "out-of-bounds memory write at 0x{addr:x} (len {})",
            bytes.len()
        )))
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`MemSize::bytes()` is always 1, 2, 4, or 8"
    )]
    fn load_scalar(&self, addr: u64, size: MemSize) -> Result<u64> {
        let len = usize::from(size.bytes());
        let bytes = self.read_bytes(addr, len)?;
        if self.big_endian {
            let mut v = 0_u64;
            for &b in &bytes {
                v = (v << 8) | u64::from(b);
            }
            Ok(v)
        } else {
            let mut arr = [0_u8; 8];
            arr[..len].copy_from_slice(&bytes);
            Ok(u64::from_le_bytes(arr))
        }
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`MemSize::bytes()` is always 1, 2, 4, or 8"
    )]
    fn store_scalar(&mut self, addr: u64, size: MemSize, bits: u64) -> Result<()> {
        let len = usize::from(size.bytes());
        if self.big_endian {
            let arr = bits.to_be_bytes();
            self.write_bytes(addr, &arr[8 - len..])
        } else {
            let arr = bits.to_le_bytes();
            self.write_bytes(addr, &arr[..len])
        }
    }
}

/// Reference interpreter executing [`LirModule`] directly.
#[derive(Debug)]
pub struct LirInterpreter<'a> {
    module: &'a LirModule,
    config: LirInterpConfig,
    mem: LirInterpMem,
    global_addrs: HashMap<LirGlobalId, u64>,
    func_addrs: HashMap<LirFuncId, u64>,
    addr_to_func: HashMap<u64, LirFuncId>,
    steps: u64,
}

impl<'a> LirInterpreter<'a> {
    /// Initializes an interpreter instance for `module`, materializing all static globals and
    /// symbol addresses into flat memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Verify`] if `module` fails verification.
    #[expect(
        clippy::indexing_slicing,
        reason = "all global and function ids are pre-registered in address maps during initialization"
    )]
    pub fn new(module: &'a LirModule, config: LirInterpConfig) -> Result<Self> {
        crate::verify::verify_module(module)?;
        let target = module.target();
        let big_endian = target.is_big_endian();
        let (global_base, stack_base, func_base, func_stride) = match target.ptr_bytes() {
            1 => (0x10_u64, 0x40_u64, 0xC0_u64, 2_u64),
            2 => (0x0200_u64, 0x4000_u64, 0x8000_u64, 8_u64),
            _ => (
                GLOBAL_BASE_ADDR,
                STACK_BASE_ADDR,
                FUNC_BASE_ADDR,
                FUNC_ADDR_STRIDE,
            ),
        };
        let mut mem = LirInterpMem::new(stack_base, big_endian);
        let mut global_addrs = HashMap::default();
        let mut func_addrs = HashMap::default();
        let mut addr_to_func = HashMap::default();

        for (fid, _) in module.funcs() {
            let addr = func_base + (fid.index() as u64) * func_stride;
            func_addrs.insert(fid, addr);
            addr_to_func.insert(addr, fid);
        }

        // Lay out global addresses first so cross-global relocations resolve.
        let mut cursor = global_base;
        for (gid, global) in module.globals() {
            let align = u64::from(global.align.max(1));
            let rem = cursor % align;
            if rem != 0 {
                cursor += align - rem;
            }
            global_addrs.insert(gid, cursor);
            cursor += global.size.max(1);
        }

        for (gid, global) in module.globals() {
            let base = global_addrs[&gid];
            let sz = u64_to_usize(global.size.max(1));
            let mut data = vec![0_u8; sz];
            if let Some(items) = &global.items {
                let mut off = 0_usize;
                for item in items {
                    match item {
                        LirDataItem::Bytes(b) => {
                            data[off..off + b.len()].copy_from_slice(b);
                            off += b.len();
                        }
                        LirDataItem::Zero(n) => {
                            off += u64_to_usize(*n);
                        }
                        LirDataItem::Reloc {
                            target,
                            addend,
                            width,
                        } => {
                            let sym_addr = match target {
                                LirSymbolRef::Global(g) => global_addrs[g],
                                LirSymbolRef::Func(f) => func_addrs[f],
                            };
                            #[expect(
                                clippy::cast_sign_loss,
                                reason = "wrapping two's-complement addend applied to flat address"
                            )]
                            let patched = sym_addr.wrapping_add(*addend as u64);
                            let w = usize::from(*width);
                            if big_endian {
                                let bytes = patched.to_be_bytes();
                                data[off..off + w].copy_from_slice(&bytes[8 - w..]);
                            } else {
                                let bytes = patched.to_le_bytes();
                                data[off..off + w].copy_from_slice(&bytes[..w]);
                            }
                            off += w;
                        }
                    }
                }
            }
            mem.alloc_global(base, data);
        }

        Ok(Self {
            module,
            config,
            mem,
            global_addrs,
            func_addrs,
            addr_to_func,
            steps: 0,
        })
    }

    /// Executes function `entry_name` with `args`, using `handler` for external calls.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Interp`] if `entry_name` does not exist or a runtime error occurs.
    pub fn run(
        &mut self,
        entry_name: &str,
        args: &[LirVal],
        handler: &mut dyn LirExternHandler,
    ) -> Result<LirInterpResult> {
        let fid = self
            .module
            .find_func(entry_name)
            .ok_or_else(|| Error::Interp(format!("function `@{entry_name}` not found")))?;
        self.call_func(fid, args, 0, handler)
    }

    #[expect(
        clippy::too_many_lines,
        clippy::indexing_slicing,
        reason = "executes all LIR instructions and terminators in a flat tail-call loop; verified ids are pre-mapped"
    )]
    fn call_func(
        &mut self,
        mut fid: LirFuncId,
        initial_args: &[LirVal],
        depth: usize,
        handler: &mut dyn LirExternHandler,
    ) -> Result<LirInterpResult> {
        if depth >= self.config.max_depth {
            return Err(Error::Interp("call stack depth limit exceeded".to_string()));
        }
        let mut cur_args: Vec<LirVal> = initial_args.to_vec();

        'tail: loop {
            let func = self.module.func(fid);
            let Some(entry_bb) = func.entry else {
                let name = self.module.resolve(func.name)?;
                let rets = handler.call(name, &cur_args, &mut self.mem)?;
                return Ok(LirInterpResult::Return(rets));
            };

            let stack_mark = self.mem.regions.len();
            let next_stack_mark = self.mem.next_stack;

            let mut slot_addrs: HashMap<FrameSlotId, u64> = HashMap::default();
            for (sid, slot) in func.frame.iter() {
                let addr = self.mem.alloc_stack(
                    usize::try_from(slot.size).unwrap_or(1),
                    u64::from(slot.align),
                );
                slot_addrs.insert(sid, addr);
            }

            let mut regs = vec![0_u64; func.vregs.len()];
            for (param, arg_val) in func.params.iter().zip(cur_args.iter()) {
                regs[param.vreg.index()] = arg_val.to_bits();
            }

            let mut cur_bb: LirBlockId = entry_bb;
            loop {
                let bb = func.block(cur_bb);
                for &iid in &bb.insts {
                    self.steps += 1;
                    if self.steps > self.config.max_steps {
                        self.mem.regions.truncate(stack_mark);
                        self.mem.next_stack = next_stack_mark;
                        return Ok(LirInterpResult::OutOfFuel);
                    }
                    let kind = &func.inst(iid).kind;
                    match kind {
                        LirInstKind::ConstInt { dst, value } => {
                            let w = func
                                .vreg(*dst)
                                .ty
                                .as_int_width_for(self.module.target())
                                .unwrap_or(IntWidth::I64);
                            set_reg(&mut regs, *dst, w.trunc(*value));
                        }
                        LirInstKind::ConstFloat32 { dst, bits } => {
                            set_reg(&mut regs, *dst, u64::from(*bits));
                        }
                        LirInstKind::ConstFloat64 { dst, bits } => {
                            set_reg(&mut regs, *dst, *bits);
                        }
                        LirInstKind::FrameAddr { dst, slot } => {
                            set_reg(&mut regs, *dst, slot_addrs[slot]);
                        }
                        LirInstKind::GlobalAddr { dst, global } => {
                            set_reg(&mut regs, *dst, self.global_addrs[global]);
                        }
                        LirInstKind::FuncAddr {
                            dst,
                            func: target_f,
                        } => {
                            set_reg(&mut regs, *dst, self.func_addrs[target_f]);
                        }
                        LirInstKind::Move { dst, src } | LirInstKind::BitCast { dst, src } => {
                            let v = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, v);
                        }
                        LirInstKind::ParallelCopy(pairs) => {
                            let vals: Vec<(VReg, u64)> =
                                pairs.iter().map(|&(d, s)| (d, get_reg(&regs, s))).collect();
                            for (d, v) in vals {
                                set_reg(&mut regs, d, v);
                            }
                        }
                        LirInstKind::IntBin {
                            op,
                            width,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            let lv = get_reg(&regs, *lhs);
                            let rv = get_reg(&regs, *rhs);
                            let out_val = eval_int_bin(*op, *width, lv, rv)?;
                            set_reg(&mut regs, *dst, out_val);
                        }
                        LirInstKind::IntUnary {
                            op,
                            width,
                            dst,
                            src,
                        } => {
                            let sv = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, eval_int_un(*op, *width, sv));
                        }
                        LirInstKind::FloatBin {
                            op,
                            kind: fk,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            let lv = get_reg(&regs, *lhs);
                            let rv = get_reg(&regs, *rhs);
                            set_reg(&mut regs, *dst, eval_float_bin(*op, *fk, lv, rv));
                        }
                        LirInstKind::FloatUnary {
                            op,
                            kind: fk,
                            dst,
                            src,
                        } => {
                            let sv = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, eval_float_un(*op, *fk, sv));
                        }
                        LirInstKind::IntCmp {
                            pred,
                            width,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            let lv = get_reg(&regs, *lhs);
                            let rv = get_reg(&regs, *rhs);
                            let b = eval_int_cmp(*pred, *width, lv, rv);
                            set_reg(&mut regs, *dst, u64::from(b));
                        }
                        LirInstKind::FloatCmp {
                            pred,
                            kind: fk,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            let lv = get_reg(&regs, *lhs);
                            let rv = get_reg(&regs, *rhs);
                            let b = eval_float_cmp(*pred, *fk, lv, rv);
                            set_reg(&mut regs, *dst, u64::from(b));
                        }
                        LirInstKind::Select {
                            dst,
                            cond,
                            then_val,
                            else_val,
                        } => {
                            let chosen = if (get_reg(&regs, *cond) & 0xff) != 0 {
                                get_reg(&regs, *then_val)
                            } else {
                                get_reg(&regs, *else_val)
                            };
                            set_reg(&mut regs, *dst, chosen);
                        }
                        LirInstKind::IntExtend {
                            signed,
                            from,
                            to,
                            dst,
                            src,
                        } => {
                            let sv = get_reg(&regs, *src);
                            #[expect(
                                clippy::cast_sign_loss,
                                reason = "sign-extended i64 bit pattern masked to destination width"
                            )]
                            let ext = if *signed {
                                to.trunc(from.sext(sv) as u64)
                            } else {
                                to.trunc(from.trunc(sv))
                            };
                            set_reg(&mut regs, *dst, ext);
                        }
                        LirInstKind::IntTrunc { to, dst, src, .. } => {
                            let sv = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, to.trunc(sv));
                        }
                        LirInstKind::FloatCast { from, dst, src, .. } => {
                            let sv = get_reg(&regs, *src);
                            let out = match from {
                                LirFloatKind::F32 => {
                                    #[expect(
                                        clippy::cast_possible_truncation,
                                        reason = "f32 bits live in low 32 bits"
                                    )]
                                    let f = f32::from_bits(sv as u32);
                                    f64::from(f).to_bits()
                                }
                                LirFloatKind::F64 => {
                                    #[expect(
                                        clippy::cast_possible_truncation,
                                        reason = "explicit IEEE-754 f64 -> f32 narrowing conversion"
                                    )]
                                    let f = f64::from_bits(sv) as f32;
                                    u64::from(f.to_bits())
                                }
                            };
                            set_reg(&mut regs, *dst, out);
                        }
                        LirInstKind::IntToFloat {
                            signed,
                            from,
                            to,
                            dst,
                            src,
                        } => {
                            let sv = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, eval_int_to_float(*signed, *from, *to, sv));
                        }
                        LirInstKind::FloatToInt {
                            signed,
                            from,
                            to,
                            dst,
                            src,
                        } => {
                            let sv = get_reg(&regs, *src);
                            set_reg(&mut regs, *dst, eval_float_to_int(*signed, *from, *to, sv));
                        }
                        LirInstKind::PtrAdd { dst, base, offset } => {
                            let b = get_reg(&regs, *base);
                            let off_w = func
                                .vreg(*offset)
                                .ty
                                .as_int_width()
                                .unwrap_or(IntWidth::I64);
                            let o = off_w.sext(get_reg(&regs, *offset)).cast_unsigned();
                            let ptr_w = self.module.target().ptr_int_width();
                            set_reg(&mut regs, *dst, ptr_w.trunc(b.wrapping_add(o)));
                        }
                        LirInstKind::PtrAddImm { dst, base, offset } => {
                            let b = get_reg(&regs, *base);
                            #[expect(
                                clippy::cast_sign_loss,
                                reason = "wrapping signed byte displacement added to pointer"
                            )]
                            let out_addr = self
                                .module
                                .target()
                                .ptr_int_width()
                                .trunc(b.wrapping_add(*offset as u64));
                            set_reg(&mut regs, *dst, out_addr);
                        }
                        LirInstKind::Load {
                            dst, addr, size, ..
                        } => {
                            let ea = eval_addr(
                                *addr,
                                &regs,
                                &slot_addrs,
                                &self.global_addrs,
                                self.module.target().ptr_int_width(),
                            );
                            let val = self.mem.load_scalar(ea, *size)?;
                            set_reg(&mut regs, *dst, val);
                        }
                        LirInstKind::Store {
                            addr, val, size, ..
                        } => {
                            let ea = eval_addr(
                                *addr,
                                &regs,
                                &slot_addrs,
                                &self.global_addrs,
                                self.module.target().ptr_int_width(),
                            );
                            self.mem.store_scalar(ea, *size, get_reg(&regs, *val))?;
                        }
                        LirInstKind::MemCopy { dst, src, len, .. }
                        | LirInstKind::MemMove { dst, src, len, .. } => {
                            let d = get_reg(&regs, *dst);
                            let s = get_reg(&regs, *src);
                            let n = u64_to_usize(get_reg(&regs, *len));
                            let bytes = self.mem.read_bytes(s, n)?;
                            self.mem.write_bytes(d, &bytes)?;
                        }
                        LirInstKind::MemSet { dst, byte, len, .. } => {
                            let d = get_reg(&regs, *dst);
                            #[expect(
                                clippy::cast_possible_truncation,
                                reason = "memset fill byte uses low 8 bits"
                            )]
                            let b = get_reg(&regs, *byte) as u8;
                            let n = u64_to_usize(get_reg(&regs, *len));
                            self.mem.write_bytes(d, &vec![b; n])?;
                        }
                        LirInstKind::DynAlloca { dst, bytes, align } => {
                            let n = u64_to_usize(get_reg(&regs, *bytes));
                            let ptr = self.mem.alloc_stack(n, u64::from(*align));
                            set_reg(&mut regs, *dst, ptr);
                        }
                        LirInstKind::StackSave { dst } => {
                            set_reg(
                                &mut regs,
                                *dst,
                                u64::try_from(self.mem.regions.len()).unwrap_or(0),
                            );
                        }
                        LirInstKind::StackRestore { ptr } => {
                            let mark = usize::try_from(get_reg(&regs, *ptr)).unwrap_or(stack_mark);
                            if mark >= stack_mark && mark <= self.mem.regions.len() {
                                self.mem.regions.truncate(mark);
                            }
                        }
                        LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                            let val = self.mem.load_scalar(get_reg(&regs, *ptr), *size)?;
                            set_reg(&mut regs, *dst, val);
                        }
                        LirInstKind::AtomicStore { ptr, val, size, .. } => {
                            self.mem.store_scalar(
                                get_reg(&regs, *ptr),
                                *size,
                                get_reg(&regs, *val),
                            )?;
                        }
                        LirInstKind::AtomicRmw {
                            op,
                            dst,
                            ptr,
                            val,
                            size,
                            ..
                        } => {
                            let ea = get_reg(&regs, *ptr);
                            let old = self.mem.load_scalar(ea, *size)?;
                            let operand = get_reg(&regs, *val);
                            let w = mem_size_to_width(*size);
                            let new_v = eval_atomic_rmw(*op, w, old, operand);
                            self.mem.store_scalar(ea, *size, new_v)?;
                            set_reg(&mut regs, *dst, old);
                        }
                        LirInstKind::AtomicCmpXchg {
                            old_dst,
                            ok_dst,
                            ptr,
                            expected,
                            desired,
                            size,
                            ..
                        } => {
                            let ea = get_reg(&regs, *ptr);
                            let w = mem_size_to_width(*size);
                            let old = w.trunc(self.mem.load_scalar(ea, *size)?);
                            let exp = w.trunc(get_reg(&regs, *expected));
                            let des = w.trunc(get_reg(&regs, *desired));
                            let ok = old == exp;
                            if ok {
                                self.mem.store_scalar(ea, *size, des)?;
                            }
                            set_reg(&mut regs, *old_dst, old);
                            set_reg(&mut regs, *ok_dst, u64::from(ok));
                        }
                        LirInstKind::Fence { .. } => {}
                        LirInstKind::Call {
                            callee, args, rets, ..
                        } => {
                            let target_fid = resolve_callee(*callee, &regs, &self.addr_to_func)?;
                            let call_vals: Vec<LirVal> = args
                                .iter()
                                .map(|a| {
                                    LirVal::from_bits(func.vreg(a.vreg).ty, get_reg(&regs, a.vreg))
                                })
                                .collect();
                            match self.call_func(target_fid, &call_vals, depth + 1, handler)? {
                                LirInterpResult::Return(ret_vals) => {
                                    for (r, v) in rets.iter().zip(ret_vals.iter()) {
                                        set_reg(&mut regs, r.vreg, v.to_bits());
                                    }
                                }
                                other => {
                                    self.mem.regions.truncate(stack_mark);
                                    self.mem.next_stack = next_stack_mark;
                                    return Ok(other);
                                }
                            }
                        }
                        LirInstKind::Spill { slot, src } => {
                            let sz = func.vreg(*src).ty.mem_size_for(self.module.target());
                            self.mem
                                .store_scalar(slot_addrs[slot], sz, get_reg(&regs, *src))?;
                        }
                        LirInstKind::Reload { dst, slot } => {
                            let sz = func.vreg(*dst).ty.mem_size_for(self.module.target());
                            let v = self.mem.load_scalar(slot_addrs[slot], sz)?;
                            set_reg(&mut regs, *dst, v);
                        }
                    }
                }

                self.steps += 1;
                if self.steps > self.config.max_steps {
                    self.mem.regions.truncate(stack_mark);
                    self.mem.next_stack = next_stack_mark;
                    return Ok(LirInterpResult::OutOfFuel);
                }

                let term = bb.terminator.as_ref().unwrap_or(&LirTerm::Unreachable);
                match term {
                    LirTerm::Jump(target) => cur_bb = *target,
                    LirTerm::CondBranch {
                        cond,
                        then_bb,
                        else_bb,
                    } => {
                        cur_bb = if (get_reg(&regs, *cond) & 0xff) != 0 {
                            *then_bb
                        } else {
                            *else_bb
                        };
                    }
                    LirTerm::SwitchTable {
                        scrutinee,
                        default_bb,
                        cases,
                    } => {
                        let w = func
                            .vreg(*scrutinee)
                            .ty
                            .as_int_width_for(self.module.target())
                            .unwrap_or(IntWidth::I64);
                        let sv = w.trunc(get_reg(&regs, *scrutinee));
                        #[expect(
                            clippy::cast_sign_loss,
                            reason = "compares truncated bit pattern against switch keys"
                        )]
                        let matched = cases
                            .iter()
                            .find_map(|&(k, bb)| (w.trunc(k as u64) == sv).then_some(bb));
                        cur_bb = matched.unwrap_or(*default_bb);
                    }
                    LirTerm::Return(ret_specs) => {
                        let out: Vec<LirVal> = ret_specs
                            .iter()
                            .map(|r| {
                                LirVal::from_bits(func.vreg(r.vreg).ty, get_reg(&regs, r.vreg))
                            })
                            .collect();
                        self.mem.regions.truncate(stack_mark);
                        self.mem.next_stack = next_stack_mark;
                        return Ok(LirInterpResult::Return(out));
                    }
                    LirTerm::TailCall { callee, args } => {
                        let target_fid = resolve_callee(*callee, &regs, &self.addr_to_func)?;
                        cur_args = args
                            .iter()
                            .map(|a| {
                                LirVal::from_bits(func.vreg(a.vreg).ty, get_reg(&regs, a.vreg))
                            })
                            .collect();
                        self.mem.regions.truncate(stack_mark);
                        self.mem.next_stack = next_stack_mark;
                        fid = target_fid;
                        continue 'tail;
                    }
                    LirTerm::Trap(code) => {
                        self.mem.regions.truncate(stack_mark);
                        self.mem.next_stack = next_stack_mark;
                        return Ok(LirInterpResult::Trap(*code));
                    }
                    LirTerm::Unreachable => {
                        self.mem.regions.truncate(stack_mark);
                        self.mem.next_stack = next_stack_mark;
                        return Err(Error::Interp("executed unreachable terminator".to_string()));
                    }
                }
            }
        }
    }
}

/// Convenience helper: interprets `entry_name` in `module` with default configuration and no
/// external call handler.
///
/// # Errors
///
/// Returns an error if verification fails or execution encounters a runtime error.
pub fn interpret(module: &LirModule, entry_name: &str, args: &[LirVal]) -> Result<LirInterpResult> {
    let mut handler = NoopLirExternHandler;
    interpret_with_handler(
        module,
        entry_name,
        args,
        LirInterpConfig::default(),
        &mut handler,
    )
}

/// Convenience helper: interprets `entry_name` in `module` with explicit `config` and `handler`.
///
/// # Errors
///
/// Returns an error if verification fails or execution encounters a runtime error.
pub fn interpret_with_handler(
    module: &LirModule,
    entry_name: &str,
    args: &[LirVal],
    config: LirInterpConfig,
    handler: &mut dyn LirExternHandler,
) -> Result<LirInterpResult> {
    let mut interp = LirInterpreter::new(module, config)?;
    interp.run(entry_name, args, handler)
}

#[expect(
    clippy::indexing_slicing,
    reason = "verified virtual registers are always within `regs`"
)]
fn get_reg(regs: &[u64], v: VReg) -> u64 {
    regs[v.index()]
}

#[expect(
    clippy::indexing_slicing,
    reason = "verified virtual registers are always within `regs`"
)]
fn set_reg(regs: &mut [u64], v: VReg, val: u64) {
    regs[v.index()] = val;
}

fn resolve_callee(
    callee: LirCallee,
    regs: &[u64],
    addr_to_func: &HashMap<u64, LirFuncId>,
) -> Result<LirFuncId> {
    match callee {
        LirCallee::Direct(fid) => Ok(fid),
        LirCallee::Indirect(ptr_v) => {
            let addr = get_reg(regs, ptr_v);
            addr_to_func
                .get(&addr)
                .copied()
                .ok_or_else(|| Error::Interp(format!("invalid indirect callee address 0x{addr:x}")))
        }
    }
}

fn eval_addr(
    addr: AddrMode,
    regs: &[u64],
    slot_addrs: &HashMap<FrameSlotId, u64>,
    global_addrs: &HashMap<LirGlobalId, u64>,
    ptr_w: IntWidth,
) -> u64 {
    #[expect(
        clippy::cast_sign_loss,
        reason = "signed displacement added with two's-complement wrapping"
    )]
    let raw = match addr {
        AddrMode::BaseOffset { base, offset } => {
            get_reg(regs, base).wrapping_add(i64::from(offset) as u64)
        }
        AddrMode::FrameOffset { slot, offset } => {
            slot_addrs[&slot].wrapping_add(i64::from(offset) as u64)
        }
        AddrMode::GlobalOffset { global, offset } => {
            global_addrs[&global].wrapping_add(i64::from(offset) as u64)
        }
    };
    ptr_w.trunc(raw)
}

const fn mem_size_to_width(size: MemSize) -> IntWidth {
    match size {
        MemSize::B1 => IntWidth::I8,
        MemSize::B2 => IntWidth::I16,
        MemSize::B4 => IntWidth::I32,
        MemSize::B8 => IntWidth::I64,
    }
}

#[expect(
    clippy::cast_sign_loss,
    reason = "two's-complement wrapping semantics for signed integer operations"
)]
fn eval_int_bin(op: IntBinOp, w: IntWidth, lhs: u64, rhs: u64) -> Result<u64> {
    let l = w.trunc(lhs);
    let r = w.trunc(rhs);
    let shift_mask = u32::from(w.bits() - 1);
    let sh = u32::try_from(r).unwrap_or(0) & shift_mask;
    let res = match op {
        IntBinOp::Add => l.wrapping_add(r),
        IntBinOp::Sub => l.wrapping_sub(r),
        IntBinOp::Mul => l.wrapping_mul(r),
        IntBinOp::UDiv => {
            if r == 0 {
                return Err(Error::Interp("unsigned division by zero".to_string()));
            }
            l / r
        }
        IntBinOp::URem => {
            if r == 0 {
                return Err(Error::Interp("unsigned remainder by zero".to_string()));
            }
            l % r
        }
        IntBinOp::SDiv => {
            let sl = w.sext(l);
            let sr = w.sext(r);
            if sr == 0 {
                return Err(Error::Interp("signed division by zero".to_string()));
            }
            sl.wrapping_div(sr) as u64
        }
        IntBinOp::SRem => {
            let sl = w.sext(l);
            let sr = w.sext(r);
            if sr == 0 {
                return Err(Error::Interp("signed remainder by zero".to_string()));
            }
            sl.wrapping_rem(sr) as u64
        }
        IntBinOp::And => l & r,
        IntBinOp::Or => l | r,
        IntBinOp::Xor => l ^ r,
        IntBinOp::Shl => l.wrapping_shl(sh),
        IntBinOp::LShr => l.wrapping_shr(sh),
        IntBinOp::AShr => (w.sext(l) >> sh) as u64,
    };
    Ok(w.trunc(res))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "intentional bit-width narrowing for unary integer operations"
)]
fn eval_int_un(op: IntUnOp, w: IntWidth, src: u64) -> u64 {
    let v = w.trunc(src);
    let res = match op {
        IntUnOp::Neg => v.wrapping_neg(),
        IntUnOp::Not => !v,
        IntUnOp::Clz => match w {
            IntWidth::I8 => u64::from((v as u8).leading_zeros()),
            IntWidth::I16 => u64::from((v as u16).leading_zeros()),
            IntWidth::I32 => u64::from((v as u32).leading_zeros()),
            IntWidth::I64 => u64::from(v.leading_zeros()),
        },
        IntUnOp::Ctz => match w {
            IntWidth::I8 => u64::from((v as u8).trailing_zeros()),
            IntWidth::I16 => u64::from((v as u16).trailing_zeros()),
            IntWidth::I32 => u64::from((v as u32).trailing_zeros()),
            IntWidth::I64 => u64::from(v.trailing_zeros()),
        },
        IntUnOp::Popcnt => u64::from(v.count_ones()),
        IntUnOp::Bswap => match w {
            IntWidth::I8 => v,
            IntWidth::I16 => u64::from((v as u16).swap_bytes()),
            IntWidth::I32 => u64::from((v as u32).swap_bytes()),
            IntWidth::I64 => v.swap_bytes(),
        },
        IntUnOp::BitReverse => match w {
            IntWidth::I8 => u64::from((v as u8).reverse_bits()),
            IntWidth::I16 => u64::from((v as u16).reverse_bits()),
            IntWidth::I32 => u64::from((v as u32).reverse_bits()),
            IntWidth::I64 => v.reverse_bits(),
        },
    };
    w.trunc(res)
}

fn f32_minmax(a: f32, b: f32, is_min: bool) -> f32 {
    if a.is_nan() {
        b
    } else if b.is_nan() || a.total_cmp(&b).is_lt() == is_min {
        a
    } else {
        b
    }
}

fn f64_minmax(a: f64, b: f64, is_min: bool) -> f64 {
    if a.is_nan() {
        b
    } else if b.is_nan() || a.total_cmp(&b).is_lt() == is_min {
        a
    } else {
        b
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "f32 bits live in low 32 bits of u64"
)]
fn eval_float_bin(op: FloatBinOp, fk: LirFloatKind, lhs: u64, rhs: u64) -> u64 {
    match fk {
        LirFloatKind::F32 => {
            let a = f32::from_bits(lhs as u32);
            let b = f32::from_bits(rhs as u32);
            let r = match op {
                FloatBinOp::FAdd => a + b,
                FloatBinOp::FSub => a - b,
                FloatBinOp::FMul => a * b,
                FloatBinOp::FDiv => a / b,
                FloatBinOp::FMin => f32_minmax(a, b, true),
                FloatBinOp::FMax => f32_minmax(a, b, false),
            };
            u64::from(r.to_bits())
        }
        LirFloatKind::F64 => {
            let a = f64::from_bits(lhs);
            let b = f64::from_bits(rhs);
            let r = match op {
                FloatBinOp::FAdd => a + b,
                FloatBinOp::FSub => a - b,
                FloatBinOp::FMul => a * b,
                FloatBinOp::FDiv => a / b,
                FloatBinOp::FMin => f64_minmax(a, b, true),
                FloatBinOp::FMax => f64_minmax(a, b, false),
            };
            r.to_bits()
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "f32 bits live in low 32 bits of u64"
)]
fn eval_float_un(op: FloatUnOp, fk: LirFloatKind, src: u64) -> u64 {
    match fk {
        LirFloatKind::F32 => {
            let a = f32::from_bits(src as u32);
            let r = match op {
                FloatUnOp::FNeg => -a,
                FloatUnOp::FAbs => a.abs(),
                FloatUnOp::FSqrt => f32_sqrt(a),
            };
            u64::from(r.to_bits())
        }
        LirFloatKind::F64 => {
            let a = f64::from_bits(src);
            let r = match op {
                FloatUnOp::FNeg => -a,
                FloatUnOp::FAbs => a.abs(),
                FloatUnOp::FSqrt => f64_sqrt(a),
            };
            r.to_bits()
        }
    }
}

/// `#![no_std]` exact IEEE-754 round-to-nearest-even square root for `f64`
/// (handles normal and subnormal inputs identically to hardware `fsqrt`).
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "exact IEEE-754 integer square root constructs normalized f64 bit patterns"
)]
fn f64_sqrt(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1_u64 << 52) - 1);
    let (mut unbiased, mut sig) = if exp == 0 {
        let shift = frac.leading_zeros() - 11;
        (-1022 - (shift as i32), frac << shift)
    } else {
        (exp - 1023, (1_u64 << 52) | frac)
    };
    if (unbiased & 1) != 0 {
        sig <<= 1;
        unbiased -= 1;
    }
    let res_exp = (unbiased >> 1) + 1023;
    let q = (u128::from(sig) << 54).isqrt();
    // Exact IEEE-754 round-to-nearest-even: sqrt of a non-square never hits an exact midpoint.
    let rounded = u128::midpoint(q, q & 1) as u64;
    let res_frac = rounded & ((1_u64 << 52) - 1);
    let carry = rounded >> 53;
    f64::from_bits((((res_exp as u64) + carry) << 52) | res_frac)
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "f32 sqrt computed via exact-rounded f64 sqrt"
)]
fn f32_sqrt(x: f32) -> f32 {
    f64_sqrt(f64::from(x)) as f32
}

fn eval_int_cmp(pred: IntPred, w: IntWidth, lhs: u64, rhs: u64) -> bool {
    let l = w.trunc(lhs);
    let r = w.trunc(rhs);
    match pred {
        IntPred::Eq => l == r,
        IntPred::Ne => l != r,
        IntPred::ULt => l < r,
        IntPred::ULe => l <= r,
        IntPred::UGt => l > r,
        IntPred::UGe => l >= r,
        IntPred::SLt => w.sext(l) < w.sext(r),
        IntPred::SLe => w.sext(l) <= w.sext(r),
        IntPred::SGt => w.sext(l) > w.sext(r),
        IntPred::SGe => w.sext(l) >= w.sext(r),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::float_cmp,
    reason = "IEEE-754 comparison predicates intentionally evaluate exact floating-point equality"
)]
fn eval_float_cmp(pred: FloatPred, fk: LirFloatKind, lhs: u64, rhs: u64) -> bool {
    let (a, b) = match fk {
        LirFloatKind::F32 => (
            f64::from(f32::from_bits(lhs as u32)),
            f64::from(f32::from_bits(rhs as u32)),
        ),
        LirFloatKind::F64 => (f64::from_bits(lhs), f64::from_bits(rhs)),
    };
    let uno = a.is_nan() || b.is_nan();
    match pred {
        FloatPred::OEq => !uno && a == b,
        FloatPred::ONe => !uno && a != b,
        FloatPred::OLt => !uno && a < b,
        FloatPred::OLe => !uno && a <= b,
        FloatPred::OGt => !uno && a > b,
        FloatPred::OGe => !uno && a >= b,
        FloatPred::UEq => uno || a == b,
        FloatPred::UNe => uno || a != b,
        FloatPred::ULt => uno || a < b,
        FloatPred::ULe => uno || a <= b,
        FloatPred::UGt => uno || a > b,
        FloatPred::UGe => uno || a >= b,
        FloatPred::Ord => !uno,
        FloatPred::Uno => uno,
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "IEEE-754 int-to-float conversion intentionally rounds large 64-bit integers"
)]
fn eval_int_to_float(signed: bool, from: IntWidth, to: LirFloatKind, src: u64) -> u64 {
    match (signed, to) {
        (true, LirFloatKind::F32) => u64::from((from.sext(src) as f32).to_bits()),
        (true, LirFloatKind::F64) => (from.sext(src) as f64).to_bits(),
        (false, LirFloatKind::F32) => u64::from((from.trunc(src) as f32).to_bits()),
        (false, LirFloatKind::F64) => (from.trunc(src) as f64).to_bits(),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "IEEE-754 float-to-int conversion truncates toward zero"
)]
fn eval_float_to_int(signed: bool, from: LirFloatKind, to: IntWidth, src: u64) -> u64 {
    let val = match from {
        LirFloatKind::F32 => f64::from(f32::from_bits(src as u32)),
        LirFloatKind::F64 => f64::from_bits(src),
    };
    let bits = if signed {
        (val as i64) as u64
    } else {
        val as u64
    };
    to.trunc(bits)
}

#[expect(
    clippy::cast_sign_loss,
    reason = "signed min/max reinterprets two's-complement bit patterns"
)]
fn eval_atomic_rmw(op: AtomicRmwOp, w: IntWidth, old: u64, val: u64) -> u64 {
    let a = w.trunc(old);
    let b = w.trunc(val);
    let r = match op {
        AtomicRmwOp::Xchg => b,
        AtomicRmwOp::Add => a.wrapping_add(b),
        AtomicRmwOp::Sub => a.wrapping_sub(b),
        AtomicRmwOp::And => a & b,
        AtomicRmwOp::Nand => !(a & b),
        AtomicRmwOp::Or => a | b,
        AtomicRmwOp::Xor => a ^ b,
        AtomicRmwOp::SMax => w.sext(a).max(w.sext(b)) as u64,
        AtomicRmwOp::SMin => w.sext(a).min(w.sext(b)) as u64,
        AtomicRmwOp::UMax => a.max(b),
        AtomicRmwOp::UMin => a.min(b),
    };
    w.trunc(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AbiLocation, CallRet, FuncRetSpec, LirFunction, LirTarget, RegRole, allocate_registers,
        emit_object, finalize_frames,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::Linkage;

    #[test]
    fn f64_and_f32_sqrt_match_ieee754_on_subnormals_and_normals() {
        let f64_cases = [
            f64::from_bits(1), // smallest positive subnormal (even unbiased exp)
            f64::from_bits(2), // odd-exponent subnormal
            f64::from_bits(0x000f_ffff_ffff_ffff), // largest subnormal
            f64::MIN_POSITIVE, // smallest normal
            0.25,
            2.0,
            3.0,
            4.0,
            f64::from_bits(0x3fef_ffff_ffff_ffff), // 1.0 - 2^-53
            f64::MAX,
            0.0,
            -0.0,
            f64::INFINITY,
        ];
        for v in f64_cases {
            assert_eq!(
                f64_sqrt(v).to_bits(),
                v.sqrt().to_bits(),
                "f64_sqrt mismatch for 0x{:016x}",
                v.to_bits()
            );
        }
        assert!(f64_sqrt(-1.0).is_nan());
        assert!(f64_sqrt(f64::NAN).is_nan());

        let f32_cases = [
            f32::from_bits(1),
            f32::from_bits(2),
            f32::from_bits(0x007f_ffff),
            f32::MIN_POSITIVE,
            2.0_f32,
            3.0_f32,
            f32::MAX,
            0.0_f32,
            -0.0_f32,
            f32::INFINITY,
        ];
        for v in f32_cases {
            assert_eq!(
                f32_sqrt(v).to_bits(),
                v.sqrt().to_bits(),
                "f32_sqrt mismatch for 0x{:08x}",
                v.to_bits()
            );
        }
        assert!(f32_sqrt(-1.0_f32).is_nan());
        assert!(f32_sqrt(f32::NAN).is_nan());
    }

    #[test]
    fn ptr_const_int_and_switch_table_use_target_pointer_width() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for (target, raw_const, expected_ptr, case_key) in [
            (
                LirTarget::Cr16Elf,
                0x1_0000_0042_u64,
                0x42_u64,
                0x2_0000_0042_i64,
            ),
            (
                LirTarget::H8300Elf,
                0x0001_0042_u64,
                0x42_u64,
                0x0002_0042_i64,
            ),
        ] {
            let mut module = LirModule::new(target);
            let name = module.intern("ptr_const_switch").unwrap();
            let mut func = LirFunction::new(name, Linkage::External, sp);
            let ret_reg = target.gpr_ret_regs().first().copied().unwrap();
            func.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: AbiLocation::Reg(ret_reg),
            });
            let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let miss_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let entry = func.add_block(None, sp).unwrap();
            let hit_bb = func.add_block(None, sp).unwrap();
            let miss_bb = func.add_block(None, sp).unwrap();
            func.entry = Some(entry);
            func.append_inst(
                entry,
                LirInstKind::ConstInt {
                    dst: ptr_v,
                    value: raw_const,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(
                entry,
                LirTerm::SwitchTable {
                    scrutinee: ptr_v,
                    default_bb: miss_bb,
                    cases: vec![(case_key, hit_bb)],
                },
            );
            func.set_terminator(
                hit_bb,
                LirTerm::Return(vec![CallRet {
                    vreg: ptr_v,
                    loc: AbiLocation::Reg(ret_reg),
                }]),
            );
            func.append_inst(
                miss_bb,
                LirInstKind::ConstInt {
                    dst: miss_v,
                    value: 0,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(
                miss_bb,
                LirTerm::Return(vec![CallRet {
                    vreg: miss_v,
                    loc: AbiLocation::Reg(ret_reg),
                }]),
            );
            module.add_func(func).unwrap();

            // Interpreter must truncate both ConstInt(Ptr) and SwitchTable(Ptr) to target ptr width.
            let res = interpret(&module, "ptr_const_switch", &[]).unwrap();
            assert_eq!(
                res,
                LirInterpResult::Return(vec![LirVal::Ptr(expected_ptr)])
            );

            // Generic backend lowering must also handle SwitchTable(Ptr) cleanly.
            allocate_registers(&mut module).unwrap();
            finalize_frames(&mut module).unwrap();
            let obj = emit_object(&module, target.default_format()).unwrap();
            assert!(obj.sections().next().is_some());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies PtrAdd, PtrAddImm, and eval_addr wrapping across 8-, 16-, and 32-bit targets"
    )]
    fn ptr_arithmetic_and_eval_addr_truncate_to_target_pointer_width() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for (target, mask, off_ty) in [
            (LirTarget::Mcs48Elf, 0xff_u64, LirType::I8),
            (LirTarget::H8300Elf, 0xffff_u64, LirType::I16),
            (LirTarget::X86Linux, 0xffff_ffff_u64, LirType::I32),
        ] {
            let mut module = LirModule::new(target);
            let gname = module.intern("g").unwrap();
            let gid = module
                .add_global(crate::model::LirGlobal {
                    name: gname,
                    linkage: Linkage::External,
                    section: crate::model::LirSection::Data,
                    size: 1,
                    align: 1,
                    items: Some(vec![LirDataItem::Bytes(vec![0x2A])]),
                    span: sp,
                })
                .unwrap();

            let ret_reg = target.gpr_ret_regs().first().copied().unwrap();

            // 1. PtrAddImm(4, -8) wraps modulo target pointer width.
            let fn1_name = module.intern("wrap_imm").unwrap();
            let mut f1 = LirFunction::new(fn1_name, Linkage::External, sp);
            f1.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: AbiLocation::Reg(ret_reg),
            });
            let p4 = f1.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let pwrap = f1.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let bb1 = f1.add_block(None, sp).unwrap();
            f1.entry = Some(bb1);
            f1.append_inst(bb1, LirInstKind::ConstInt { dst: p4, value: 4 }, sp)
                .unwrap();
            f1.append_inst(
                bb1,
                LirInstKind::PtrAddImm {
                    dst: pwrap,
                    base: p4,
                    offset: -8,
                },
                sp,
            )
            .unwrap();
            f1.set_terminator(
                bb1,
                LirTerm::Return(vec![CallRet {
                    vreg: pwrap,
                    loc: AbiLocation::Reg(ret_reg),
                }]),
            );
            module.add_func(f1).unwrap();

            // 2. PtrAdd(mask - 3, +8) wraps past 2^N back to 4.
            let fn2_name = module.intern("wrap_reg").unwrap();
            let mut f2 = LirFunction::new(fn2_name, Linkage::External, sp);
            f2.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: AbiLocation::Reg(ret_reg),
            });
            let pmax = f2.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let off8 = f2.add_vreg(off_ty, RegRole::General).unwrap();
            let pwrap2 = f2.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let bb2 = f2.add_block(None, sp).unwrap();
            f2.entry = Some(bb2);
            f2.append_inst(
                bb2,
                LirInstKind::ConstInt {
                    dst: pmax,
                    value: mask - 3,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2,
                LirInstKind::ConstInt {
                    dst: off8,
                    value: 8,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2,
                LirInstKind::PtrAdd {
                    dst: pwrap2,
                    base: pmax,
                    offset: off8,
                },
                sp,
            )
            .unwrap();
            f2.set_terminator(
                bb2,
                LirTerm::Return(vec![CallRet {
                    vreg: pwrap2,
                    loc: AbiLocation::Reg(ret_reg),
                }]),
            );
            module.add_func(f2).unwrap();

            // 3. eval_addr wraps BaseOffset across 2^N: `(g_addr - 0x20) + 0x20 == g_addr`
            //    even when `g_addr < 0x20` on 8-bit targets (wrapping through 0xFF -> 0x00).
            let fn3_name = module.intern("wrap_ea").unwrap();
            let mut f3 = LirFunction::new(fn3_name, Linkage::External, sp);
            f3.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(ret_reg),
            });
            let gp = f3.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let shifted = f3.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let val_new = f3.add_vreg(LirType::I8, RegRole::General).unwrap();
            let loaded = f3.add_vreg(LirType::I8, RegRole::General).unwrap();
            let bb3 = f3.add_block(None, sp).unwrap();
            f3.entry = Some(bb3);
            f3.append_inst(
                bb3,
                LirInstKind::GlobalAddr {
                    dst: gp,
                    global: gid,
                },
                sp,
            )
            .unwrap();
            f3.append_inst(
                bb3,
                LirInstKind::PtrAddImm {
                    dst: shifted,
                    base: gp,
                    offset: -0x20,
                },
                sp,
            )
            .unwrap();
            f3.append_inst(
                bb3,
                LirInstKind::ConstInt {
                    dst: val_new,
                    value: 0x5B,
                },
                sp,
            )
            .unwrap();
            f3.append_inst(
                bb3,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: shifted,
                        offset: 0x20,
                    },
                    val: val_new,
                    size: MemSize::B1,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f3.append_inst(
                bb3,
                LirInstKind::Load {
                    dst: loaded,
                    addr: AddrMode::BaseOffset {
                        base: shifted,
                        offset: 0x20,
                    },
                    size: MemSize::B1,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f3.set_terminator(
                bb3,
                LirTerm::Return(vec![CallRet {
                    vreg: loaded,
                    loc: AbiLocation::Reg(ret_reg),
                }]),
            );
            module.add_func(f3).unwrap();

            assert_eq!(
                interpret(&module, "wrap_imm", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::Ptr(4_u64.wrapping_sub(8) & mask)])
            );
            assert_eq!(
                interpret(&module, "wrap_reg", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::Ptr(4)])
            );
            assert_eq!(
                interpret(&module, "wrap_ea", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I8(0x5B)])
            );
        }
    }
}

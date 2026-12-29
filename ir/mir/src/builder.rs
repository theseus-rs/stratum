//! Ergonomic builder for constructing verified MIR functions and CFG blocks.

use crate::alloc_prelude::*;
use crate::inst::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic,
    MemFlags, Terminator, UnOp,
};
use crate::model::{
    BlockId, FuncId, GlobalId, MirModule, StackSlot, StackSlotId, ValueId, synthetic_span,
};
use crate::types::{IntBits, MirType, MirTypeId, StructField};
use crate::value::ConstValue;
use stratum_diagnostics::Span;

/// Stateful instruction/block builder targeting one [`MirFunction`](crate::MirFunction) inside a
/// [`MirModule`].
#[derive(Debug)]
pub struct FuncBuilder<'a> {
    module: &'a mut MirModule,
    func: FuncId,
    current_block: BlockId,
    span: Span,
}

impl<'a> FuncBuilder<'a> {
    /// Creates a builder targeting `func` inside `module`.
    ///
    /// If `func` has no entry block yet, an entry block is created automatically with block
    /// parameters matching `func.sig`'s parameter list.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if arena allocation fails, or
    /// [`Error::Verify`](crate::Error::Verify) if `func.sig` is not a [`MirType::Func`].
    pub fn new(module: &'a mut MirModule, func: FuncId) -> crate::Result<Self> {
        let sig = module.func(func).sig;
        if !matches!(module.ty(sig), MirType::Func { .. }) {
            return Err(crate::Error::Verify(
                "function signature must be MirType::Func".to_string(),
            ));
        }
        let span = module.func(func).span;
        let entry = if let Some(entry) = module.func(func).entry {
            entry
        } else {
            let params = module.func_sig_params(sig).to_vec();
            let entry_name = module.intern("entry")?;
            let f = module.func_mut(func);
            let bb = f.add_block(Some(entry_name), span)?;
            for pty in params {
                let _ = f.add_block_param(bb, pty)?;
            }
            f.entry = Some(bb);
            bb
        };
        Ok(Self {
            module,
            func,
            current_block: entry,
            span,
        })
    }

    /// Returns a shared reference to the owning module.
    #[must_use]
    pub const fn module(&self) -> &MirModule {
        self.module
    }

    /// Returns a mutable reference to the owning module.
    #[must_use]
    pub const fn module_mut(&mut self) -> &mut MirModule {
        self.module
    }

    /// Returns the target function id.
    #[must_use]
    pub const fn func_id(&self) -> FuncId {
        self.func
    }

    /// Returns the entry block's parameter [`ValueId`]s (the function parameters).
    #[must_use]
    pub fn entry_params(&self) -> Vec<ValueId> {
        self.module
            .func(self.func)
            .entry
            .map_or_else(Vec::new, |bb| {
                self.module.func(self.func).block(bb).params.clone()
            })
    }

    /// Sets the source span stamped onto subsequently emitted instructions and blocks.
    pub const fn set_span(&mut self, span: Span) {
        self.span = span;
    }

    /// Returns the current source span.
    #[must_use]
    pub const fn span(&self) -> Span {
        self.span
    }

    /// Switches insertion to `block`.
    pub const fn switch_to(&mut self, block: BlockId) {
        self.current_block = block;
    }

    /// Returns the currently selected insertion block.
    #[must_use]
    pub const fn current_block(&self) -> BlockId {
        self.current_block
    }

    /// Returns `true` if the current block already has a terminator.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.module
            .func(self.func)
            .block(self.current_block)
            .terminator
            .is_some()
    }

    /// Creates a new basic block with an optional name hint.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if block allocation fails.
    pub fn create_block(&mut self, name: Option<&str>) -> crate::Result<BlockId> {
        let sym = match name {
            Some(n) => Some(self.module.intern(n)?),
            None => None,
        };
        let span = self.span;
        self.module.func_mut(self.func).add_block(sym, span)
    }

    /// Appends a typed SSA parameter to `block`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if value allocation fails.
    pub fn add_block_param(&mut self, block: BlockId, ty: MirTypeId) -> crate::Result<ValueId> {
        self.module.func_mut(self.func).add_block_param(block, ty)
    }

    /// Allocates a function-scoped [`StackSlot`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if slot allocation fails.
    pub fn add_slot(
        &mut self,
        name: Option<&str>,
        ty: MirTypeId,
        align: Option<u32>,
    ) -> crate::Result<StackSlotId> {
        let sym = match name {
            Some(n) => Some(self.module.intern(n)?),
            None => None,
        };
        let span = self.span;
        self.module.func_mut(self.func).add_slot(StackSlot {
            name: sym,
            ty,
            align,
            span,
        })
    }

    /// Emits a value-producing instruction into the current block and returns its [`ValueId`].
    ///
    /// # Errors
    ///
    /// Returns an error if arena allocation fails.
    pub fn emit_val(&mut self, kind: InstKind, ty: MirTypeId) -> crate::Result<ValueId> {
        let bb = self.current_block;
        let span = self.span;
        let func = self.module.func_mut(self.func);
        let inst_id = func.insts.alloc(crate::model::InstData {
            kind,
            result: None,
            span,
        })?;
        let val = func.values.alloc(crate::model::ValueData {
            ty,
            def: crate::model::ValueDef::Inst(inst_id),
        })?;
        func.inst_mut(inst_id).result = Some(val);
        func.block_mut(bb).insts.push(inst_id);
        Ok(val)
    }

    /// Emits a void instruction into the current block.
    ///
    /// # Errors
    ///
    /// Returns an error if arena allocation fails.
    pub fn emit_void(&mut self, kind: InstKind) -> crate::Result<()> {
        let bb = self.current_block;
        let span = self.span;
        let _ = self
            .module
            .func_mut(self.func)
            .append_inst(bb, kind, None, span)?;
        Ok(())
    }

    /// Sets the terminator of the current block.
    ///
    /// # Errors
    ///
    /// Currently infallible; returns `Ok(())` for builder call-chain consistency.
    pub fn terminate(&mut self, term: Terminator) -> crate::Result<()> {
        self.module
            .func_mut(self.func)
            .set_terminator(self.current_block, term);
        Ok(())
    }

    /// Materializes a constant value and infers its [`MirTypeId`].
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn const_val(&mut self, val: ConstValue) -> crate::Result<ValueId> {
        let ty = const_value_type(self.module, &val)?;
        self.emit_val(InstKind::Const(val), ty)
    }

    /// Emits an integer constant `i<bits>`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn const_int(&mut self, bits: IntBits, value: u128) -> crate::Result<ValueId> {
        self.const_val(ConstValue::int(bits, value))
    }

    /// Emits a binary op with result type equal to `lhs`'s type.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn binary(&mut self, op: BinOp, lhs: ValueId, rhs: ValueId) -> crate::Result<ValueId> {
        let ty = self.module.func(self.func).value_ty(lhs);
        self.emit_val(InstKind::Binary { op, lhs, rhs }, ty)
    }

    /// Emits a unary op with result type equal to `operand`'s type.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn unary(&mut self, op: UnOp, operand: ValueId) -> crate::Result<ValueId> {
        let ty = self.module.func(self.func).value_ty(operand);
        self.emit_val(InstKind::Unary { op, operand }, ty)
    }

    /// Emits a comparison producing `i1` (or `vec<N x i1>` for vector operands).
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn cmp(&mut self, op: CmpOp, lhs: ValueId, rhs: ValueId) -> crate::Result<ValueId> {
        let lhs_ty = self.module.func(self.func).value_ty(lhs);
        let i1_ty = self.module.ty_i1()?;
        let res_ty = match self.module.ty(lhs_ty) {
            MirType::Vector { lanes, .. } => {
                let lanes = *lanes;
                self.module
                    .intern_type(MirType::Vector { elem: i1_ty, lanes })?
            }
            _ => i1_ty,
        };
        self.emit_val(InstKind::Cmp { op, lhs, rhs }, res_ty)
    }

    /// Emits a `select` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn select(
        &mut self,
        cond: ValueId,
        then_val: ValueId,
        else_val: ValueId,
    ) -> crate::Result<ValueId> {
        let ty = self.module.func(self.func).value_ty(then_val);
        self.emit_val(
            InstKind::Select {
                cond,
                then_val,
                else_val,
            },
            ty,
        )
    }

    /// Emits an explicit cast instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn cast(&mut self, op: CastOp, val: ValueId, to: MirTypeId) -> crate::Result<ValueId> {
        self.emit_val(InstKind::Cast { op, val, to }, to)
    }

    /// Emits `stack_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn stack_addr(&mut self, slot: StackSlotId) -> crate::Result<ValueId> {
        let ptr_ty = self.module.ty_ptr()?;
        self.emit_val(InstKind::StackAddr(slot), ptr_ty)
    }

    /// Emits `global_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn global_addr(&mut self, global: GlobalId) -> crate::Result<ValueId> {
        let ptr_ty = self.module.ty_ptr()?;
        self.emit_val(InstKind::GlobalAddr(global), ptr_ty)
    }

    /// Emits `func_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn func_addr(&mut self, func: FuncId) -> crate::Result<ValueId> {
        let ptr_ty = self.module.ty_ptr()?;
        self.emit_val(InstKind::FuncAddr(func), ptr_ty)
    }

    /// Emits `field_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn field_addr(
        &mut self,
        base: ValueId,
        record_ty: MirTypeId,
        field: usize,
    ) -> crate::Result<ValueId> {
        let ptr_ty = self.module.ty_ptr()?;
        self.emit_val(
            InstKind::FieldAddr {
                base,
                record_ty,
                field,
            },
            ptr_ty,
        )
    }

    /// Emits `elem_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn elem_addr(
        &mut self,
        base: ValueId,
        elem_ty: MirTypeId,
        index: ValueId,
    ) -> crate::Result<ValueId> {
        let ptr_ty = self.module.ty_ptr()?;
        self.emit_val(
            InstKind::ElemAddr {
                base,
                elem_ty,
                index,
            },
            ptr_ty,
        )
    }

    /// Emits a `load` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn load(&mut self, ptr: ValueId, ty: MirTypeId, flags: MemFlags) -> crate::Result<ValueId> {
        self.emit_val(InstKind::Load { ptr, ty, flags }, ty)
    }

    /// Emits a `store` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn store(&mut self, ptr: ValueId, val: ValueId, flags: MemFlags) -> crate::Result<()> {
        self.emit_void(InstKind::Store { ptr, val, flags })
    }

    /// Emits an `atomic_load` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn atomic_load(
        &mut self,
        ptr: ValueId,
        ty: MirTypeId,
        ordering: AtomicOrdering,
    ) -> crate::Result<ValueId> {
        self.emit_val(InstKind::AtomicLoad { ptr, ty, ordering }, ty)
    }

    /// Emits an `atomic_store` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn atomic_store(
        &mut self,
        ptr: ValueId,
        val: ValueId,
        ordering: AtomicOrdering,
    ) -> crate::Result<()> {
        self.emit_void(InstKind::AtomicStore { ptr, val, ordering })
    }

    /// Emits an `atomic_rmw` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn atomic_rmw(
        &mut self,
        op: AtomicRmwOp,
        ptr: ValueId,
        val: ValueId,
        ordering: AtomicOrdering,
    ) -> crate::Result<ValueId> {
        let ty = self.module.func(self.func).value_ty(val);
        self.emit_val(
            InstKind::AtomicRmw {
                op,
                ptr,
                val,
                ordering,
            },
            ty,
        )
    }

    /// Emits an `atomic_cmpxchg` instruction returning `{ T, i1 }`.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn atomic_cmpxchg(
        &mut self,
        ptr: ValueId,
        expected: ValueId,
        desired: ValueId,
        success: AtomicOrdering,
        failure: AtomicOrdering,
        weak: bool,
    ) -> crate::Result<ValueId> {
        let val_ty = self.module.func(self.func).value_ty(expected);
        let i1_ty = self.module.ty_i1()?;
        let res_ty = self.module.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: val_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i1_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        self.emit_val(
            InstKind::AtomicCmpXchg {
                ptr,
                expected,
                desired,
                success,
                failure,
                weak,
            },
            res_ty,
        )
    }

    /// Emits a direct or indirect `call` instruction.
    ///
    /// # Errors
    ///
    /// Returns an error if callee signature lookup or arena allocation fails.
    pub fn call(
        &mut self,
        callee: Callee,
        args: Vec<ValueId>,
        tail: bool,
    ) -> crate::Result<Option<ValueId>> {
        let sig_ty = match callee {
            Callee::Direct(fid) => self.module.func(fid).sig,
            Callee::Indirect { sig, .. } => sig,
        };
        let ret_ty = match self.module.ty(sig_ty) {
            MirType::Func { ret, .. } => *ret,
            _ => {
                return Err(crate::Error::Verify(
                    "call target signature is not MirType::Func".to_string(),
                ));
            }
        };
        if matches!(self.module.ty(ret_ty), MirType::Void) {
            self.emit_void(InstKind::Call { callee, args, tail })?;
            Ok(None)
        } else {
            Ok(Some(
                self.emit_val(InstKind::Call { callee, args, tail }, ret_ty)?,
            ))
        }
    }

    /// Emits a built-in intrinsic call.
    ///
    /// # Errors
    ///
    /// Returns an error on arena allocation failure.
    pub fn call_intrinsic(
        &mut self,
        intrinsic: Intrinsic,
        args: Vec<ValueId>,
        result_ty: Option<MirTypeId>,
    ) -> crate::Result<Option<ValueId>> {
        if let Some(ty) = result_ty {
            Ok(Some(self.emit_val(
                InstKind::CallIntrinsic { intrinsic, args },
                ty,
            )?))
        } else {
            self.emit_void(InstKind::CallIntrinsic { intrinsic, args })?;
            Ok(None)
        }
    }

    /// Emits an unconditional jump.
    ///
    /// # Errors
    ///
    /// Returns an error if no block is selected.
    pub fn jump(&mut self, block: BlockId, args: Vec<ValueId>) -> crate::Result<()> {
        self.terminate(Terminator::Jump(BlockTarget::with_args(block, args)))
    }

    /// Emits a conditional branch.
    ///
    /// # Errors
    ///
    /// Returns an error if no block is selected.
    pub fn branch(
        &mut self,
        cond: ValueId,
        then_target: BlockTarget,
        else_target: BlockTarget,
    ) -> crate::Result<()> {
        self.terminate(Terminator::Branch {
            cond,
            then_target,
            else_target,
        })
    }

    /// Emits a `return` terminator.
    ///
    /// # Errors
    ///
    /// Currently infallible; returns `Ok(())` for builder call-chain consistency.
    pub fn ret(&mut self, val: Option<ValueId>) -> crate::Result<()> {
        self.terminate(Terminator::Return(val))
    }
}

/// Computes the canonical [`MirTypeId`] of a [`ConstValue`].
///
/// # Errors
///
/// Returns [`Error::Arena`](crate::Error::Arena) if type interning fails.
pub fn const_value_type(module: &mut MirModule, val: &ConstValue) -> crate::Result<MirTypeId> {
    match val {
        ConstValue::Int { bits, .. } => module.ty_int(*bits),
        ConstValue::Float32(_) => module.ty_float(crate::types::FloatKind::F32),
        ConstValue::Float64(_) => module.ty_float(crate::types::FloatKind::F64),
        ConstValue::Float128(_) => module.ty_float(crate::types::FloatKind::F128),
        ConstValue::NullPtr | ConstValue::FuncAddr(_) | ConstValue::GlobalAddr { .. } => {
            module.ty_ptr()
        }
        ConstValue::Zero(ty)
        | ConstValue::Undef(ty)
        | ConstValue::Aggregate { ty, .. }
        | ConstValue::Union { ty, .. } => Ok(*ty),
        ConstValue::Bytes(bytes) => {
            let elem = module.ty_int(IntBits::I8)?;
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            module.intern_type(MirType::Array { elem, len })
        }
    }
}

/// Convenience helper returning a default span when none is available.
#[must_use]
pub const fn default_span() -> Span {
    synthetic_span()
}

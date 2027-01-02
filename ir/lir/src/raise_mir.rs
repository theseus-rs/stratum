//! Raising from [`LirModule`] back into a verified [`MirModule`].
//!
//! Because LIR is non-SSA (virtual registers may be reassigned across blocks or after register
//! allocation), each LIR `VReg` is materialized as a typed MIR `StackSlot`. The resulting MIR
//! passes `stratum_mir::verify_module` unconditionally and can be promoted back into SSA via
//! `stratum_mir::optimize(..., OptLevel::O1)`.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::frame::FrameSlotId;
use crate::inst::{
    AddrMode, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp, IntWidth, LirCallee,
    LirDataItem, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, VReg,
};
use crate::model::{LirBlockId, LirFuncId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::LirTarget;
use stratum_diagnostics::Span;
use stratum_mir::{
    BinOp, BlockId, BlockTarget, Callee, CastOp, CmpOp, ConstValue, FloatKind, FuncId, GlobalId,
    GlobalVar, InstKind, IntBits, Intrinsic, MemFlags, MirFunction, MirModule, MirType, MirTypeId,
    StackSlot, StackSlotId, StructField, Terminator, UnOp, ValueId,
};
use stratum_utils::HashMap;

/// Raises a verified [`LirModule`] back into a verified [`MirModule`].
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "reconstructs globals, signatures, frames, blocks, instructions, and terminators; all global/function ids are pre-registered"
)]
pub(crate) fn raise_lir_to_mir(lir: &LirModule) -> Result<MirModule> {
    crate::verify::verify_module(lir)?;

    let dl = lir.target().data_layout();
    let mut mir = MirModule::with_data_layout(dl);

    // Pre-register functions first so global relocations referencing functions resolve cleanly.
    let mut func_map: HashMap<LirFuncId, FuncId> = HashMap::default();
    let mut func_sigs: HashMap<LirFuncId, MirTypeId> = HashMap::default();
    let mut func_rets: HashMap<LirFuncId, MirTypeId> = HashMap::default();
    for (lfid, lfunc) in lir.funcs() {
        let mut param_tys = Vec::with_capacity(lfunc.params.len());
        for p in &lfunc.params {
            param_tys.push(mir_type_of(&mut mir, lfunc.vreg(p.vreg).ty)?);
        }
        let ret_ty = match lfunc.returns.as_slice() {
            [] => mir.ty_void()?,
            [one] => mir_type_of(&mut mir, one.ty)?,
            _ => return Err(Error::Unsupported("multi-value return raising to MIR")),
        };
        let sig = mir.intern_type(MirType::Func {
            params: param_tys,
            ret: ret_ty,
            variadic: lfunc.variadic,
        })?;
        let name = mir.intern(lir.resolve(lfunc.name)?)?;
        let fid = mir.add_func(MirFunction::new(name, sig, lfunc.linkage, lfunc.span))?;
        func_map.insert(lfid, fid);
        func_sigs.insert(lfid, sig);
        func_rets.insert(lfid, ret_ty);
    }

    // Pre-register globals with byte-array or packed-struct types matching committed data items.
    let mut global_map: HashMap<LirGlobalId, GlobalId> = HashMap::default();
    let i8_ty = mir.ty_int(IntBits::I8)?;
    let ptr_ty = mir.ty_ptr()?;
    for (lgid, lglobal) in lir.globals() {
        let gty = match &lglobal.items {
            Some(items)
                if items
                    .iter()
                    .any(|it| matches!(it, LirDataItem::Reloc { .. })) =>
            {
                let mut fields = Vec::with_capacity(items.len());
                for item in items {
                    let fty = match item {
                        LirDataItem::Bytes(b) => mir.intern_type(MirType::Array {
                            elem: i8_ty,
                            len: u64::try_from(b.len()).unwrap_or(0),
                        })?,
                        LirDataItem::Zero(n) => mir.intern_type(MirType::Array {
                            elem: i8_ty,
                            len: *n,
                        })?,
                        LirDataItem::Reloc {
                            target,
                            addend,
                            width,
                        } => {
                            if *width != dl.pointer_bytes {
                                return Err(Error::Unsupported(
                                    "non-pointer-width global relocation raising to MIR",
                                ));
                            }
                            if matches!(target, LirSymbolRef::Func(_)) && *addend != 0 {
                                return Err(Error::Unsupported(
                                    "function pointer relocation with non-zero addend raising to MIR",
                                ));
                            }
                            ptr_ty
                        }
                    };
                    fields.push(StructField {
                        name: None,
                        ty: fty,
                        bit_width: None,
                    });
                }
                mir.intern_type(MirType::Struct {
                    name: None,
                    fields,
                    packed: true,
                })?
            }
            _ => mir.intern_type(MirType::Array {
                elem: i8_ty,
                len: lglobal.size,
            })?,
        };
        let name = mir.intern(lir.resolve(lglobal.name)?)?;
        let gvar = GlobalVar {
            name,
            ty: gty,
            linkage: lglobal.linkage,
            is_const: lglobal.section == LirSection::RoData,
            thread_local: matches!(lglobal.section, LirSection::TData | LirSection::TBss),
            align: Some(lglobal.align),
            init: None,
            span: lglobal.span,
        };
        let gid = mir.add_global(gvar)?;
        global_map.insert(lgid, gid);
    }

    // Populate global initializers now that every GlobalId and FuncId exists.
    for (lgid, lglobal) in lir.globals() {
        let Some(items) = &lglobal.items else {
            continue;
        };
        let mgid = global_map[&lgid];
        let gty = mir.global(mgid).ty;
        let init = if items
            .iter()
            .any(|it| matches!(it, LirDataItem::Reloc { .. }))
        {
            let mut elems = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    LirDataItem::Bytes(b) => elems.push(ConstValue::Bytes(b.clone())),
                    LirDataItem::Zero(n) => {
                        let aty = mir.intern_type(MirType::Array {
                            elem: i8_ty,
                            len: *n,
                        })?;
                        elems.push(ConstValue::Zero(aty));
                    }
                    LirDataItem::Reloc { target, addend, .. } => match target {
                        LirSymbolRef::Global(g) => elems.push(ConstValue::GlobalAddr {
                            global: global_map[g],
                            offset: *addend,
                        }),
                        LirSymbolRef::Func(f) => elems.push(ConstValue::FuncAddr(func_map[f])),
                    },
                }
            }
            ConstValue::Aggregate {
                ty: gty,
                elements: elems,
            }
        } else if items.iter().all(|it| matches!(it, LirDataItem::Zero(_))) {
            ConstValue::Zero(gty)
        } else {
            let mut raw = Vec::with_capacity(usize::try_from(lglobal.size).unwrap_or(0));
            for item in items {
                if let LirDataItem::Bytes(b) = item {
                    raw.extend_from_slice(b);
                } else {
                    raw.resize(raw.len() + usize::try_from(item.byte_len()).unwrap_or(0), 0);
                }
            }
            ConstValue::Bytes(raw)
        };
        mir.global_mut(mgid).init = Some(init);
    }

    // Raise function bodies.
    for (lfid, lfunc) in lir.funcs() {
        let Some(entry_lbb) = lfunc.entry else {
            continue;
        };
        let mfid = func_map[&lfid];
        let ret_ty = func_rets[&lfid];
        raise_function(
            lir,
            &mut mir,
            lfunc,
            entry_lbb,
            mfid,
            ret_ty,
            &global_map,
            &func_map,
            &func_sigs,
            &func_rets,
        )?;
    }

    stratum_mir::verify_module(&mir)?;
    Ok(mir)
}

fn mir_type_of(mir: &mut MirModule, ty: LirType) -> Result<MirTypeId> {
    Ok(match ty {
        LirType::I8 => mir.ty_int(IntBits::I8)?,
        LirType::I16 => mir.ty_int(IntBits::I16)?,
        LirType::I32 => mir.ty_int(IntBits::I32)?,
        LirType::I64 => mir.ty_int(IntBits::I64)?,
        LirType::F32 => mir.ty_float(FloatKind::F32)?,
        LirType::F64 => mir.ty_float(FloatKind::F64)?,
        LirType::Ptr => mir.ty_ptr()?,
    })
}

const fn int_bits_of(w: IntWidth) -> IntBits {
    match w {
        IntWidth::I8 => IntBits::I8,
        IntWidth::I16 => IntBits::I16,
        IntWidth::I32 => IntBits::I32,
        IntWidth::I64 => IntBits::I64,
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::indexing_slicing,
    reason = "raises all frame slots, vregs, blocks, instructions, and terminators into verified MIR; all block/vreg ids are pre-registered"
)]
fn raise_function(
    lir: &LirModule,
    mir: &mut MirModule,
    lfunc: &LirFunction,
    entry_lbb: LirBlockId,
    mfid: FuncId,
    ret_ty: MirTypeId,
    global_map: &HashMap<LirGlobalId, GlobalId>,
    func_map: &HashMap<LirFuncId, FuncId>,
    func_sigs: &HashMap<LirFuncId, MirTypeId>,
    func_rets: &HashMap<LirFuncId, MirTypeId>,
) -> Result<()> {
    let i1_ty = mir.ty_i1()?;
    let i8_ty = mir.ty_int(IntBits::I8)?;
    let i64_ty = mir.ty_i64()?;
    let ptr_ty = mir.ty_ptr()?;

    // Map each LIR FrameSlot -> MIR StackSlot ([i8; slot.size]).
    let mut frame_slots: HashMap<FrameSlotId, StackSlotId> = HashMap::default();
    for (fsid, fslot) in lfunc.frame.iter() {
        let arr_ty = mir.intern_type(MirType::Array {
            elem: i8_ty,
            len: u64::from(fslot.size),
        })?;
        let sname = match fslot.name {
            Some(sym) => Some(mir.intern(lir.resolve(sym)?)?),
            None => None,
        };
        let mir_slot = mir.func_mut(mfid).add_slot(StackSlot {
            name: sname,
            ty: arr_ty,
            align: Some(fslot.align),
            span: fslot.span,
        })?;
        frame_slots.insert(fsid, mir_slot);
    }

    // Map each LIR VReg -> typed MIR StackSlot so arbitrary non-SSA LIR is valid MIR.
    let mut vreg_slots: HashMap<VReg, (StackSlotId, MirTypeId)> = HashMap::default();
    for (vid, vdata) in &lfunc.vregs {
        let mty = mir_type_of(mir, vdata.ty)?;
        let mir_slot = mir.func_mut(mfid).add_slot(StackSlot {
            name: None,
            ty: mty,
            align: None,
            span: lfunc.span,
        })?;
        vreg_slots.insert(vid, (mir_slot, mty));
    }

    // Allocate MIR blocks matching LIR block IDs.
    let mut block_map: HashMap<LirBlockId, BlockId> = HashMap::default();
    for (lbid, lbb) in &lfunc.blocks {
        let bname = match lbb.name {
            Some(sym) => Some(mir.intern(lir.resolve(sym)?)?),
            None => None,
        };
        let mir_bb = mir.func_mut(mfid).add_block(bname, lbb.span)?;
        if lbid == entry_lbb {
            mir.func_mut(mfid).entry = Some(mir_bb);
        }
        block_map.insert(lbid, mir_bb);
    }

    let mut ctx = FnRaiseCtx {
        mir,
        target: lir.target(),
        lfunc,
        mfid,
        ret_ty,
        global_map,
        func_map,
        func_sigs,
        func_rets,
        frame_slots: &frame_slots,
        vreg_slots: &vreg_slots,
        block_map: &block_map,
        i1_ty,
        i8_ty,
        i64_ty,
        ptr_ty,
    };

    // Bind function parameters on entry block and store into each parameter's vreg slot.
    let entry_mir_bb = block_map[&entry_lbb];
    for param in &lfunc.params {
        let (_, mty) = vreg_slots[&param.vreg];
        let pval = ctx.mir.func_mut(mfid).add_block_param(entry_mir_bb, mty)?;
        ctx.store_vreg(entry_mir_bb, param.vreg, pval, lfunc.span)?;
    }

    for (lbid, lbb) in &lfunc.blocks {
        let mbb = block_map[&lbid];
        for &iid in &lbb.insts {
            let inst = lfunc.inst(iid);
            ctx.raise_inst(mbb, &inst.kind, inst.span)?;
        }
        for term in lbb.terminator.as_slice() {
            ctx.raise_term(mbb, term, lbb.span)?;
        }
    }

    Ok(())
}

struct FnRaiseCtx<'a> {
    mir: &'a mut MirModule,
    target: LirTarget,
    lfunc: &'a LirFunction,
    mfid: FuncId,
    ret_ty: MirTypeId,
    global_map: &'a HashMap<LirGlobalId, GlobalId>,
    func_map: &'a HashMap<LirFuncId, FuncId>,
    func_sigs: &'a HashMap<LirFuncId, MirTypeId>,
    func_rets: &'a HashMap<LirFuncId, MirTypeId>,
    frame_slots: &'a HashMap<FrameSlotId, StackSlotId>,
    vreg_slots: &'a HashMap<VReg, (StackSlotId, MirTypeId)>,
    block_map: &'a HashMap<LirBlockId, BlockId>,
    i1_ty: MirTypeId,
    i8_ty: MirTypeId,
    i64_ty: MirTypeId,
    ptr_ty: MirTypeId,
}

impl FnRaiseCtx<'_> {
    fn emit_val(
        &mut self,
        bb: BlockId,
        kind: InstKind,
        ty: MirTypeId,
        span: Span,
    ) -> Result<ValueId> {
        let (_, val) = self
            .mir
            .func_mut(self.mfid)
            .append_inst(bb, kind, Some(ty), span)?;
        Ok(val.unwrap_or(ValueId::from_raw(0)))
    }

    fn emit_void(&mut self, bb: BlockId, kind: InstKind, span: Span) -> Result<()> {
        let _ = self
            .mir
            .func_mut(self.mfid)
            .append_inst(bb, kind, None, span)?;
        Ok(())
    }

    fn load_vreg(&mut self, bb: BlockId, v: VReg, span: Span) -> Result<ValueId> {
        let (slot, ty) = self.vreg_slots[&v];
        let ptr = self.emit_val(bb, InstKind::StackAddr(slot), self.ptr_ty, span)?;
        self.emit_val(
            bb,
            InstKind::Load {
                ptr,
                ty,
                flags: MemFlags::default(),
            },
            ty,
            span,
        )
    }

    fn store_vreg(&mut self, bb: BlockId, v: VReg, val: ValueId, span: Span) -> Result<()> {
        let (slot, _) = self.vreg_slots[&v];
        let ptr = self.emit_val(bb, InstKind::StackAddr(slot), self.ptr_ty, span)?;
        self.emit_void(
            bb,
            InstKind::Store {
                ptr,
                val,
                flags: MemFlags::default(),
            },
            span,
        )
    }

    fn raise_addr(&mut self, bb: BlockId, addr: AddrMode, span: Span) -> Result<ValueId> {
        let (base, offset) = match addr {
            AddrMode::BaseOffset { base, offset } => (self.load_vreg(bb, base, span)?, offset),
            AddrMode::FrameOffset { slot, offset } => {
                let mslot = self.frame_slots[&slot];
                (
                    self.emit_val(bb, InstKind::StackAddr(mslot), self.ptr_ty, span)?,
                    offset,
                )
            }
            AddrMode::GlobalOffset { global, offset } => {
                let mgid = self.global_map[&global];
                (
                    self.emit_val(bb, InstKind::GlobalAddr(mgid), self.ptr_ty, span)?,
                    offset,
                )
            }
        };
        if offset == 0 {
            Ok(base)
        } else {
            #[expect(
                clippy::cast_sign_loss,
                reason = "i64 offset bit pattern preserved as u128 constant for ElemAddr i8 stride"
            )]
            let off_val = self.emit_val(
                bb,
                InstKind::Const(ConstValue::int(
                    IntBits::I64,
                    u128::from(i64::from(offset) as u64),
                )),
                self.i64_ty,
                span,
            )?;
            self.emit_val(
                bb,
                InstKind::ElemAddr {
                    base,
                    elem_ty: self.i8_ty,
                    index: off_val,
                },
                self.ptr_ty,
                span,
            )
        }
    }

    fn as_int_val(&mut self, bb: BlockId, v: VReg, width: IntWidth, span: Span) -> Result<ValueId> {
        let raw = self.load_vreg(bb, v, span)?;
        if self.lfunc.vreg(v).ty == LirType::Ptr {
            let it = self.mir.ty_int(int_bits_of(width))?;
            self.emit_val(
                bb,
                InstKind::Cast {
                    op: CastOp::PtrToInt,
                    val: raw,
                    to: it,
                },
                it,
                span,
            )
        } else {
            Ok(raw)
        }
    }

    fn store_from_int(&mut self, bb: BlockId, dst: VReg, val: ValueId, span: Span) -> Result<()> {
        let out = if self.lfunc.vreg(dst).ty == LirType::Ptr {
            self.emit_val(
                bb,
                InstKind::Cast {
                    op: CastOp::IntToPtr,
                    val,
                    to: self.ptr_ty,
                },
                self.ptr_ty,
                span,
            )?
        } else {
            val
        };
        self.store_vreg(bb, dst, out, span)
    }

    fn i8_to_i1(&mut self, bb: BlockId, v: ValueId, span: Span) -> Result<ValueId> {
        let zero = self.emit_val(
            bb,
            InstKind::Const(ConstValue::int(IntBits::I8, 0)),
            self.i8_ty,
            span,
        )?;
        self.emit_val(
            bb,
            InstKind::Cmp {
                op: CmpOp::Ne,
                lhs: v,
                rhs: zero,
            },
            self.i1_ty,
            span,
        )
    }

    fn i1_to_i8(&mut self, bb: BlockId, v: ValueId, span: Span) -> Result<ValueId> {
        self.emit_val(
            bb,
            InstKind::Cast {
                op: CastOp::ZExt,
                val: v,
                to: self.i8_ty,
            },
            self.i8_ty,
            span,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively raises every LIR instruction variant back to valid MIR"
    )]
    fn raise_inst(&mut self, bb: BlockId, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let dty = self.lfunc.vreg(*dst).ty;
                let mty = self.vreg_slots[dst].1;
                let width = dty.as_int_width_for(self.target).unwrap_or(IntWidth::I64);
                let masked = width.trunc(*value);
                let bits = int_bits_of(width);
                let val = if dty == LirType::Ptr {
                    if masked == 0 {
                        self.emit_val(bb, InstKind::Const(ConstValue::NullPtr), mty, span)?
                    } else {
                        let ity = self.mir.ty_int(bits)?;
                        let iv = self.emit_val(
                            bb,
                            InstKind::Const(ConstValue::int(bits, u128::from(masked))),
                            ity,
                            span,
                        )?;
                        self.emit_val(
                            bb,
                            InstKind::Cast {
                                op: CastOp::IntToPtr,
                                val: iv,
                                to: self.ptr_ty,
                            },
                            self.ptr_ty,
                            span,
                        )?
                    }
                } else {
                    self.emit_val(
                        bb,
                        InstKind::Const(ConstValue::int(bits, u128::from(masked))),
                        mty,
                        span,
                    )?
                };
                self.store_vreg(bb, *dst, val, span)?;
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                let ty = self.vreg_slots[dst].1;
                let v = self.emit_val(bb, InstKind::Const(ConstValue::Float32(*bits)), ty, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                let ty = self.vreg_slots[dst].1;
                let v = self.emit_val(bb, InstKind::Const(ConstValue::Float64(*bits)), ty, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let mslot = self.frame_slots[slot];
                let v = self.emit_val(bb, InstKind::StackAddr(mslot), self.ptr_ty, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let mgid = self.global_map[global];
                let v = self.emit_val(bb, InstKind::GlobalAddr(mgid), self.ptr_ty, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::FuncAddr { dst, func } => {
                let mfid = self.func_map[func];
                let v = self.emit_val(bb, InstKind::FuncAddr(mfid), self.ptr_ty, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::Move { dst, src } => {
                let v = self.load_vreg(bb, *src, span)?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::ParallelCopy(pairs) => {
                let mut loaded = Vec::with_capacity(pairs.len());
                for &(d, s) in pairs {
                    loaded.push((d, self.load_vreg(bb, s, span)?));
                }
                for (d, v) in loaded {
                    self.store_vreg(bb, d, v, span)?;
                }
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.as_int_val(bb, *lhs, *width, span)?;
                let r = self.as_int_val(bb, *rhs, *width, span)?;
                let it = self.mir.ty_int(int_bits_of(*width))?;
                let mop = match op {
                    IntBinOp::Add => BinOp::Add,
                    IntBinOp::Sub => BinOp::Sub,
                    IntBinOp::Mul => BinOp::Mul,
                    IntBinOp::SDiv => BinOp::SDiv,
                    IntBinOp::UDiv => BinOp::UDiv,
                    IntBinOp::SRem => BinOp::SRem,
                    IntBinOp::URem => BinOp::URem,
                    IntBinOp::And => BinOp::And,
                    IntBinOp::Or => BinOp::Or,
                    IntBinOp::Xor => BinOp::Xor,
                    IntBinOp::Shl => BinOp::Shl,
                    IntBinOp::LShr => BinOp::LShr,
                    IntBinOp::AShr => BinOp::AShr,
                };
                let res = self.emit_val(
                    bb,
                    InstKind::Binary {
                        op: mop,
                        lhs: l,
                        rhs: r,
                    },
                    it,
                    span,
                )?;
                self.store_from_int(bb, *dst, res, span)?;
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.as_int_val(bb, *src, *width, span)?;
                let it = self.mir.ty_int(int_bits_of(*width))?;
                let res = match op {
                    IntUnOp::Neg => self.emit_val(
                        bb,
                        InstKind::Unary {
                            op: UnOp::Neg,
                            operand: s,
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::Not => self.emit_val(
                        bb,
                        InstKind::Unary {
                            op: UnOp::Not,
                            operand: s,
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::Clz => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::Clz,
                            args: vec![s],
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::Ctz => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::Ctz,
                            args: vec![s],
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::Popcnt => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::Popcnt,
                            args: vec![s],
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::Bswap if *width == IntWidth::I8 => s,
                    IntUnOp::Bswap => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::Bswap,
                            args: vec![s],
                        },
                        it,
                        span,
                    )?,
                    IntUnOp::BitReverse => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::BitReverse,
                            args: vec![s],
                        },
                        it,
                        span,
                    )?,
                };
                self.store_from_int(bb, *dst, res, span)?;
            }
            LirInstKind::FloatBin {
                op, dst, lhs, rhs, ..
            } => {
                let l = self.load_vreg(bb, *lhs, span)?;
                let r = self.load_vreg(bb, *rhs, span)?;
                let ty = self.vreg_slots[dst].1;
                let res = match op {
                    FloatBinOp::FAdd => self.emit_val(
                        bb,
                        InstKind::Binary {
                            op: BinOp::FAdd,
                            lhs: l,
                            rhs: r,
                        },
                        ty,
                        span,
                    )?,
                    FloatBinOp::FSub => self.emit_val(
                        bb,
                        InstKind::Binary {
                            op: BinOp::FSub,
                            lhs: l,
                            rhs: r,
                        },
                        ty,
                        span,
                    )?,
                    FloatBinOp::FMul => self.emit_val(
                        bb,
                        InstKind::Binary {
                            op: BinOp::FMul,
                            lhs: l,
                            rhs: r,
                        },
                        ty,
                        span,
                    )?,
                    FloatBinOp::FDiv => self.emit_val(
                        bb,
                        InstKind::Binary {
                            op: BinOp::FDiv,
                            lhs: l,
                            rhs: r,
                        },
                        ty,
                        span,
                    )?,
                    FloatBinOp::FMin => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::FMin,
                            args: vec![l, r],
                        },
                        ty,
                        span,
                    )?,
                    FloatBinOp::FMax => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::FMax,
                            args: vec![l, r],
                        },
                        ty,
                        span,
                    )?,
                };
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::FloatUnary { op, dst, src, .. } => {
                let s = self.load_vreg(bb, *src, span)?;
                let ty = self.vreg_slots[dst].1;
                let res = match op {
                    FloatUnOp::FNeg => self.emit_val(
                        bb,
                        InstKind::Unary {
                            op: UnOp::FNeg,
                            operand: s,
                        },
                        ty,
                        span,
                    )?,
                    FloatUnOp::FAbs => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::FAbs,
                            args: vec![s],
                        },
                        ty,
                        span,
                    )?,
                    FloatUnOp::FSqrt => self.emit_val(
                        bb,
                        InstKind::CallIntrinsic {
                            intrinsic: Intrinsic::FSqrt,
                            args: vec![s],
                        },
                        ty,
                        span,
                    )?,
                };
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.as_int_val(bb, *lhs, *width, span)?;
                let r = self.as_int_val(bb, *rhs, *width, span)?;
                let cop = match pred {
                    IntPred::Eq => CmpOp::Eq,
                    IntPred::Ne => CmpOp::Ne,
                    IntPred::SLt => CmpOp::SLt,
                    IntPred::SLe => CmpOp::SLe,
                    IntPred::SGt => CmpOp::SGt,
                    IntPred::SGe => CmpOp::SGe,
                    IntPred::ULt => CmpOp::ULt,
                    IntPred::ULe => CmpOp::ULe,
                    IntPred::UGt => CmpOp::UGt,
                    IntPred::UGe => CmpOp::UGe,
                };
                let b1 = self.emit_val(
                    bb,
                    InstKind::Cmp {
                        op: cop,
                        lhs: l,
                        rhs: r,
                    },
                    self.i1_ty,
                    span,
                )?;
                let b8 = self.i1_to_i8(bb, b1, span)?;
                self.store_vreg(bb, *dst, b8, span)?;
            }
            LirInstKind::FloatCmp {
                pred,
                dst,
                lhs,
                rhs,
                ..
            } => {
                let l = self.load_vreg(bb, *lhs, span)?;
                let r = self.load_vreg(bb, *rhs, span)?;
                let cop = match pred {
                    FloatPred::OEq => CmpOp::FOEq,
                    FloatPred::ONe => CmpOp::FONe,
                    FloatPred::OLt => CmpOp::FOLt,
                    FloatPred::OLe => CmpOp::FOLe,
                    FloatPred::OGt => CmpOp::FOGt,
                    FloatPred::OGe => CmpOp::FOGe,
                    FloatPred::UEq => CmpOp::FUEq,
                    FloatPred::UNe => CmpOp::FUNe,
                    FloatPred::ULt => CmpOp::FULt,
                    FloatPred::ULe => CmpOp::FULe,
                    FloatPred::UGt => CmpOp::FUGt,
                    FloatPred::UGe => CmpOp::FUGe,
                    FloatPred::Ord => CmpOp::FOrd,
                    FloatPred::Uno => CmpOp::FUno,
                };
                let b1 = self.emit_val(
                    bb,
                    InstKind::Cmp {
                        op: cop,
                        lhs: l,
                        rhs: r,
                    },
                    self.i1_ty,
                    span,
                )?;
                let b8 = self.i1_to_i8(bb, b1, span)?;
                self.store_vreg(bb, *dst, b8, span)?;
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                let c8 = self.load_vreg(bb, *cond, span)?;
                let c1 = self.i8_to_i1(bb, c8, span)?;
                let tv = self.load_vreg(bb, *then_val, span)?;
                let ev = self.load_vreg(bb, *else_val, span)?;
                let ty = self.vreg_slots[dst].1;
                let res = self.emit_val(
                    bb,
                    InstKind::Select {
                        cond: c1,
                        then_val: tv,
                        else_val: ev,
                    },
                    ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.as_int_val(bb, *src, *from, span)?;
                let to_ty = self.mir.ty_int(int_bits_of(*to))?;
                let op = if *signed { CastOp::SExt } else { CastOp::ZExt };
                let res = self.emit_val(
                    bb,
                    InstKind::Cast {
                        op,
                        val: s,
                        to: to_ty,
                    },
                    to_ty,
                    span,
                )?;
                self.store_from_int(bb, *dst, res, span)?;
            }
            LirInstKind::IntTrunc { from, to, dst, src } => {
                let s = self.as_int_val(bb, *src, *from, span)?;
                let to_ty = self.mir.ty_int(int_bits_of(*to))?;
                let res = self.emit_val(
                    bb,
                    InstKind::Cast {
                        op: CastOp::Trunc,
                        val: s,
                        to: to_ty,
                    },
                    to_ty,
                    span,
                )?;
                self.store_from_int(bb, *dst, res, span)?;
            }
            LirInstKind::FloatCast { from, to, dst, src } => {
                let s = self.load_vreg(bb, *src, span)?;
                let to_ty = self.vreg_slots[dst].1;
                let op = if matches!((from, to), (LirFloatKind::F32, LirFloatKind::F64)) {
                    CastOp::FpExt
                } else {
                    CastOp::FpTrunc
                };
                let res = self.emit_val(
                    bb,
                    InstKind::Cast {
                        op,
                        val: s,
                        to: to_ty,
                    },
                    to_ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                dst,
                src,
                ..
            } => {
                let s = self.as_int_val(bb, *src, *from, span)?;
                let to_ty = self.vreg_slots[dst].1;
                let op = if *signed {
                    CastOp::SiToFp
                } else {
                    CastOp::UiToFp
                };
                let res = self.emit_val(
                    bb,
                    InstKind::Cast {
                        op,
                        val: s,
                        to: to_ty,
                    },
                    to_ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::FloatToInt {
                signed,
                to,
                dst,
                src,
                ..
            } => {
                let s = self.load_vreg(bb, *src, span)?;
                let to_ty = self.mir.ty_int(int_bits_of(*to))?;
                let op = if *signed {
                    CastOp::FpToSi
                } else {
                    CastOp::FpToUi
                };
                let res = self.emit_val(
                    bb,
                    InstKind::Cast {
                        op,
                        val: s,
                        to: to_ty,
                    },
                    to_ty,
                    span,
                )?;
                self.store_from_int(bb, *dst, res, span)?;
            }
            LirInstKind::BitCast { dst, src } => {
                let s = self.load_vreg(bb, *src, span)?;
                let st = self.lfunc.vreg(*src).ty;
                let dt = self.lfunc.vreg(*dst).ty;
                let to_ty = self.vreg_slots[dst].1;
                let res = if st == dt {
                    s
                } else {
                    match (st, dt) {
                        (LirType::Ptr, LirType::F32 | LirType::F64) => {
                            let pint_ty =
                                self.mir.ty_int(int_bits_of(self.target.ptr_int_width()))?;
                            let as_int = self.emit_val(
                                bb,
                                InstKind::Cast {
                                    op: CastOp::PtrToInt,
                                    val: s,
                                    to: pint_ty,
                                },
                                pint_ty,
                                span,
                            )?;
                            self.emit_val(
                                bb,
                                InstKind::Cast {
                                    op: CastOp::BitCast,
                                    val: as_int,
                                    to: to_ty,
                                },
                                to_ty,
                                span,
                            )?
                        }
                        (LirType::F32 | LirType::F64, LirType::Ptr) => {
                            let pint_ty =
                                self.mir.ty_int(int_bits_of(self.target.ptr_int_width()))?;
                            let as_int = self.emit_val(
                                bb,
                                InstKind::Cast {
                                    op: CastOp::BitCast,
                                    val: s,
                                    to: pint_ty,
                                },
                                pint_ty,
                                span,
                            )?;
                            self.emit_val(
                                bb,
                                InstKind::Cast {
                                    op: CastOp::IntToPtr,
                                    val: as_int,
                                    to: to_ty,
                                },
                                to_ty,
                                span,
                            )?
                        }
                        (
                            LirType::Ptr,
                            LirType::I8 | LirType::I16 | LirType::I32 | LirType::I64,
                        ) => self.emit_val(
                            bb,
                            InstKind::Cast {
                                op: CastOp::PtrToInt,
                                val: s,
                                to: to_ty,
                            },
                            to_ty,
                            span,
                        )?,
                        (
                            LirType::I8 | LirType::I16 | LirType::I32 | LirType::I64,
                            LirType::Ptr,
                        ) => self.emit_val(
                            bb,
                            InstKind::Cast {
                                op: CastOp::IntToPtr,
                                val: s,
                                to: to_ty,
                            },
                            to_ty,
                            span,
                        )?,
                        _ => self.emit_val(
                            bb,
                            InstKind::Cast {
                                op: CastOp::BitCast,
                                val: s,
                                to: to_ty,
                            },
                            to_ty,
                            span,
                        )?,
                    }
                };
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(bb, *base, span)?;
                let o = self.load_vreg(bb, *offset, span)?;
                let res = self.emit_val(
                    bb,
                    InstKind::ElemAddr {
                        base: b,
                        elem_ty: self.i8_ty,
                        index: o,
                    },
                    self.ptr_ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(bb, *base, span)?;
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "signed byte offset bit pattern preserved as u128 constant"
                )]
                let o = self.emit_val(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I64, u128::from(*offset as u64))),
                    self.i64_ty,
                    span,
                )?;
                let res = self.emit_val(
                    bb,
                    InstKind::ElemAddr {
                        base: b,
                        elem_ty: self.i8_ty,
                        index: o,
                    },
                    self.ptr_ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::Load {
                dst,
                addr,
                volatile,
                ..
            } => {
                let ptr = self.raise_addr(bb, *addr, span)?;
                let ty = self.vreg_slots[dst].1;
                let v = self.emit_val(
                    bb,
                    InstKind::Load {
                        ptr,
                        ty,
                        flags: MemFlags {
                            volatile: *volatile,
                            align: None,
                        },
                    },
                    ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::Store {
                addr,
                val,
                volatile,
                ..
            } => {
                let ptr = self.raise_addr(bb, *addr, span)?;
                let v = self.load_vreg(bb, *val, span)?;
                self.emit_void(
                    bb,
                    InstKind::Store {
                        ptr,
                        val: v,
                        flags: MemFlags {
                            volatile: *volatile,
                            align: None,
                        },
                    },
                    span,
                )?;
            }
            LirInstKind::MemCopy {
                dst,
                src,
                len,
                volatile,
            } => {
                let d = self.load_vreg(bb, *dst, span)?;
                let s = self.load_vreg(bb, *src, span)?;
                let l = self.load_vreg(bb, *len, span)?;
                self.emit_void(
                    bb,
                    InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::MemCopy {
                            volatile: *volatile,
                        },
                        args: vec![d, s, l],
                    },
                    span,
                )?;
            }
            LirInstKind::MemMove {
                dst,
                src,
                len,
                volatile,
            } => {
                let d = self.load_vreg(bb, *dst, span)?;
                let s = self.load_vreg(bb, *src, span)?;
                let l = self.load_vreg(bb, *len, span)?;
                self.emit_void(
                    bb,
                    InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::MemMove {
                            volatile: *volatile,
                        },
                        args: vec![d, s, l],
                    },
                    span,
                )?;
            }
            LirInstKind::MemSet {
                dst,
                byte,
                len,
                volatile,
            } => {
                let d = self.load_vreg(bb, *dst, span)?;
                let b = self.load_vreg(bb, *byte, span)?;
                let l = self.load_vreg(bb, *len, span)?;
                self.emit_void(
                    bb,
                    InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::MemSet {
                            volatile: *volatile,
                        },
                        args: vec![d, b, l],
                    },
                    span,
                )?;
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let cnt = self.load_vreg(bb, *bytes, span)?;
                let ptr = self.emit_val(
                    bb,
                    InstKind::Alloca {
                        ty: self.i8_ty,
                        count: cnt,
                        align: Some(*align),
                    },
                    self.ptr_ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, ptr, span)?;
            }
            LirInstKind::StackSave { dst } => {
                let ptr = self.emit_val(bb, InstKind::StackSave, self.ptr_ty, span)?;
                self.store_vreg(bb, *dst, ptr, span)?;
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(bb, *ptr, span)?;
                self.emit_void(bb, InstKind::StackRestore(p), span)?;
            }
            LirInstKind::AtomicLoad {
                dst, ptr, ordering, ..
            } => {
                let p = self.load_vreg(bb, *ptr, span)?;
                let ty = self.vreg_slots[dst].1;
                let v = self.emit_val(
                    bb,
                    InstKind::AtomicLoad {
                        ptr: p,
                        ty,
                        ordering: *ordering,
                    },
                    ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, v, span)?;
            }
            LirInstKind::AtomicStore {
                ptr, val, ordering, ..
            } => {
                let p = self.load_vreg(bb, *ptr, span)?;
                let v = self.load_vreg(bb, *val, span)?;
                self.emit_void(
                    bb,
                    InstKind::AtomicStore {
                        ptr: p,
                        val: v,
                        ordering: *ordering,
                    },
                    span,
                )?;
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                ordering,
                ..
            } => {
                let p = self.load_vreg(bb, *ptr, span)?;
                let v = self.load_vreg(bb, *val, span)?;
                let ty = self.vreg_slots[dst].1;
                let res = self.emit_val(
                    bb,
                    InstKind::AtomicRmw {
                        op: *op,
                        ptr: p,
                        val: v,
                        ordering: *ordering,
                    },
                    ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, res, span)?;
            }
            LirInstKind::AtomicCmpXchg {
                old_dst,
                ok_dst,
                ptr,
                expected,
                desired,
                success,
                failure,
                ..
            } => {
                let p = self.load_vreg(bb, *ptr, span)?;
                let e = self.load_vreg(bb, *expected, span)?;
                let d = self.load_vreg(bb, *desired, span)?;
                let val_ty = self.vreg_slots[old_dst].1;
                let pair_ty = self.mir.intern_type(MirType::Struct {
                    name: None,
                    fields: vec![
                        StructField {
                            name: None,
                            ty: val_ty,
                            bit_width: None,
                        },
                        StructField {
                            name: None,
                            ty: self.i1_ty,
                            bit_width: None,
                        },
                    ],
                    packed: false,
                })?;
                let pair = self.emit_val(
                    bb,
                    InstKind::AtomicCmpXchg {
                        ptr: p,
                        expected: e,
                        desired: d,
                        success: *success,
                        failure: *failure,
                        weak: false,
                    },
                    pair_ty,
                    span,
                )?;
                let old_v = self.emit_val(
                    bb,
                    InstKind::ExtractValue {
                        agg: pair,
                        index: 0,
                    },
                    val_ty,
                    span,
                )?;
                let ok1 = self.emit_val(
                    bb,
                    InstKind::ExtractValue {
                        agg: pair,
                        index: 1,
                    },
                    self.i1_ty,
                    span,
                )?;
                let ok8 = self.i1_to_i8(bb, ok1, span)?;
                self.store_vreg(bb, *old_dst, old_v, span)?;
                self.store_vreg(bb, *ok_dst, ok8, span)?;
            }
            LirInstKind::Fence { ordering } => {
                self.emit_void(
                    bb,
                    InstKind::Fence {
                        ordering: *ordering,
                    },
                    span,
                )?;
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                let mut margs = Vec::with_capacity(args.len());
                let mut param_tys = Vec::with_capacity(args.len());
                for a in args {
                    margs.push(self.load_vreg(bb, a.vreg, span)?);
                    param_tys.push(self.vreg_slots[&a.vreg].1);
                }
                let void_ty = self.mir.ty_void()?;
                let ret_ty = match rets.as_slice() {
                    [] => match callee {
                        LirCallee::Direct(fid) => self.func_rets[fid],
                        LirCallee::Indirect(_) => void_ty,
                    },
                    [r] => self.vreg_slots[&r.vreg].1,
                    _ => return Err(Error::Unsupported("multi-return call raising to MIR")),
                };
                let mcallee = match callee {
                    LirCallee::Direct(fid) => Callee::Direct(self.func_map[fid]),
                    LirCallee::Indirect(ptr_v) => {
                        let ptr = self.load_vreg(bb, *ptr_v, span)?;
                        let sig = self.mir.intern_type(MirType::Func {
                            params: param_tys,
                            ret: ret_ty,
                            variadic: false,
                        })?;
                        Callee::Indirect { ptr, sig }
                    }
                };
                let call_kind = InstKind::Call {
                    callee: mcallee,
                    args: margs,
                    tail: false,
                };
                if ret_ty == void_ty {
                    self.emit_void(bb, call_kind, span)?;
                } else {
                    let rv = self.emit_val(bb, call_kind, ret_ty, span)?;
                    if let [r] = rets.as_slice() {
                        self.store_vreg(bb, r.vreg, rv, span)?;
                    }
                }
            }
            LirInstKind::Spill { slot, src } => {
                let mslot = self.frame_slots[slot];
                let ptr = self.emit_val(bb, InstKind::StackAddr(mslot), self.ptr_ty, span)?;
                let val = self.load_vreg(bb, *src, span)?;
                self.emit_void(
                    bb,
                    InstKind::Store {
                        ptr,
                        val,
                        flags: MemFlags::default(),
                    },
                    span,
                )?;
            }
            LirInstKind::Reload { dst, slot } => {
                let mslot = self.frame_slots[slot];
                let ptr = self.emit_val(bb, InstKind::StackAddr(mslot), self.ptr_ty, span)?;
                let ty = self.vreg_slots[dst].1;
                let val = self.emit_val(
                    bb,
                    InstKind::Load {
                        ptr,
                        ty,
                        flags: MemFlags::default(),
                    },
                    ty,
                    span,
                )?;
                self.store_vreg(bb, *dst, val, span)?;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively raises every LIR terminator variant to MIR"
    )]
    fn raise_term(&mut self, bb: BlockId, term: &LirTerm, span: Span) -> Result<()> {
        match term {
            LirTerm::Jump(dest) => {
                let mdest = self.block_map[dest];
                self.mir
                    .func_mut(self.mfid)
                    .set_terminator(bb, Terminator::Jump(BlockTarget::new(mdest)));
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c8 = self.load_vreg(bb, *cond, span)?;
                let c1 = self.i8_to_i1(bb, c8, span)?;
                let mt = self.block_map[then_bb];
                let me = self.block_map[else_bb];
                self.mir.func_mut(self.mfid).set_terminator(
                    bb,
                    Terminator::Branch {
                        cond: c1,
                        then_target: BlockTarget::new(mt),
                        else_target: BlockTarget::new(me),
                    },
                );
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let width = self
                    .lfunc
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width_for(self.target)
                    .unwrap_or(IntWidth::I64);
                let sv = self.as_int_val(bb, *scrutinee, width, span)?;
                let md = self.block_map[default_bb];
                let mut mcases = Vec::with_capacity(cases.len());
                for &(key, target) in cases {
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "re-masks switch key to scrutinee width"
                    )]
                    let masked = width.trunc(key as u64);
                    mcases.push((
                        u128::from(masked),
                        BlockTarget::new(self.block_map[&target]),
                    ));
                }
                self.mir.func_mut(self.mfid).set_terminator(
                    bb,
                    Terminator::Switch {
                        scrutinee: sv,
                        default: BlockTarget::new(md),
                        cases: mcases,
                    },
                );
            }
            LirTerm::Return(rets) => {
                let val = match rets.first() {
                    None => None,
                    Some(r) => Some(self.load_vreg(bb, r.vreg, span)?),
                };
                self.mir
                    .func_mut(self.mfid)
                    .set_terminator(bb, Terminator::Return(val));
            }
            LirTerm::TailCall { callee, args } => {
                let mut margs = Vec::with_capacity(args.len());
                let mut param_tys = Vec::with_capacity(args.len());
                for a in args {
                    margs.push(self.load_vreg(bb, a.vreg, span)?);
                    param_tys.push(self.vreg_slots[&a.vreg].1);
                }
                let mcallee = match callee {
                    LirCallee::Direct(fid) => {
                        let _ = self.func_sigs[fid];
                        Callee::Direct(self.func_map[fid])
                    }
                    LirCallee::Indirect(ptr_v) => {
                        let ptr = self.load_vreg(bb, *ptr_v, span)?;
                        let sig = self.mir.intern_type(MirType::Func {
                            params: param_tys,
                            ret: self.ret_ty,
                            variadic: false,
                        })?;
                        Callee::Indirect { ptr, sig }
                    }
                };
                self.mir.func_mut(self.mfid).set_terminator(
                    bb,
                    Terminator::ReturnCall {
                        callee: mcallee,
                        args: margs,
                    },
                );
            }
            LirTerm::Trap(code) => {
                self.mir
                    .func_mut(self.mfid)
                    .set_terminator(bb, Terminator::Trap { code: *code });
            }
            LirTerm::Unreachable => {
                self.mir
                    .func_mut(self.mfid)
                    .set_terminator(bb, Terminator::Unreachable);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LirGlobal;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies rejected narrow/non-zero-addend relocations alongside accepted valid relocations"
    )]
    fn raise_rejects_non_pointer_width_reloc_and_func_reloc_with_nonzero_addend() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);

        // 1. Relocation width != target pointer width (width 4 on 64-bit target).
        {
            let mut m = LirModule::new(LirTarget::X86_64SysV);
            let gn0 = m.intern("g0").unwrap();
            let g0 = m
                .add_global(LirGlobal {
                    name: gn0,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 8,
                    align: 8,
                    items: Some(vec![LirDataItem::Zero(8)]),
                    span: sp,
                })
                .unwrap();
            let gn1 = m.intern("g_narrow_reloc").unwrap();
            let _ = m
                .add_global(LirGlobal {
                    name: gn1,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 4,
                    align: 4,
                    items: Some(vec![LirDataItem::Reloc {
                        target: LirSymbolRef::Global(g0),
                        addend: 0,
                        width: 4,
                    }]),
                    span: sp,
                })
                .unwrap();
            crate::verify::verify_module(&m).unwrap();
            assert!(matches!(raise_lir_to_mir(&m), Err(Error::Unsupported(_))));
        }

        // 2. Function relocation with non-zero addend.
        {
            let mut m = LirModule::new(LirTarget::X86_64SysV);
            let fn0 = m.intern("f0").unwrap();
            let mut f = LirFunction::new(fn0, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.set_terminator(bb, LirTerm::Return(vec![]));
            let fid = m.add_func(f).unwrap();

            let gn = m.intern("g_fn_addend").unwrap();
            let _ = m
                .add_global(LirGlobal {
                    name: gn,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 8,
                    align: 8,
                    items: Some(vec![LirDataItem::Reloc {
                        target: LirSymbolRef::Func(fid),
                        addend: 4,
                        width: 8,
                    }]),
                    span: sp,
                })
                .unwrap();
            crate::verify::verify_module(&m).unwrap();
            assert!(matches!(raise_lir_to_mir(&m), Err(Error::Unsupported(_))));
        }

        // 3. Valid pointer-width relocs (Global with addend != 0, Func with addend == 0) succeed.
        {
            let mut m = LirModule::new(LirTarget::X86_64SysV);
            let fn0 = m.intern("f0").unwrap();
            let mut f = LirFunction::new(fn0, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.set_terminator(bb, LirTerm::Return(vec![]));
            let fid = m.add_func(f).unwrap();

            let gn0 = m.intern("g0").unwrap();
            let g0 = m
                .add_global(LirGlobal {
                    name: gn0,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 8,
                    align: 8,
                    items: Some(vec![LirDataItem::Zero(8)]),
                    span: sp,
                })
                .unwrap();
            let gn1 = m.intern("g_valid").unwrap();
            let _ = m
                .add_global(LirGlobal {
                    name: gn1,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 16,
                    align: 8,
                    items: Some(vec![
                        LirDataItem::Reloc {
                            target: LirSymbolRef::Global(g0),
                            addend: 4,
                            width: 8,
                        },
                        LirDataItem::Reloc {
                            target: LirSymbolRef::Func(fid),
                            addend: 0,
                            width: 8,
                        },
                    ]),
                    span: sp,
                })
                .unwrap();
            let raised = raise_lir_to_mir(&m).unwrap();
            stratum_mir::verify_module(&raised).unwrap();
        }
    }

    #[test]
    fn raise_lir_to_mir_handles_ptr_float_bitcasts_on_32_and_64_bit_targets() {
        use crate::inst::{CallArg, CallRet};
        use crate::model::FuncRetSpec;
        use crate::target::{RegClass, RegRole};
        let sp = Span::new(FileId::from_raw(0), 0, 0);

        for (target, float_ty) in [
            (LirTarget::X86Linux, LirType::F32),
            (LirTarget::X86_64SysV, LirType::F64),
        ] {
            let mut m = LirModule::new(target);
            let fn_name = m.intern("ptr_float_roundtrip").unwrap();
            let mut f = LirFunction::new(fn_name, Linkage::External, sp);
            let arg_loc = *target
                .assign_arg_locations(&[RegClass::Gpr])
                .first()
                .unwrap();
            let ret_loc = target.assign_ret_location(LirType::Ptr.reg_class());
            let p_in = f.add_vreg(LirType::Ptr, RegRole::Arg(0)).unwrap();
            f.params.push(CallArg {
                vreg: p_in,
                loc: arg_loc,
            });
            f.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: ret_loc,
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);

            let as_fp = f.add_vreg(float_ty, RegRole::General).unwrap();
            let back_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::BitCast {
                    dst: as_fp,
                    src: p_in,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::BitCast {
                    dst: back_ptr,
                    src: as_fp,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: back_ptr,
                    loc: ret_loc,
                }]),
            );
            m.add_func(f).unwrap();

            crate::verify::verify_module(&m).unwrap();
            let raised = raise_lir_to_mir(&m).unwrap();
            stratum_mir::verify_module(&raised).unwrap();
        }
    }
}

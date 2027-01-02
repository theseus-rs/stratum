//! Extended MIR → LIR lowering for wide integers (`i65..=i128`), IEEE-754 binary128 (`f128`),
//! scalarized SIMD vectors (`vec<N x T>`), variadic `va_list` intrinsics, and portable exception
//! unwinding (`Invoke` / `Throw` / `Resume`).

#![expect(
    clippy::similar_names,
    reason = "wide-limb pairs (lo/hi, lhs/rhs) and vector lane temporaries intentionally use parallel naming"
)]

use crate::alloc_prelude::*;
use crate::error::Result;
use crate::frame::{FrameSlot, FrameSlotId, FrameSlotRole};
use crate::inst::{
    AddrMode, IntBinOp, IntPred, IntUnOp, IntWidth, LirFloatKind, LirInstKind, LirTerm, LirType,
    MemSize, VReg,
};
use crate::lower_helpers::{
    HelperKind, LirFnBuilder, mul_wide, pair_add, pair_lshr, pair_shl, pair_sub, pair_ugt,
};
use crate::lower_mir::{
    FnLowerCtx, alloc_temp_agg_slot, emit_slot_copy_to_slot, is_slot_value_type, legalize_int_bits,
    legalize_scalar_type,
};
use crate::model::{LirBlockId, LirGlobal, LirGlobalId, LirModule, LirSection};
use crate::target::RegRole;
use stratum_diagnostics::Span;
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, DataLayout, Endian,
    FloatKind, IntBits, Intrinsic, Linkage, MirModule, MirType, MirTypeId, ValueId,
};

const F128_SIGN_HI: u64 = 0x8000_0000_0000_0000;
const F128_ONE_HI: u64 = 0x3fff_0000_0000_0000;
const F128_NEG_ONE_HI: u64 = 0xbfff_0000_0000_0000;
const F128_HALF_HI: u64 = 0x3ffe_0000_0000_0000;
const F128_QBIT_HI: u64 = 1_u64 << 47;

/// Module-level exception-unwinding runtime state synthesized only when a MIR module contains
/// `Invoke`, `Throw`, or `Resume` terminators.
///
/// Layout (24 bytes, 8-byte aligned, in `LirSection::TBss` for per-thread isolation):
/// - `+0`: `active: i8` (`1` while an exception is propagating up the call stack)
/// - `+4`: `depth: i32` (number of active `Invoke` handlers on the call stack)
/// - `+8`: `selector: i32` (active exception selector)
/// - `+16`: `exception: ptr` (active exception payload pointer)
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExcStateGlobal {
    pub(crate) global_id: LirGlobalId,
}

impl ExcStateGlobal {
    pub(crate) const ACTIVE_OFF: i32 = 0;
    pub(crate) const DEPTH_OFF: i32 = 4;
    pub(crate) const SELECTOR_OFF: i32 = 8;
    pub(crate) const EXCEPTION_OFF: i32 = 16;
    pub(crate) const SIZE: u64 = 24;
}

/// Returns `Some(ExcStateGlobal)` if `mir` uses any exception-unwinding terminator, synthesizing
/// the per-thread `__stratum_exc_state` global in `lir`.
pub(crate) fn maybe_synthesize_exc_state(
    mir: &MirModule,
    lir: &mut LirModule,
) -> Result<Option<ExcStateGlobal>> {
    use stratum_mir::Terminator;
    let mut uses_unwind = false;
    for (_, f) in mir.funcs() {
        for (_, bb) in &f.blocks {
            if matches!(
                bb.terminator,
                Some(
                    Terminator::Invoke { .. }
                        | Terminator::Throw { .. }
                        | Terminator::Resume { .. }
                )
            ) {
                uses_unwind = true;
                break;
            }
        }
        if uses_unwind {
            break;
        }
    }
    if !uses_unwind {
        return Ok(None);
    }
    let name_str = crate::lower_helpers::alloc_unique_global_name(lir, "__stratum_exc_state");
    let name = lir.intern(&name_str)?;
    let gid = lir.add_global(LirGlobal {
        name,
        linkage: Linkage::Internal,
        section: LirSection::TBss,
        size: ExcStateGlobal::SIZE,
        align: 8,
        items: Some(vec![crate::inst::LirDataItem::Zero(ExcStateGlobal::SIZE)]),
        span: crate::model::synthetic_span(),
    })?;
    Ok(Some(ExcStateGlobal { global_id: gid }))
}

/// Stride (in bytes) allocated for a single variadic argument slot in the portable `va_pack`
/// buffer. Every slot is at least 8 bytes and 8-byte aligned so `va_arg` depends solely on `ty`.
pub(crate) fn va_arg_stride(dl: DataLayout, mir: &MirModule, ty: MirTypeId) -> u64 {
    stratum_mir::align_up(dl.size_of(mir, ty).max(1), 8)
}

/// Unified lowered representation of a scalar or slot-backed MIR value (used for uniform
/// scalar + SIMD lane lowering).
#[derive(Debug, Clone, Copy)]
pub(crate) enum ValRepr {
    Scalar(VReg),
    Slot(FrameSlotId),
}

impl FnLowerCtx<'_> {
    pub(crate) fn val_repr(&self, vid: ValueId) -> ValRepr {
        if let Some(&(slot, _)) = self.agg_map.get(&vid) {
            ValRepr::Slot(slot)
        } else {
            ValRepr::Scalar(self.scalar(vid))
        }
    }

    pub(crate) fn alloc_raw_slot(
        &mut self,
        size: u32,
        align: u32,
        span: Span,
    ) -> Result<FrameSlotId> {
        self.lfunc.frame.add_slot(FrameSlot {
            name: None,
            size: size.max(1),
            align: align.max(1),
            fp_offset: None,
            role: FrameSlotRole::Local,
            span,
        })
    }

    /// Loads a 128-bit value `(lo: i64, hi: i64)` from a 16-byte frame slot, honoring target
    /// endianness (`Little`: `lo @ +0, hi @ +8`; `Big`: `hi @ +0, lo @ +8`).
    pub(crate) fn load_i128_slot(
        &mut self,
        bb: LirBlockId,
        slot: FrameSlotId,
        span: Span,
    ) -> Result<(VReg, VReg)> {
        let (lo_off, hi_off) = if self.dl.endian == Endian::Big {
            (8_i32, 0_i32)
        } else {
            (0_i32, 8_i32)
        };
        let lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: lo,
                addr: AddrMode::FrameOffset {
                    slot,
                    offset: lo_off,
                },
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: hi,
                addr: AddrMode::FrameOffset {
                    slot,
                    offset: hi_off,
                },
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )?;
        Ok((lo, hi))
    }

    /// Stores a 128-bit value `(lo: i64, hi: i64)` into a 16-byte frame slot, honoring target
    /// endianness.
    pub(crate) fn store_i128_slot(
        &mut self,
        bb: LirBlockId,
        slot: FrameSlotId,
        lo: VReg,
        hi: VReg,
        span: Span,
    ) -> Result<()> {
        let (lo_off, hi_off) = if self.dl.endian == Endian::Big {
            (8_i32, 0_i32)
        } else {
            (0_i32, 8_i32)
        };
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot,
                    offset: lo_off,
                },
                val: lo,
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot,
                    offset: hi_off,
                },
                val: hi,
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )
    }

    /// Calls a helper returning a canonical `[lo @ +0, hi @ +8]` pair via an output buffer pointer
    /// and returns `(lo, hi)`.
    fn call_pair_out_helper(
        &mut self,
        bb: LirBlockId,
        kind: HelperKind,
        prefix_args: &[VReg],
        buf_bytes: u32,
        span: Span,
    ) -> Result<(FrameSlotId, VReg, VReg)> {
        let buf = self.alloc_raw_slot(buf_bytes, 8, span)?;
        let ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::FrameAddr {
                dst: ptr,
                slot: buf,
            },
            span,
        )?;
        let mut args = prefix_args.to_vec();
        args.push(ptr);
        self.emit_helper_call(bb, kind, &args, None, span)?;
        let lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: lo,
                addr: AddrMode::FrameOffset {
                    slot: buf,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: hi,
                addr: AddrMode::FrameOffset {
                    slot: buf,
                    offset: 8,
                },
                size: MemSize::B8,
                volatile: false,
            },
            span,
        )?;
        Ok((buf, lo, hi))
    }

    /// Masks `(lo, hi)` to `orig_bits` (`65..=128`).
    pub(crate) fn mask_wide_pair(
        &mut self,
        bb: LirBlockId,
        lo: VReg,
        hi: VReg,
        orig_bits: u8,
        span: Span,
    ) -> Result<(VReg, VReg)> {
        if orig_bits >= 128 {
            return Ok((lo, hi));
        }
        let hi_bits = orig_bits.saturating_sub(64);
        let mask = (1_u64 << hi_bits) - 1;
        let mv = self.const_int(bb, LirType::I64, mask, span)?;
        let mhi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I64,
                dst: mhi,
                lhs: hi,
                rhs: mv,
            },
            span,
        )?;
        Ok((lo, mhi))
    }

    /// Sign-extends `(lo, hi)` from `orig_bits` (`65..=128`) up to full 128 bits.
    pub(crate) fn sext_wide_pair(
        &mut self,
        bb: LirBlockId,
        lo: VReg,
        hi: VReg,
        orig_bits: u8,
        span: Span,
    ) -> Result<(VReg, VReg)> {
        if orig_bits >= 128 {
            return Ok((lo, hi));
        }
        let shift = u64::from(128 - orig_bits);
        let shv = self.const_int(bb, LirType::I64, shift, span)?;
        let tmp = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let shi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width: IntWidth::I64,
                dst: tmp,
                lhs: hi,
                rhs: shv,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width: IntWidth::I64,
                dst: shi,
                lhs: tmp,
                rhs: shv,
            },
            span,
        )?;
        Ok((lo, shi))
    }

    /// Lowers a binary operation on `65..=128`-bit integers `(lhs_slot, rhs_slot) -> dst_slot`.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "covers all 12 integer binary operators for 65..=128-bit pairs"
    )]
    pub(crate) fn lower_wide_int_binary(
        &mut self,
        bb: LirBlockId,
        op: BinOp,
        bits: IntBits,
        dst_slot: FrameSlotId,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (al0, ah0) = self.load_i128_slot(bb, lhs_slot, span)?;
        let (bl0, bh0) = self.load_i128_slot(bb, rhs_slot, span)?;
        let nb = bits.bits();
        let (al, ah) = if matches!(op, BinOp::SDiv | BinOp::SRem | BinOp::AShr) {
            self.sext_wide_pair(bb, al0, ah0, nb, span)?
        } else {
            self.mask_wide_pair(bb, al0, ah0, nb, span)?
        };
        let (bl, bh) = if matches!(op, BinOp::SDiv | BinOp::SRem) {
            self.sext_wide_pair(bb, bl0, bh0, nb, span)?
        } else {
            self.mask_wide_pair(bb, bl0, bh0, nb, span)?
        };

        let (rlo, rhi) = match op {
            BinOp::Add => {
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                let (h, l) = pair_add(&mut b, IntWidth::I64, ah, al, bh, bl)?;
                (l, h)
            }
            BinOp::Sub => {
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                let (h, l) = pair_sub(&mut b, IntWidth::I64, ah, al, bh, bl)?;
                (l, h)
            }
            BinOp::Mul => {
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                let (u_hi, lo) = mul_wide(&mut b, IntWidth::I64, al, bl)?;
                let p1 = b.ibin(IntBinOp::Mul, IntWidth::I64, al, bh)?;
                let p2 = b.ibin(IntBinOp::Mul, IntWidth::I64, ah, bl)?;
                let h0 = b.ibin(IntBinOp::Add, IntWidth::I64, u_hi, p1)?;
                let hi = b.ibin(IntBinOp::Add, IntWidth::I64, h0, p2)?;
                (lo, hi)
            }
            BinOp::UDiv | BinOp::URem => {
                let (buf, q_lo, q_hi) = self.call_pair_out_helper(
                    bb,
                    HelperKind::UDivRemI128,
                    &[al, ah, bl, bh],
                    32,
                    span,
                )?;
                if op == BinOp::UDiv {
                    (q_lo, q_hi)
                } else {
                    let r_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    let r_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::Load {
                            dst: r_lo,
                            addr: AddrMode::FrameOffset {
                                slot: buf,
                                offset: 16,
                            },
                            size: MemSize::B8,
                            volatile: false,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::Load {
                            dst: r_hi,
                            addr: AddrMode::FrameOffset {
                                slot: buf,
                                offset: 24,
                            },
                            size: MemSize::B8,
                            volatile: false,
                        },
                        span,
                    )?;
                    (r_lo, r_hi)
                }
            }
            BinOp::SDiv | BinOp::SRem => {
                let (a_neg, abs_al, abs_ah, b_neg, abs_bl, abs_bh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c0 = b.c64(0)?;
                    let an = b.icmp(IntPred::SLt, IntWidth::I64, ah, c0)?;
                    let bn = b.icmp(IntPred::SLt, IntWidth::I64, bh, c0)?;
                    let (nah, nal) = pair_sub(&mut b, IntWidth::I64, c0, c0, ah, al)?;
                    let (nbh, nbl) = pair_sub(&mut b, IntWidth::I64, c0, c0, bh, bl)?;
                    let aal = b.sel(an, nal, al)?;
                    let aah = b.sel(an, nah, ah)?;
                    let abl = b.sel(bn, nbl, bl)?;
                    let abh = b.sel(bn, nbh, bh)?;
                    (an, aal, aah, bn, abl, abh)
                };
                let (buf, q_lo, q_hi) = self.call_pair_out_helper(
                    bb,
                    HelperKind::UDivRemI128,
                    &[abs_al, abs_ah, abs_bl, abs_bh],
                    32,
                    span,
                )?;
                let (raw_lo, raw_hi, neg_cond) = if op == BinOp::SDiv {
                    let diff_sign = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Xor,
                            width: IntWidth::I8,
                            dst: diff_sign,
                            lhs: a_neg,
                            rhs: b_neg,
                        },
                        span,
                    )?;
                    (q_lo, q_hi, diff_sign)
                } else {
                    let r_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    let r_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::Load {
                            dst: r_lo,
                            addr: AddrMode::FrameOffset {
                                slot: buf,
                                offset: 16,
                            },
                            size: MemSize::B8,
                            volatile: false,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::Load {
                            dst: r_hi,
                            addr: AddrMode::FrameOffset {
                                slot: buf,
                                offset: 24,
                            },
                            size: MemSize::B8,
                            volatile: false,
                        },
                        span,
                    )?;
                    (r_lo, r_hi, a_neg)
                };
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                let c0 = b.c64(0)?;
                let (nh, nl) = pair_sub(&mut b, IntWidth::I64, c0, c0, raw_hi, raw_lo)?;
                let fl = b.sel(neg_cond, nl, raw_lo)?;
                let fh = b.sel(neg_cond, nh, raw_hi)?;
                (fl, fh)
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let iop = match op {
                    BinOp::And => IntBinOp::And,
                    BinOp::Or => IntBinOp::Or,
                    _ => IntBinOp::Xor,
                };
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                let l = b.ibin(iop, IntWidth::I64, al, bl)?;
                let h = b.ibin(iop, IntWidth::I64, ah, bh)?;
                (l, h)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let amt = self.wide_shift_amount(bb, bl, bh, nb, span)?;
                let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                match op {
                    BinOp::Shl => {
                        let (h, l) = pair_shl(&mut b, IntWidth::I64, ah, al, amt)?;
                        (l, h)
                    }
                    BinOp::LShr => {
                        let (h, l) = pair_lshr(&mut b, IntWidth::I64, ah, al, amt)?;
                        (l, h)
                    }
                    _ => {
                        let (h, l) = pair_ashr(&mut b, ah, al, amt)?;
                        (l, h)
                    }
                }
            }
            _ => (al, ah),
        };
        let (mlo, mhi) = self.mask_wide_pair(bb, rlo, rhi, nb, span)?;
        self.store_i128_slot(bb, dst_slot, mlo, mhi, span)
    }

    fn wide_shift_amount(
        &mut self,
        bb: LirBlockId,
        bl: VReg,
        bh: VReg,
        nb: u8,
        span: Span,
    ) -> Result<VReg> {
        if nb == 128 {
            let m = self.const_int(bb, LirType::I64, 127, span)?;
            let out = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::And,
                    width: IntWidth::I64,
                    dst: out,
                    lhs: bl,
                    rhs: m,
                },
                span,
            )?;
            Ok(out)
        } else {
            let c_nb = self.const_int(bb, LirType::I64, u64::from(nb), span)?;
            let c0 = self.const_int(bb, LirType::I64, 0, span)?;
            let (buf, _, _) = self.call_pair_out_helper(
                bb,
                HelperKind::UDivRemI128,
                &[bl, bh, c_nb, c0],
                32,
                span,
            )?;
            let r_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::Load {
                    dst: r_lo,
                    addr: AddrMode::FrameOffset {
                        slot: buf,
                        offset: 16,
                    },
                    size: MemSize::B8,
                    volatile: false,
                },
                span,
            )?;
            Ok(r_lo)
        }
    }

    /// Lowers a unary op (`Neg`/`Not`) on `65..=128`-bit integers.
    pub(crate) fn lower_wide_int_unary(
        &mut self,
        bb: LirBlockId,
        op: stratum_mir::UnOp,
        bits: IntBits,
        dst_slot: FrameSlotId,
        src_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (sl, sh) = self.load_i128_slot(bb, src_slot, span)?;
        let (rl, rh) = {
            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
            if op == stratum_mir::UnOp::Neg {
                let c0 = b.c64(0)?;
                let (h, l) = pair_sub(&mut b, IntWidth::I64, c0, c0, sh, sl)?;
                (l, h)
            } else {
                let l = b.iun(IntUnOp::Not, IntWidth::I64, sl)?;
                let h = b.iun(IntUnOp::Not, IntWidth::I64, sh)?;
                (l, h)
            }
        };
        let (ml, mh) = self.mask_wide_pair(bb, rl, rh, bits.bits(), span)?;
        self.store_i128_slot(bb, dst_slot, ml, mh, span)
    }

    /// Lowers an integer comparison on `65..=128`-bit integers -> `dst: I8`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors MIR comparison operands for wide-int slots"
    )]
    pub(crate) fn lower_wide_int_cmp(
        &mut self,
        bb: LirBlockId,
        op: CmpOp,
        bits: IntBits,
        dst: VReg,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (al0, ah0) = self.load_i128_slot(bb, lhs_slot, span)?;
        let (bl0, bh0) = self.load_i128_slot(bb, rhs_slot, span)?;
        let signed = matches!(op, CmpOp::SLt | CmpOp::SLe | CmpOp::SGt | CmpOp::SGe);
        let (al, ah) = if signed {
            self.sext_wide_pair(bb, al0, ah0, bits.bits(), span)?
        } else {
            self.mask_wide_pair(bb, al0, ah0, bits.bits(), span)?
        };
        let (bl, bh) = if signed {
            self.sext_wide_pair(bb, bl0, bh0, bits.bits(), span)?
        } else {
            self.mask_wide_pair(bb, bl0, bh0, bits.bits(), span)?
        };
        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
        let res = match op {
            CmpOp::Eq => {
                let he = b.icmp(IntPred::Eq, IntWidth::I64, ah, bh)?;
                let le = b.icmp(IntPred::Eq, IntWidth::I64, al, bl)?;
                b.ibin(IntBinOp::And, IntWidth::I8, he, le)?
            }
            CmpOp::Ne => {
                let hn = b.icmp(IntPred::Ne, IntWidth::I64, ah, bh)?;
                let ln = b.icmp(IntPred::Ne, IntWidth::I64, al, bl)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, hn, ln)?
            }
            CmpOp::ULt
            | CmpOp::ULe
            | CmpOp::UGt
            | CmpOp::UGe
            | CmpOp::SLt
            | CmpOp::SLe
            | CmpOp::SGt
            | CmpOp::SGe => {
                let (hi_strict, lo_pred) = match op {
                    CmpOp::ULt => (IntPred::ULt, IntPred::ULt),
                    CmpOp::ULe => (IntPred::ULt, IntPred::ULe),
                    CmpOp::UGt => (IntPred::UGt, IntPred::UGt),
                    CmpOp::UGe => (IntPred::UGt, IntPred::UGe),
                    CmpOp::SLt => (IntPred::SLt, IntPred::ULt),
                    CmpOp::SLe => (IntPred::SLt, IntPred::ULe),
                    CmpOp::SGt => (IntPred::SGt, IntPred::UGt),
                    _ => (IntPred::SGt, IntPred::UGe),
                };
                let hs = b.icmp(hi_strict, IntWidth::I64, ah, bh)?;
                let he = b.icmp(IntPred::Eq, IntWidth::I64, ah, bh)?;
                let lp = b.icmp(lo_pred, IntWidth::I64, al, bl)?;
                let tie = b.ibin(IntBinOp::And, IntWidth::I8, he, lp)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, hs, tie)?
            }
            _ => b.c8(0)?,
        };
        b.mov(dst, res)
    }

    /// Lowers binary128 binary arithmetic (`FAdd`/`FSub`/`FMul`/`FDiv`/`FRem`).
    pub(crate) fn lower_f128_binary(
        &mut self,
        bb: LirBlockId,
        op: BinOp,
        dst_slot: FrameSlotId,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (al, ah) = self.load_i128_slot(bb, lhs_slot, span)?;
        let (bl, bh0) = self.load_i128_slot(bb, rhs_slot, span)?;
        let bh = if op == BinOp::FSub {
            let sm = self.const_int(bb, LirType::I64, F128_SIGN_HI, span)?;
            let flipped = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Xor,
                    width: IntWidth::I64,
                    dst: flipped,
                    lhs: bh0,
                    rhs: sm,
                },
                span,
            )?;
            flipped
        } else {
            bh0
        };
        let hk = match op {
            BinOp::FAdd | BinOp::FSub => HelperKind::F128Add,
            BinOp::FMul => HelperKind::F128Mul,
            BinOp::FDiv => HelperKind::F128Div,
            _ => HelperKind::F128Rem,
        };
        let (_, rlo, rhi) = self.call_pair_out_helper(bb, hk, &[al, ah, bl, bh], 16, span)?;
        self.store_i128_slot(bb, dst_slot, rlo, rhi, span)
    }

    /// Lowers binary128 unary negation (`FNeg`).
    pub(crate) fn lower_f128_neg(
        &mut self,
        bb: LirBlockId,
        dst_slot: FrameSlotId,
        src_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (sl, sh) = self.load_i128_slot(bb, src_slot, span)?;
        let sm = self.const_int(bb, LirType::I64, F128_SIGN_HI, span)?;
        let nh = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Xor,
                width: IntWidth::I64,
                dst: nh,
                lhs: sh,
                rhs: sm,
            },
            span,
        )?;
        self.store_i128_slot(bb, dst_slot, sl, nh, span)
    }

    /// Lowers binary128 comparison (`F128Cmp` helper returns `0=Eq, 1=Lt, 2=Gt, 3=Uno`).
    pub(crate) fn lower_f128_cmp(
        &mut self,
        bb: LirBlockId,
        op: CmpOp,
        dst: VReg,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (al, ah) = self.load_i128_slot(bb, lhs_slot, span)?;
        let (bl, bh) = self.load_i128_slot(bb, rhs_slot, span)?;
        let code = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit_helper_call(bb, HelperKind::F128Cmp, &[al, ah, bl, bh], Some(code), span)?;
        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
        let c0 = b.c8(0)?;
        let c1 = b.c8(1)?;
        let c2 = b.c8(2)?;
        let c3 = b.c8(3)?;
        let is_eq = b.icmp(IntPred::Eq, IntWidth::I8, code, c0)?;
        let is_lt = b.icmp(IntPred::Eq, IntWidth::I8, code, c1)?;
        let is_gt = b.icmp(IntPred::Eq, IntWidth::I8, code, c2)?;
        let is_uno = b.icmp(IntPred::Eq, IntWidth::I8, code, c3)?;
        let is_ord = b.icmp(IntPred::Ne, IntWidth::I8, code, c3)?;
        let res = match op {
            CmpOp::FOEq => is_eq,
            CmpOp::FONe => {
                let ne = b.icmp(IntPred::Ne, IntWidth::I8, code, c0)?;
                b.ibin(IntBinOp::And, IntWidth::I8, is_ord, ne)?
            }
            CmpOp::FOLt => is_lt,
            CmpOp::FOLe => b.ibin(IntBinOp::Or, IntWidth::I8, is_lt, is_eq)?,
            CmpOp::FOGt => is_gt,
            CmpOp::FOGe => b.ibin(IntBinOp::Or, IntWidth::I8, is_gt, is_eq)?,
            CmpOp::FUEq => b.ibin(IntBinOp::Or, IntWidth::I8, is_eq, is_uno)?,
            CmpOp::FUNe => b.icmp(IntPred::Ne, IntWidth::I8, code, c0)?,
            CmpOp::FULt => b.ibin(IntBinOp::Or, IntWidth::I8, is_lt, is_uno)?,
            CmpOp::FULe => {
                let le = b.ibin(IntBinOp::Or, IntWidth::I8, is_lt, is_eq)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, le, is_uno)?
            }
            CmpOp::FUGt => b.ibin(IntBinOp::Or, IntWidth::I8, is_gt, is_uno)?,
            CmpOp::FUGe => {
                let ge = b.ibin(IntBinOp::Or, IntWidth::I8, is_gt, is_eq)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, ge, is_uno)?
            }
            CmpOp::FOrd => is_ord,
            _ => is_uno,
        };
        b.mov(dst, res)
    }

    /// Lowers any `CastOp` where either operand or destination is wide (`i65..=i128`), `f128`, or
    /// a slot-backed `BitCast`.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "exhaustively handles wide-int, f128, and slot-backed casts"
    )]
    pub(crate) fn lower_ext_cast(
        &mut self,
        bb: LirBlockId,
        op: CastOp,
        src: ValRepr,
        from_ty: MirTypeId,
        dst: ValRepr,
        to_ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        if let (ValRepr::Scalar(sv), ValRepr::Scalar(dv)) = (src, dst) {
            return self.lower_cast(bb, op, sv, from_ty, dv, to_ty, span);
        }
        if op == CastOp::BitCast {
            match (src, dst) {
                (ValRepr::Slot(ss), ValRepr::Slot(ds)) => {
                    let sz = self
                        .dl
                        .size_of(self.mir, from_ty)
                        .min(self.dl.size_of(self.mir, to_ty));
                    return emit_slot_copy_to_slot(self.lfunc, bb, ds, ss, sz, self.target, span);
                }
                (ValRepr::Scalar(sv), ValRepr::Slot(ds)) => {
                    let size = self.lfunc.vreg(sv).ty.mem_size_for(self.target);
                    return self.emit(
                        bb,
                        LirInstKind::Store {
                            addr: AddrMode::FrameOffset {
                                slot: ds,
                                offset: 0,
                            },
                            val: sv,
                            size,
                            volatile: false,
                        },
                        span,
                    );
                }
                (ValRepr::Slot(ss), ValRepr::Scalar(dv)) => {
                    let size = self.lfunc.vreg(dv).ty.mem_size_for(self.target);
                    self.emit(
                        bb,
                        LirInstKind::Load {
                            dst: dv,
                            addr: AddrMode::FrameOffset {
                                slot: ss,
                                offset: 0,
                            },
                            size,
                            volatile: false,
                        },
                        span,
                    )?;
                    return self.mask_subwidth_in_place(bb, dv, to_ty, span);
                }
                (ValRepr::Scalar(sv), ValRepr::Scalar(dv)) => {
                    return self.lower_cast(bb, op, sv, from_ty, dv, to_ty, span);
                }
            }
        }

        let ft = self.mir.ty(from_ty).clone();
        let tt = self.mir.ty(to_ty).clone();
        match (op, ft, tt) {
            (CastOp::Trunc, MirType::Int(_), MirType::Int(tb)) => match (src, dst) {
                (ValRepr::Slot(ss), ValRepr::Scalar(dv)) => {
                    let (lo, _) = self.load_i128_slot(bb, ss, span)?;
                    let tw = legalize_int_bits(tb)?;
                    let narrowed = if tw == IntWidth::I64 {
                        lo
                    } else {
                        let tmp = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntTrunc {
                                from: IntWidth::I64,
                                to: tw,
                                dst: tmp,
                                src: lo,
                            },
                            span,
                        )?;
                        tmp
                    };
                    let masked = self.mask_subwidth(bb, narrowed, tb.bits(), tw, span)?;
                    self.emit(
                        bb,
                        LirInstKind::Move {
                            dst: dv,
                            src: masked,
                        },
                        span,
                    )
                }
                (ValRepr::Slot(ss), ValRepr::Slot(ds)) => {
                    let (lo, hi) = self.load_i128_slot(bb, ss, span)?;
                    let (mlo, mhi) = self.mask_wide_pair(bb, lo, hi, tb.bits(), span)?;
                    self.store_i128_slot(bb, ds, mlo, mhi, span)
                }
                _ => Ok(()),
            },
            (CastOp::ZExt | CastOp::SExt, MirType::Int(fb), MirType::Int(tb)) => {
                let signed = op == CastOp::SExt;
                let (lo, hi) = match src {
                    ValRepr::Scalar(sv) => {
                        let fw = legalize_int_bits(fb)?;
                        let adj = if signed {
                            self.sext_subwidth(bb, sv, fb.bits(), fw, span)?
                        } else {
                            self.mask_subwidth(bb, sv, fb.bits(), fw, span)?
                        };
                        let lo64 = self.extend_to_i64(bb, adj, signed, span)?;
                        let hi64 = if signed {
                            let sh63 = self.const_int(bb, LirType::I64, 63, span)?;
                            let h = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::IntBin {
                                    op: IntBinOp::AShr,
                                    width: IntWidth::I64,
                                    dst: h,
                                    lhs: lo64,
                                    rhs: sh63,
                                },
                                span,
                            )?;
                            h
                        } else {
                            self.const_int(bb, LirType::I64, 0, span)?
                        };
                        (lo64, hi64)
                    }
                    ValRepr::Slot(ss) => {
                        let (l0, h0) = self.load_i128_slot(bb, ss, span)?;
                        if signed {
                            self.sext_wide_pair(bb, l0, h0, fb.bits(), span)?
                        } else {
                            self.mask_wide_pair(bb, l0, h0, fb.bits(), span)?
                        }
                    }
                };
                if let ValRepr::Slot(ds) = dst {
                    let (mlo, mhi) = self.mask_wide_pair(bb, lo, hi, tb.bits(), span)?;
                    self.store_i128_slot(bb, ds, mlo, mhi, span)?;
                }
                Ok(())
            }
            (CastOp::PtrToInt, MirType::Ptr, MirType::Int(tb)) => {
                if let (ValRepr::Scalar(sv), ValRepr::Slot(ds)) = (src, dst) {
                    let pw = self.target.ptr_int_width();
                    let as_p = self.lfunc.add_vreg(pw.to_lir_type(), RegRole::General)?;
                    self.emit(bb, LirInstKind::BitCast { dst: as_p, src: sv }, span)?;
                    let lo = self.extend_to_i64(bb, as_p, false, span)?;
                    let hi = self.const_int(bb, LirType::I64, 0, span)?;
                    let (mlo, mhi) = self.mask_wide_pair(bb, lo, hi, tb.bits(), span)?;
                    self.store_i128_slot(bb, ds, mlo, mhi, span)?;
                }
                Ok(())
            }
            (CastOp::IntToPtr, MirType::Int(_), MirType::Ptr) => {
                if let (ValRepr::Slot(ss), ValRepr::Scalar(dv)) = (src, dst) {
                    let (lo, _) = self.load_i128_slot(bb, ss, span)?;
                    let pw = self.target.ptr_int_width();
                    let pv = if pw == IntWidth::I64 {
                        lo
                    } else {
                        let tmp = self.lfunc.add_vreg(pw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntTrunc {
                                from: IntWidth::I64,
                                to: pw,
                                dst: tmp,
                                src: lo,
                            },
                            span,
                        )?;
                        tmp
                    };
                    self.emit(bb, LirInstKind::BitCast { dst: dv, src: pv }, span)?;
                }
                Ok(())
            }
            (CastOp::SiToFp | CastOp::UiToFp, MirType::Int(fb), MirType::Float(fk)) => {
                let signed = op == CastOp::SiToFp;
                let (lo, hi) = match src {
                    ValRepr::Slot(ss) => {
                        let (l0, h0) = self.load_i128_slot(bb, ss, span)?;
                        if signed {
                            self.sext_wide_pair(bb, l0, h0, fb.bits(), span)?
                        } else {
                            self.mask_wide_pair(bb, l0, h0, fb.bits(), span)?
                        }
                    }
                    ValRepr::Scalar(sv) => {
                        let fw = legalize_int_bits(fb)?;
                        let adj = if signed {
                            self.sext_subwidth(bb, sv, fb.bits(), fw, span)?
                        } else {
                            self.mask_subwidth(bb, sv, fb.bits(), fw, span)?
                        };
                        let lo64 = self.extend_to_i64(bb, adj, signed, span)?;
                        let hi64 = if signed {
                            let sh63 = self.const_int(bb, LirType::I64, 63, span)?;
                            let h = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::IntBin {
                                    op: IntBinOp::AShr,
                                    width: IntWidth::I64,
                                    dst: h,
                                    lhs: lo64,
                                    rhs: sh63,
                                },
                                span,
                            )?;
                            h
                        } else {
                            self.const_int(bb, LirType::I64, 0, span)?
                        };
                        (lo64, hi64)
                    }
                };
                let (is_neg, mag_lo, mag_hi) = if signed {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c0 = b.c64(0)?;
                    let neg = b.icmp(IntPred::SLt, IntWidth::I64, hi, c0)?;
                    let (nh, nl) = pair_sub(&mut b, IntWidth::I64, c0, c0, hi, lo)?;
                    (neg, b.sel(neg, nl, lo)?, b.sel(neg, nh, hi)?)
                } else {
                    (self.const_int(bb, LirType::I8, 0, span)?, lo, hi)
                };
                match (fk, dst) {
                    (FloatKind::F32, ValRepr::Scalar(dv)) => {
                        let raw = self.lfunc.add_vreg(LirType::F32, RegRole::General)?;
                        self.emit_helper_call(
                            bb,
                            HelperKind::U128ToF32,
                            &[mag_lo, mag_hi],
                            Some(raw),
                            span,
                        )?;
                        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                        let rb = b.bitcast(LirType::I32, raw)?;
                        let sm = b.c32(0x8000_0000)?;
                        let nb = b.ibin(IntBinOp::Or, IntWidth::I32, rb, sm)?;
                        let nf = b.bitcast(LirType::F32, nb)?;
                        let fin = b.sel(is_neg, nf, raw)?;
                        b.mov(dv, fin)
                    }
                    (FloatKind::F64, ValRepr::Scalar(dv)) => {
                        let raw = self.lfunc.add_vreg(LirType::F64, RegRole::General)?;
                        self.emit_helper_call(
                            bb,
                            HelperKind::U128ToF64,
                            &[mag_lo, mag_hi],
                            Some(raw),
                            span,
                        )?;
                        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                        let rb = b.bitcast(LirType::I64, raw)?;
                        let sm = b.c64(F128_SIGN_HI)?;
                        let nb = b.ibin(IntBinOp::Or, IntWidth::I64, rb, sm)?;
                        let nf = b.bitcast(LirType::F64, nb)?;
                        let fin = b.sel(is_neg, nf, raw)?;
                        b.mov(dv, fin)
                    }
                    (FloatKind::F128, ValRepr::Slot(ds)) => {
                        let (_, rlo, rhi) = self.call_pair_out_helper(
                            bb,
                            HelperKind::U128ToF128,
                            &[mag_lo, mag_hi],
                            16,
                            span,
                        )?;
                        let final_hi = {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let sm = b.c64(F128_SIGN_HI)?;
                            let nh = b.ibin(IntBinOp::Or, IntWidth::I64, rhi, sm)?;
                            b.sel(is_neg, nh, rhi)?
                        };
                        self.store_i128_slot(bb, ds, rlo, final_hi, span)
                    }
                    _ => Ok(()),
                }
            }
            (CastOp::FpToSi | CastOp::FpToUi, MirType::Float(fk), MirType::Int(tb)) => {
                let signed = op == CastOp::FpToSi;
                let (rlo, rhi) = match (fk, src) {
                    (FloatKind::F32 | FloatKind::F64, ValRepr::Scalar(sv)) => {
                        let f64_v = if fk == FloatKind::F32 {
                            let tmp = self.lfunc.add_vreg(LirType::F64, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::FloatCast {
                                    from: LirFloatKind::F32,
                                    to: LirFloatKind::F64,
                                    dst: tmp,
                                    src: sv,
                                },
                                span,
                            )?;
                            tmp
                        } else {
                            sv
                        };
                        let hk = if signed {
                            HelperKind::F64ToI128
                        } else {
                            HelperKind::F64ToU128
                        };
                        let (_, lo, hi) = self.call_pair_out_helper(bb, hk, &[f64_v], 16, span)?;
                        (lo, hi)
                    }
                    (FloatKind::F128, ValRepr::Slot(ss)) => {
                        let pair = self.load_i128_slot(bb, ss, span)?;
                        let hk = if signed {
                            HelperKind::F128ToI128
                        } else {
                            HelperKind::F128ToU128
                        };
                        let args_arr: [VReg; 2] = pair.into();
                        let (_, lo, hi) = self.call_pair_out_helper(bb, hk, &args_arr, 16, span)?;
                        (lo, hi)
                    }
                    _ => return Ok(()),
                };
                // Clamp to target bit width (matching const_eval saturating semantics) then store.
                let (clo, chi) = self.clamp_i128_to_bits(bb, rlo, rhi, tb.bits(), signed, span)?;
                match dst {
                    ValRepr::Slot(ds) => {
                        let (ml, mh) = self.mask_wide_pair(bb, clo, chi, tb.bits(), span)?;
                        self.store_i128_slot(bb, ds, ml, mh, span)
                    }
                    ValRepr::Scalar(dv) => {
                        let tw = legalize_int_bits(tb)?;
                        let narrowed = if tw == IntWidth::I64 {
                            clo
                        } else {
                            let tmp = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::IntTrunc {
                                    from: IntWidth::I64,
                                    to: tw,
                                    dst: tmp,
                                    src: clo,
                                },
                                span,
                            )?;
                            tmp
                        };
                        let masked = self.mask_subwidth(bb, narrowed, tb.bits(), tw, span)?;
                        self.emit(
                            bb,
                            LirInstKind::Move {
                                dst: dv,
                                src: masked,
                            },
                            span,
                        )
                    }
                }
            }
            (CastOp::FpTrunc, MirType::Float(FloatKind::F128), MirType::Float(fk)) => {
                if let (ValRepr::Slot(ss), ValRepr::Scalar(dv)) = (src, dst) {
                    let pair = self.load_i128_slot(bb, ss, span)?;
                    let hk = if fk == FloatKind::F32 {
                        HelperKind::F128ToF32
                    } else {
                        HelperKind::F128ToF64
                    };
                    let args_arr: [VReg; 2] = pair.into();
                    self.emit_helper_call(bb, hk, &args_arr, Some(dv), span)?;
                }
                Ok(())
            }
            (CastOp::FpExt, MirType::Float(fk), MirType::Float(FloatKind::F128)) => {
                if let (ValRepr::Scalar(sv), ValRepr::Slot(ds)) = (src, dst) {
                    let f64_v = if fk == FloatKind::F32 {
                        let tmp = self.lfunc.add_vreg(LirType::F64, RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::FloatCast {
                                from: LirFloatKind::F32,
                                to: LirFloatKind::F64,
                                dst: tmp,
                                src: sv,
                            },
                            span,
                        )?;
                        tmp
                    } else {
                        sv
                    };
                    let (_, rlo, rhi) =
                        self.call_pair_out_helper(bb, HelperKind::F64ToF128, &[f64_v], 16, span)?;
                    self.store_i128_slot(bb, ds, rlo, rhi, span)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn clamp_i128_to_bits(
        &mut self,
        bb: LirBlockId,
        lo: VReg,
        hi: VReg,
        bits: u8,
        signed: bool,
        span: Span,
    ) -> Result<(VReg, VReg)> {
        if bits == 128 {
            return Ok((lo, hi));
        }
        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
        if signed {
            let min_val = -(1_i128 << (bits - 1));
            let max_val = (1_i128 << (bits - 1)) - 1;
            let min_u = min_val.cast_unsigned();
            let max_u = max_val.cast_unsigned();
            #[expect(clippy::cast_possible_truncation, reason = "explicit 128-bit split")]
            let (min_lo, min_hi) = (b.c64(min_u as u64)?, b.c64((min_u >> 64) as u64)?);
            #[expect(clippy::cast_possible_truncation, reason = "explicit 128-bit split")]
            let (max_lo, max_hi) = (b.c64(max_u as u64)?, b.c64((max_u >> 64) as u64)?);

            let lt_min = {
                let hs = b.icmp(IntPred::SLt, IntWidth::I64, hi, min_hi)?;
                let he = b.icmp(IntPred::Eq, IntWidth::I64, hi, min_hi)?;
                let ls = b.icmp(IntPred::ULt, IntWidth::I64, lo, min_lo)?;
                let tie = b.ibin(IntBinOp::And, IntWidth::I8, he, ls)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, hs, tie)?
            };
            let gt_max = {
                let hs = b.icmp(IntPred::SGt, IntWidth::I64, hi, max_hi)?;
                let he = b.icmp(IntPred::Eq, IntWidth::I64, hi, max_hi)?;
                let ls = b.icmp(IntPred::UGt, IntWidth::I64, lo, max_lo)?;
                let tie = b.ibin(IntBinOp::And, IntWidth::I8, he, ls)?;
                b.ibin(IntBinOp::Or, IntWidth::I8, hs, tie)?
            };
            let l0 = b.sel(lt_min, min_lo, lo)?;
            let h0 = b.sel(lt_min, min_hi, hi)?;
            Ok((b.sel(gt_max, max_lo, l0)?, b.sel(gt_max, max_hi, h0)?))
        } else {
            let max_u = (1_u128 << bits) - 1;
            #[expect(clippy::cast_possible_truncation, reason = "explicit 128-bit split")]
            let (max_lo, max_hi) = (b.c64(max_u as u64)?, b.c64((max_u >> 64) as u64)?);
            let gt_max = pair_ugt(&mut b, IntWidth::I64, hi, lo, max_hi, max_lo)?;
            Ok((b.sel(gt_max, max_lo, lo)?, b.sel(gt_max, max_hi, hi)?))
        }
    }

    /// Lowers wide-int (`65..=128`) bit-manipulation and overflow intrinsics.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "covers Clz, Ctz, Popcnt, Bswap, BitReverse, Rotl, Rotr, and all 6 overflow intrinsics on 65..=128-bit ints"
    )]
    pub(crate) fn lower_wide_int_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        orig_bits: u8,
        args: &[ValRepr],
        dst: ValRepr,
        res_ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        let ValRepr::Slot(a_slot) = *args.first().unwrap_or(&dst) else {
            return Ok(());
        };
        let (al0, ah0) = self.load_i128_slot(bb, a_slot, span)?;
        match intrinsic {
            Intrinsic::Clz
            | Intrinsic::Ctz
            | Intrinsic::Popcnt
            | Intrinsic::Bswap
            | Intrinsic::BitReverse => {
                let ValRepr::Slot(dst_slot) = dst else {
                    return Ok(());
                };
                let (al, ah) = self.mask_wide_pair(bb, al0, ah0, orig_bits, span)?;
                let (rl, rh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c0 = b.c64(0)?;
                    let c64 = b.c64(64)?;
                    match intrinsic {
                        Intrinsic::Clz => {
                            let hi_z = b.icmp(IntPred::Eq, IntWidth::I64, ah, c0)?;
                            let ch = b.iun(IntUnOp::Clz, IntWidth::I64, ah)?;
                            let cl = b.iun(IntUnOp::Clz, IntWidth::I64, al)?;
                            let cl_p = b.ibin(IntBinOp::Add, IntWidth::I64, cl, c64)?;
                            let raw = b.sel(hi_z, cl_p, ch)?;
                            let bias = b.c64(u64::from(128 - orig_bits))?;
                            (b.ibin(IntBinOp::Sub, IntWidth::I64, raw, bias)?, c0)
                        }
                        Intrinsic::Ctz => {
                            let ah_guard = if orig_bits < 128 {
                                let sent = b.c64(1_u64 << (orig_bits - 64))?;
                                b.ibin(IntBinOp::Or, IntWidth::I64, ah, sent)?
                            } else {
                                ah
                            };
                            let lo_z = b.icmp(IntPred::Eq, IntWidth::I64, al, c0)?;
                            let cl = b.iun(IntUnOp::Ctz, IntWidth::I64, al)?;
                            let ch = b.iun(IntUnOp::Ctz, IntWidth::I64, ah_guard)?;
                            let ch_p = b.ibin(IntBinOp::Add, IntWidth::I64, ch, c64)?;
                            (b.sel(lo_z, ch_p, cl)?, c0)
                        }
                        Intrinsic::Popcnt => {
                            let pl = b.iun(IntUnOp::Popcnt, IntWidth::I64, al)?;
                            let ph = b.iun(IntUnOp::Popcnt, IntWidth::I64, ah)?;
                            (b.ibin(IntBinOp::Add, IntWidth::I64, pl, ph)?, c0)
                        }
                        _ => {
                            let op = if intrinsic == Intrinsic::Bswap {
                                IntUnOp::Bswap
                            } else {
                                IntUnOp::BitReverse
                            };
                            let nlo = b.iun(op, IntWidth::I64, ah)?;
                            let nhi = b.iun(op, IntWidth::I64, al)?;
                            if orig_bits < 128 {
                                let extra = b.c64(u64::from(128 - orig_bits))?;
                                let (sh_h, sh_l) =
                                    pair_lshr(&mut b, IntWidth::I64, nhi, nlo, extra)?;
                                (sh_l, sh_h)
                            } else {
                                (nlo, nhi)
                            }
                        }
                    }
                };
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::Rotl | Intrinsic::Rotr => {
                let (ValRepr::Slot(r_slot), ValRepr::Slot(dst_slot)) =
                    (*args.get(1).unwrap_or(&dst), dst)
                else {
                    return Ok(());
                };
                let (rl0, rh0) = self.load_i128_slot(bb, r_slot, span)?;
                let (al, ah) = self.mask_wide_pair(bb, al0, ah0, orig_bits, span)?;
                let (rl, rh) = self.mask_wide_pair(bb, rl0, rh0, orig_bits, span)?;
                let amt = self.wide_shift_amount(bb, rl, rh, orig_bits, span)?;
                let (out_lo, out_hi) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c0 = b.c64(0)?;
                    let c_nb = b.c64(u64::from(orig_bits))?;
                    let is_z = b.icmp(IntPred::Eq, IntWidth::I64, amt, c0)?;
                    let inv = b.ibin(IntBinOp::Sub, IntWidth::I64, c_nb, amt)?;
                    let (p1h, p1l, p2h, p2l) = if intrinsic == Intrinsic::Rotl {
                        let (a1h, a1l) = pair_shl(&mut b, IntWidth::I64, ah, al, amt)?;
                        let (a2h, a2l) = pair_lshr(&mut b, IntWidth::I64, ah, al, inv)?;
                        (a1h, a1l, a2h, a2l)
                    } else {
                        let (a1h, a1l) = pair_lshr(&mut b, IntWidth::I64, ah, al, amt)?;
                        let (a2h, a2l) = pair_shl(&mut b, IntWidth::I64, ah, al, inv)?;
                        (a1h, a1l, a2h, a2l)
                    };
                    let ch = b.ibin(IntBinOp::Or, IntWidth::I64, p1h, p2h)?;
                    let cl = b.ibin(IntBinOp::Or, IntWidth::I64, p1l, p2l)?;
                    (b.sel(is_z, al, cl)?, b.sel(is_z, ah, ch)?)
                };
                let (ml, mh) = self.mask_wide_pair(bb, out_lo, out_hi, orig_bits, span)?;
                self.store_i128_slot(bb, dst_slot, ml, mh, span)
            }
            Intrinsic::SAddOverflow
            | Intrinsic::UAddOverflow
            | Intrinsic::SSubOverflow
            | Intrinsic::USubOverflow
            | Intrinsic::SMulOverflow
            | Intrinsic::UMulOverflow => {
                let (ValRepr::Slot(b_slot), ValRepr::Slot(res_slot)) =
                    (*args.get(1).unwrap_or(&dst), dst)
                else {
                    return Ok(());
                };
                let (bl0, bh0) = self.load_i128_slot(bb, b_slot, span)?;
                let is_signed = matches!(
                    intrinsic,
                    Intrinsic::SAddOverflow | Intrinsic::SSubOverflow | Intrinsic::SMulOverflow
                );
                let (al, ah) = if is_signed {
                    self.sext_wide_pair(bb, al0, ah0, orig_bits, span)?
                } else {
                    self.mask_wide_pair(bb, al0, ah0, orig_bits, span)?
                };
                let (bl, bh) = if is_signed {
                    self.sext_wide_pair(bb, bl0, bh0, orig_bits, span)?
                } else {
                    self.mask_wide_pair(bb, bl0, bh0, orig_bits, span)?
                };
                let (raw_lo, raw_hi, ovf) = match intrinsic {
                    Intrinsic::UAddOverflow => {
                        let (sl, sh) = {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let (h, l) = pair_add(&mut b, IntWidth::I64, ah, al, bh, bl)?;
                            (l, h)
                        };
                        let (ml, mh) = self.mask_wide_pair(bb, sl, sh, orig_bits, span)?;
                        let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                        let ovf = if orig_bits < 128 {
                            let ne_h = b.icmp(IntPred::Ne, IntWidth::I64, sh, mh)?;
                            let ne_l = b.icmp(IntPred::Ne, IntWidth::I64, sl, ml)?;
                            b.ibin(IntBinOp::Or, IntWidth::I8, ne_h, ne_l)?
                        } else {
                            pair_ugt(&mut b, IntWidth::I64, ah, al, sh, sl)?
                        };
                        (ml, mh, ovf)
                    }
                    Intrinsic::USubOverflow => {
                        let (sl, sh, ovf) = {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let (h, l) = pair_sub(&mut b, IntWidth::I64, ah, al, bh, bl)?;
                            let ov = pair_ugt(&mut b, IntWidth::I64, bh, bl, ah, al)?;
                            (l, h, ov)
                        };
                        let (ml, mh) = self.mask_wide_pair(bb, sl, sh, orig_bits, span)?;
                        (ml, mh, ovf)
                    }
                    Intrinsic::SAddOverflow | Intrinsic::SSubOverflow => {
                        let (sl, sh) = {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let (h, l) = if intrinsic == Intrinsic::SAddOverflow {
                                pair_add(&mut b, IntWidth::I64, ah, al, bh, bl)?
                            } else {
                                pair_sub(&mut b, IntWidth::I64, ah, al, bh, bl)?
                            };
                            (l, h)
                        };
                        let (ml, mh) = self.mask_wide_pair(bb, sl, sh, orig_bits, span)?;
                        let ovf = if orig_bits < 128 {
                            let (rl, rh) = self.sext_wide_pair(bb, ml, mh, orig_bits, span)?;
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let ne_h = b.icmp(IntPred::Ne, IntWidth::I64, rh, sh)?;
                            let ne_l = b.icmp(IntPred::Ne, IntWidth::I64, rl, sl)?;
                            b.ibin(IntBinOp::Or, IntWidth::I8, ne_h, ne_l)?
                        } else {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let c0 = b.c64(0)?;
                            let (x1, x2) = if intrinsic == Intrinsic::SAddOverflow {
                                (
                                    b.ibin(IntBinOp::Xor, IntWidth::I64, mh, ah)?,
                                    b.ibin(IntBinOp::Xor, IntWidth::I64, mh, bh)?,
                                )
                            } else {
                                (
                                    b.ibin(IntBinOp::Xor, IntWidth::I64, ah, bh)?,
                                    b.ibin(IntBinOp::Xor, IntWidth::I64, ah, mh)?,
                                )
                            };
                            let both = b.ibin(IntBinOp::And, IntWidth::I64, x1, x2)?;
                            b.icmp(IntPred::SLt, IntWidth::I64, both, c0)?
                        };
                        (ml, mh, ovf)
                    }
                    _ => {
                        // Exact 256-bit product for 65..=128-bit signed/unsigned multiply overflow.
                        let (w3, w2, w1, w0) = {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let (p0h, p0l) = mul_wide(&mut b, IntWidth::I64, al, bl)?;
                            let (p1h, p1l) = mul_wide(&mut b, IntWidth::I64, al, bh)?;
                            let (p2h, p2l) = mul_wide(&mut b, IntWidth::I64, ah, bl)?;
                            let (p3h, p3l) = mul_wide(&mut b, IntWidth::I64, ah, bh)?;
                            let s1a = b.ibin(IntBinOp::Add, IntWidth::I64, p0h, p1l)?;
                            let c1a_b = b.icmp(IntPred::ULt, IntWidth::I64, s1a, p0h)?;
                            let c1a = b.zext(IntWidth::I8, IntWidth::I64, c1a_b)?;
                            let rw1 = b.ibin(IntBinOp::Add, IntWidth::I64, s1a, p2l)?;
                            let c1b_b = b.icmp(IntPred::ULt, IntWidth::I64, rw1, s1a)?;
                            let c1b = b.zext(IntWidth::I8, IntWidth::I64, c1b_b)?;
                            let car1 = b.ibin(IntBinOp::Add, IntWidth::I64, c1a, c1b)?;
                            let s2a = b.ibin(IntBinOp::Add, IntWidth::I64, p1h, p2h)?;
                            let c2a_b = b.icmp(IntPred::ULt, IntWidth::I64, s2a, p1h)?;
                            let c2a = b.zext(IntWidth::I8, IntWidth::I64, c2a_b)?;
                            let s2b = b.ibin(IntBinOp::Add, IntWidth::I64, s2a, p3l)?;
                            let c2b_b = b.icmp(IntPred::ULt, IntWidth::I64, s2b, s2a)?;
                            let c2b = b.zext(IntWidth::I8, IntWidth::I64, c2b_b)?;
                            let rw2 = b.ibin(IntBinOp::Add, IntWidth::I64, s2b, car1)?;
                            let c2c_b = b.icmp(IntPred::ULt, IntWidth::I64, rw2, s2b)?;
                            let c2c = b.zext(IntWidth::I8, IntWidth::I64, c2c_b)?;
                            let car2_0 = b.ibin(IntBinOp::Add, IntWidth::I64, c2a, c2b)?;
                            let car2 = b.ibin(IntBinOp::Add, IntWidth::I64, car2_0, c2c)?;
                            let rw3 = b.ibin(IntBinOp::Add, IntWidth::I64, p3h, car2)?;
                            (rw3, rw2, rw1, p0l)
                        };
                        let (ml, mh) = self.mask_wide_pair(bb, w0, w1, orig_bits, span)?;
                        let ovf = if is_signed {
                            let (rl, rh) = self.sext_wide_pair(bb, ml, mh, orig_bits, span)?;
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let c63 = b.c64(63)?;
                            let a_neg = b.ibin(IntBinOp::AShr, IntWidth::I64, ah, c63)?;
                            let b_neg = b.ibin(IntBinOp::AShr, IntWidth::I64, bh, c63)?;
                            let cal = b.ibin(IntBinOp::And, IntWidth::I64, a_neg, bl)?;
                            let cah = b.ibin(IntBinOp::And, IntWidth::I64, a_neg, bh)?;
                            let cbl = b.ibin(IntBinOp::And, IntWidth::I64, b_neg, al)?;
                            let cbh = b.ibin(IntBinOp::And, IntWidth::I64, b_neg, ah)?;
                            let (sh0_h, sh0_l) = pair_sub(&mut b, IntWidth::I64, w3, w2, cah, cal)?;
                            let (sh_h, sh_l) =
                                pair_sub(&mut b, IntWidth::I64, sh0_h, sh0_l, cbh, cbl)?;
                            let exp_hi = b.ibin(IntBinOp::AShr, IntWidth::I64, rh, c63)?;
                            let lb1 = b.icmp(IntPred::Ne, IntWidth::I64, w1, rh)?;
                            let lb2 = b.icmp(IntPred::Ne, IntWidth::I64, w0, rl)?;
                            let hb1 = b.icmp(IntPred::Ne, IntWidth::I64, sh_h, exp_hi)?;
                            let hb2 = b.icmp(IntPred::Ne, IntWidth::I64, sh_l, exp_hi)?;
                            let b1 = b.ibin(IntBinOp::Or, IntWidth::I8, lb1, lb2)?;
                            let b2 = b.ibin(IntBinOp::Or, IntWidth::I8, hb1, hb2)?;
                            b.ibin(IntBinOp::Or, IntWidth::I8, b1, b2)?
                        } else {
                            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                            let c0 = b.c64(0)?;
                            let lb1 = b.icmp(IntPred::Ne, IntWidth::I64, w1, mh)?;
                            let hi_or = b.ibin(IntBinOp::Or, IntWidth::I64, w3, w2)?;
                            let hb = b.icmp(IntPred::Ne, IntWidth::I64, hi_or, c0)?;
                            b.ibin(IntBinOp::Or, IntWidth::I8, lb1, hb)?
                        };
                        (ml, mh, ovf)
                    }
                };
                // Store `(val_res, ovf)` into `res_slot`.
                self.store_i128_slot(bb, res_slot, raw_lo, raw_hi, span)?;
                let ok_off = i32::try_from(self.dl.field_offset(self.mir, res_ty, 1).unwrap_or(16))
                    .unwrap_or(16);
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::FrameOffset {
                            slot: res_slot,
                            offset: ok_off,
                        },
                        val: ovf,
                        size: MemSize::B1,
                        volatile: false,
                    },
                    span,
                )
            }
            _ => Ok(()),
        }
    }

    /// Lowers `f128` math intrinsics (`FAbs`, `FSqrt`, `FMin`, `FMax`, `FTrunc`, `FFloor`,
    /// `FCeil`, `FRound`, `Fma`).
    #[expect(
        clippy::too_many_lines,
        reason = "covers all floating-point math intrinsics for binary128"
    )]
    pub(crate) fn lower_f128_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        args: &[ValRepr],
        dst_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let Some(&ValRepr::Slot(a_slot)) = args.first() else {
            return Ok(());
        };
        let (al, ah) = self.load_i128_slot(bb, a_slot, span)?;
        match intrinsic {
            Intrinsic::FAbs => {
                let mask = self.const_int(bb, LirType::I64, !F128_SIGN_HI, span)?;
                let nh = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::And,
                        width: IntWidth::I64,
                        dst: nh,
                        lhs: ah,
                        rhs: mask,
                    },
                    span,
                )?;
                self.store_i128_slot(bb, dst_slot, al, nh, span)
            }
            Intrinsic::FSqrt => {
                let (_, rl, rh) =
                    self.call_pair_out_helper(bb, HelperKind::F128Sqrt, &[al, ah], 16, span)?;
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::FTrunc => {
                let (_, rl, rh) =
                    self.call_pair_out_helper(bb, HelperKind::F128Trunc, &[al, ah], 16, span)?;
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::FFloor | Intrinsic::FCeil => {
                let (_, tl, th) =
                    self.call_pair_out_helper(bb, HelperKind::F128Trunc, &[al, ah], 16, span)?;
                let ord = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.emit_helper_call(bb, HelperKind::F128Cmp, &[al, ah, tl, th], Some(ord), span)?;
                let (want_code, delta_hi) = if intrinsic == Intrinsic::FFloor {
                    (1_u8, F128_NEG_ONE_HI)
                } else {
                    (2_u8, F128_ONE_HI)
                };
                let c0 = self.const_int(bb, LirType::I64, 0, span)?;
                let dhi = self.const_int(bb, LirType::I64, delta_hi, span)?;
                let (_, adj_l, adj_h) = self.call_pair_out_helper(
                    bb,
                    HelperKind::F128Add,
                    &[tl, th, c0, dhi],
                    16,
                    span,
                )?;
                let (rl, rh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let w = b.c8(want_code)?;
                    let need = b.icmp(IntPred::Eq, IntWidth::I8, ord, w)?;
                    (b.sel(need, adj_l, tl)?, b.sel(need, adj_h, th)?)
                };
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::FRound => {
                let (sign, abs_hi) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let sm = b.c64(F128_SIGN_HI)?;
                    let am = b.c64(!F128_SIGN_HI)?;
                    (
                        b.ibin(IntBinOp::And, IntWidth::I64, ah, sm)?,
                        b.ibin(IntBinOp::And, IntWidth::I64, ah, am)?,
                    )
                };
                let (_, tl, th) =
                    self.call_pair_out_helper(bb, HelperKind::F128Trunc, &[al, abs_hi], 16, span)?;
                let neg_th = {
                    let sm = self.const_int(bb, LirType::I64, F128_SIGN_HI, span)?;
                    let v = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Xor,
                            width: IntWidth::I64,
                            dst: v,
                            lhs: th,
                            rhs: sm,
                        },
                        span,
                    )?;
                    v
                };
                let (_, fl, fh) = self.call_pair_out_helper(
                    bb,
                    HelperKind::F128Add,
                    &[al, abs_hi, tl, neg_th],
                    16,
                    span,
                )?;
                let c0 = self.const_int(bb, LirType::I64, 0, span)?;
                let half_hi = self.const_int(bb, LirType::I64, F128_HALF_HI, span)?;
                let one_hi = self.const_int(bb, LirType::I64, F128_ONE_HI, span)?;
                let cmp_half = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.emit_helper_call(
                    bb,
                    HelperKind::F128Cmp,
                    &[fl, fh, c0, half_hi],
                    Some(cmp_half),
                    span,
                )?;
                let (_, tpl, tph) = self.call_pair_out_helper(
                    bb,
                    HelperKind::F128Add,
                    &[tl, th, c0, one_hi],
                    16,
                    span,
                )?;
                let cmp_nan = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.emit_helper_call(
                    bb,
                    HelperKind::F128Cmp,
                    &[al, ah, al, ah],
                    Some(cmp_nan),
                    span,
                )?;
                let (rl, rh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c8_0 = b.c8(0)?;
                    let c8_2 = b.c8(2)?;
                    let c8_3 = b.c8(3)?;
                    let is_eq = b.icmp(IntPred::Eq, IntWidth::I8, cmp_half, c8_0)?;
                    let is_gt = b.icmp(IntPred::Eq, IntWidth::I8, cmp_half, c8_2)?;
                    let ge_half = b.ibin(IntBinOp::Or, IntWidth::I8, is_eq, is_gt)?;
                    let rnd_l = b.sel(ge_half, tpl, tl)?;
                    let rnd_h0 = b.sel(ge_half, tph, th)?;
                    let rnd_h = b.ibin(IntBinOp::Or, IntWidth::I64, rnd_h0, sign)?;
                    let is_nan = b.icmp(IntPred::Eq, IntWidth::I8, cmp_nan, c8_3)?;
                    let qbit = b.c64(F128_QBIT_HI)?;
                    let qnan_h = b.ibin(IntBinOp::Or, IntWidth::I64, ah, qbit)?;
                    (b.sel(is_nan, al, rnd_l)?, b.sel(is_nan, qnan_h, rnd_h)?)
                };
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::FMin | Intrinsic::FMax => {
                let Some(&ValRepr::Slot(b_slot)) = args.get(1) else {
                    return Ok(());
                };
                let (bl, bh) = self.load_i128_slot(bb, b_slot, span)?;
                let cmp_a = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                let cmp_b = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                let cmp_ab = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.emit_helper_call(
                    bb,
                    HelperKind::F128Cmp,
                    &[al, ah, al, ah],
                    Some(cmp_a),
                    span,
                )?;
                self.emit_helper_call(
                    bb,
                    HelperKind::F128Cmp,
                    &[bl, bh, bl, bh],
                    Some(cmp_b),
                    span,
                )?;
                self.emit_helper_call(
                    bb,
                    HelperKind::F128Cmp,
                    &[al, ah, bl, bh],
                    Some(cmp_ab),
                    span,
                )?;
                let (rl, rh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    let c0 = b.c64(0)?;
                    let c_am = b.c64(!F128_SIGN_HI)?;
                    let c8_3 = b.c8(3)?;
                    let a_nan = b.icmp(IntPred::Eq, IntWidth::I8, cmp_a, c8_3)?;
                    let b_nan = b.icmp(IntPred::Eq, IntWidth::I8, cmp_b, c8_3)?;
                    let a_abs_h = b.ibin(IntBinOp::And, IntWidth::I64, ah, c_am)?;
                    let b_abs_h = b.ibin(IntBinOp::And, IntWidth::I64, bh, c_am)?;
                    let a_or = b.ibin(IntBinOp::Or, IntWidth::I64, a_abs_h, al)?;
                    let b_or = b.ibin(IntBinOp::Or, IntWidth::I64, b_abs_h, bl)?;
                    let az = b.icmp(IntPred::Eq, IntWidth::I64, a_or, c0)?;
                    let bz = b.icmp(IntPred::Eq, IntWidth::I64, b_or, c0)?;
                    let both_z = b.ibin(IntBinOp::And, IntWidth::I8, az, bz)?;
                    let z_hi = if intrinsic == Intrinsic::FMin {
                        b.ibin(IntBinOp::Or, IntWidth::I64, ah, bh)?
                    } else {
                        b.ibin(IntBinOp::And, IntWidth::I64, ah, bh)?
                    };
                    let want_code = if intrinsic == Intrinsic::FMin {
                        b.c8(1)?
                    } else {
                        b.c8(2)?
                    };
                    let want_a = b.icmp(IntPred::Eq, IntWidth::I8, cmp_ab, want_code)?;
                    let ord_l = b.sel(want_a, al, bl)?;
                    let ord_h = b.sel(want_a, ah, bh)?;
                    let r0_l = b.sel(both_z, c0, ord_l)?;
                    let r0_h = b.sel(both_z, z_hi, ord_h)?;
                    let r1_l = b.sel(b_nan, al, r0_l)?;
                    let r1_h = b.sel(b_nan, ah, r0_h)?;
                    (b.sel(a_nan, bl, r1_l)?, b.sel(a_nan, bh, r1_h)?)
                };
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            Intrinsic::Fma => {
                let (Some(&ValRepr::Slot(b_slot)), Some(&ValRepr::Slot(c_slot))) =
                    (args.get(1), args.get(2))
                else {
                    return Ok(());
                };
                let (bl, bh) = self.load_i128_slot(bb, b_slot, span)?;
                let (cl, ch) = self.load_i128_slot(bb, c_slot, span)?;
                let (_, rl, rh) = self.call_pair_out_helper(
                    bb,
                    HelperKind::F128Fma,
                    &[al, ah, bl, bh, cl, ch],
                    16,
                    span,
                )?;
                self.store_i128_slot(bb, dst_slot, rl, rh, span)
            }
            _ => Ok(()),
        }
    }

    // =========================================================================
    // SIMD Vector Lowering (Scalarized over contiguous FrameSlots)
    // =========================================================================

    fn load_vec_lane(
        &mut self,
        bb: LirBlockId,
        vec_slot: FrameSlotId,
        elem_ty: MirTypeId,
        lane: usize,
        span: Span,
    ) -> Result<ValRepr> {
        let elem_sz = self.dl.size_of(self.mir, elem_ty);
        let off = i32::try_from(elem_sz.saturating_mul(lane as u64)).unwrap_or(0);
        if is_slot_value_type(self.mir.ty(elem_ty)) {
            let tmp = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
            let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let src_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let dst_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let len_v =
                self.const_int(bb, self.target.ptr_int_width().to_lir_type(), elem_sz, span)?;
            self.emit(
                bb,
                LirInstKind::FrameAddr {
                    dst: base,
                    slot: vec_slot,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::PtrAddImm {
                    dst: src_p,
                    base,
                    offset: i64::from(off),
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::FrameAddr {
                    dst: dst_p,
                    slot: tmp,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::MemCopy {
                    dst: dst_p,
                    src: src_p,
                    len: len_v,
                    volatile: false,
                },
                span,
            )?;
            Ok(ValRepr::Slot(tmp))
        } else {
            let lty = legalize_scalar_type(self.mir, elem_ty)?;
            let v = self.lfunc.add_vreg(lty, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::Load {
                    dst: v,
                    addr: AddrMode::FrameOffset {
                        slot: vec_slot,
                        offset: off,
                    },
                    size: lty.mem_size_for(self.target),
                    volatile: false,
                },
                span,
            )?;
            self.mask_subwidth_in_place(bb, v, elem_ty, span)?;
            Ok(ValRepr::Scalar(v))
        }
    }

    fn store_vec_lane(
        &mut self,
        bb: LirBlockId,
        vec_slot: FrameSlotId,
        elem_ty: MirTypeId,
        lane: usize,
        val: ValRepr,
        span: Span,
    ) -> Result<()> {
        let elem_sz = self.dl.size_of(self.mir, elem_ty);
        let off = i32::try_from(elem_sz.saturating_mul(lane as u64)).unwrap_or(0);
        match val {
            ValRepr::Scalar(v) => {
                let size = self.lfunc.vreg(v).ty.mem_size_for(self.target);
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::FrameOffset {
                            slot: vec_slot,
                            offset: off,
                        },
                        val: v,
                        size,
                        volatile: false,
                    },
                    span,
                )
            }
            ValRepr::Slot(src_slot) => {
                let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                let dst_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                let src_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                let len_v =
                    self.const_int(bb, self.target.ptr_int_width().to_lir_type(), elem_sz, span)?;
                self.emit(
                    bb,
                    LirInstKind::FrameAddr {
                        dst: base,
                        slot: vec_slot,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::PtrAddImm {
                        dst: dst_p,
                        base,
                        offset: i64::from(off),
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::FrameAddr {
                        dst: src_p,
                        slot: src_slot,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::MemCopy {
                        dst: dst_p,
                        src: src_p,
                        len: len_v,
                        volatile: false,
                    },
                    span,
                )
            }
        }
    }

    pub(crate) fn lower_vec_splat(
        &mut self,
        bb: LirBlockId,
        val: ValueId,
        lanes: u16,
        dst_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let elem_ty = self.mfunc.value_ty(val);
        let vr = self.val_repr(val);
        for i in 0..usize::from(lanes) {
            self.store_vec_lane(bb, dst_slot, elem_ty, i, vr, span)?;
        }
        Ok(())
    }

    pub(crate) fn lower_vec_extract(
        &mut self,
        bb: LirBlockId,
        vec: ValueId,
        lane: ValueId,
        res_id: ValueId,
        span: Span,
    ) -> Result<LirBlockId> {
        let (vec_slot, vec_ty) = self.agg(vec);
        let MirType::Vector { elem, lanes } = *self.mir.ty(vec_ty) else {
            return Ok(bb);
        };
        let (ok_bb, lane_ptr) = self.checked_vec_lane_ptr(bb, vec_slot, elem, lanes, lane, span)?;
        if let Some(&(dst_slot, _)) = self.agg_map.get(&res_id) {
            let elem_sz = self.dl.size_of(self.mir, elem);
            let dst_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let len_v = self.const_int(
                ok_bb,
                self.target.ptr_int_width().to_lir_type(),
                elem_sz,
                span,
            )?;
            self.emit(
                ok_bb,
                LirInstKind::FrameAddr {
                    dst: dst_p,
                    slot: dst_slot,
                },
                span,
            )?;
            self.emit(
                ok_bb,
                LirInstKind::MemCopy {
                    dst: dst_p,
                    src: lane_ptr,
                    len: len_v,
                    volatile: false,
                },
                span,
            )?;
        } else {
            let dst = self.scalar(res_id);
            let size = self.lfunc.vreg(dst).ty.mem_size_for(self.target);
            self.emit(
                ok_bb,
                LirInstKind::Load {
                    dst,
                    addr: AddrMode::BaseOffset {
                        base: lane_ptr,
                        offset: 0,
                    },
                    size,
                    volatile: false,
                },
                span,
            )?;
            self.mask_subwidth_in_place(ok_bb, dst, elem, span)?;
        }
        Ok(ok_bb)
    }

    pub(crate) fn lower_vec_insert(
        &mut self,
        bb: LirBlockId,
        vec: ValueId,
        val: ValueId,
        lane: ValueId,
        res_id: ValueId,
        span: Span,
    ) -> Result<LirBlockId> {
        let (src_slot, vec_ty) = self.agg(vec);
        let (dst_slot, _) = self.agg(res_id);
        let MirType::Vector { elem, lanes } = *self.mir.ty(vec_ty) else {
            return Ok(bb);
        };
        let total = self.dl.size_of(self.mir, vec_ty);
        emit_slot_copy_to_slot(self.lfunc, bb, dst_slot, src_slot, total, self.target, span)?;
        let (ok_bb, lane_ptr) = self.checked_vec_lane_ptr(bb, dst_slot, elem, lanes, lane, span)?;
        if let Some(&(val_slot, _)) = self.agg_map.get(&val) {
            let elem_sz = self.dl.size_of(self.mir, elem);
            let src_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let len_v = self.const_int(
                ok_bb,
                self.target.ptr_int_width().to_lir_type(),
                elem_sz,
                span,
            )?;
            self.emit(
                ok_bb,
                LirInstKind::FrameAddr {
                    dst: src_p,
                    slot: val_slot,
                },
                span,
            )?;
            self.emit(
                ok_bb,
                LirInstKind::MemCopy {
                    dst: lane_ptr,
                    src: src_p,
                    len: len_v,
                    volatile: false,
                },
                span,
            )?;
        } else {
            let v = self.scalar(val);
            let size = self.lfunc.vreg(v).ty.mem_size_for(self.target);
            self.emit(
                ok_bb,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: lane_ptr,
                        offset: 0,
                    },
                    val: v,
                    size,
                    volatile: false,
                },
                span,
            )?;
        }
        Ok(ok_bb)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "emits signed/unsigned bounds check, OOB trap block, and lane address calculation"
    )]
    fn checked_vec_lane_ptr(
        &mut self,
        bb: LirBlockId,
        vec_slot: FrameSlotId,
        elem: MirTypeId,
        lanes: u16,
        lane: ValueId,
        span: Span,
    ) -> Result<(LirBlockId, VReg)> {
        let ptr_w = self.target.ptr_int_width();
        let ptr_ty = ptr_w.to_lir_type();
        let lane_ty = self.mfunc.value_ty(lane);
        let (idx_p, oob) = if let Some(&(lslot, _)) = self.agg_map.get(&lane) {
            let (lo, hi) = self.load_i128_slot(bb, lslot, span)?;
            let c0 = self.const_int(bb, LirType::I64, 0, span)?;
            let c_lanes = self.const_int(bb, LirType::I64, u64::from(lanes), span)?;
            let hi_nz = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            let lo_oob = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            let bad = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I64,
                    dst: hi_nz,
                    lhs: hi,
                    rhs: c0,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::UGe,
                    width: IntWidth::I64,
                    dst: lo_oob,
                    lhs: lo,
                    rhs: c_lanes,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Or,
                    width: IntWidth::I8,
                    dst: bad,
                    lhs: hi_nz,
                    rhs: lo_oob,
                },
                span,
            )?;
            let ip = self.convert_to_ptr_int(bb, lo, false, span)?;
            (ip, bad)
        } else {
            let lv = self.scalar(lane);
            let lb = crate::lower_mir::int_bits_of_mir(self.mir, lane_ty);
            let lw = legalize_int_bits(lb)?;
            let clean = self.mask_subwidth(bb, lv, lb.bits(), lw, span)?;
            let c_lanes = self.const_int(bb, lw.to_lir_type(), u64::from(lanes), span)?;
            let bad = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::UGe,
                    width: lw,
                    dst: bad,
                    lhs: clean,
                    rhs: c_lanes,
                },
                span,
            )?;
            let ip = self.convert_to_ptr_int(bb, clean, false, span)?;
            (ip, bad)
        };

        let trap_bb = self.lfunc.add_block(None, span)?;
        let ok_bb = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(
            bb,
            LirTerm::CondBranch {
                cond: oob,
                then_bb: trap_bb,
                else_bb: ok_bb,
            },
        );
        self.lfunc.set_terminator(trap_bb, LirTerm::Trap(2));

        let elem_sz = self.dl.size_of(self.mir, elem);
        let stride_v = self.const_int(ok_bb, ptr_ty, elem_sz, span)?;
        let byte_off = self.lfunc.add_vreg(ptr_ty, RegRole::General)?;
        self.emit(
            ok_bb,
            LirInstKind::IntBin {
                op: IntBinOp::Mul,
                width: ptr_w,
                dst: byte_off,
                lhs: idx_p,
                rhs: stride_v,
            },
            span,
        )?;
        let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        let lane_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            ok_bb,
            LirInstKind::FrameAddr {
                dst: base,
                slot: vec_slot,
            },
            span,
        )?;
        self.emit(
            ok_bb,
            LirInstKind::PtrAdd {
                dst: lane_ptr,
                base,
                offset: byte_off,
            },
            span,
        )?;
        Ok((ok_bb, lane_ptr))
    }

    pub(crate) fn lower_vec_shuffle(
        &mut self,
        bb: LirBlockId,
        lhs: ValueId,
        rhs: ValueId,
        mask: &[u16],
        dst_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        let (lhs_slot, vec_ty) = self.agg(lhs);
        let (rhs_slot, _) = self.agg(rhs);
        let MirType::Vector { elem, lanes } = *self.mir.ty(vec_ty) else {
            return Ok(());
        };
        for (out_i, &m) in mask.iter().enumerate() {
            let (src_slot, src_lane) = if m < lanes {
                (lhs_slot, usize::from(m))
            } else {
                (rhs_slot, usize::from(m - lanes))
            };
            let v = self.load_vec_lane(bb, src_slot, elem, src_lane, span)?;
            self.store_vec_lane(bb, dst_slot, elem, out_i, v, span)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "scalarizes lane-wise vector binary operation across slot operands"
    )]
    pub(crate) fn lower_vec_binary(
        &mut self,
        bb: LirBlockId,
        op: BinOp,
        elem: MirTypeId,
        lanes: u16,
        dst_slot: FrameSlotId,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        for i in 0..usize::from(lanes) {
            let lv = self.load_vec_lane(bb, lhs_slot, elem, i, span)?;
            let rv = self.load_vec_lane(bb, rhs_slot, elem, i, span)?;
            let out = self.lower_lane_binary(bb, op, elem, lv, rv, span)?;
            self.store_vec_lane(bb, dst_slot, elem, i, out, span)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "scalarizes lane-wise vector unary operation across slot operands"
    )]
    pub(crate) fn lower_vec_unary(
        &mut self,
        bb: LirBlockId,
        op: stratum_mir::UnOp,
        elem: MirTypeId,
        lanes: u16,
        dst_slot: FrameSlotId,
        src_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        for i in 0..usize::from(lanes) {
            let sv = self.load_vec_lane(bb, src_slot, elem, i, span)?;
            let out = self.lower_lane_unary(bb, op, elem, sv, span)?;
            self.store_vec_lane(bb, dst_slot, elem, i, out, span)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "scalarizes lane-wise vector comparison across slot operands"
    )]
    pub(crate) fn lower_vec_cmp(
        &mut self,
        bb: LirBlockId,
        op: CmpOp,
        elem: MirTypeId,
        lanes: u16,
        dst_slot: FrameSlotId,
        dst_elem: MirTypeId,
        lhs_slot: FrameSlotId,
        rhs_slot: FrameSlotId,
        span: Span,
    ) -> Result<()> {
        for i in 0..usize::from(lanes) {
            let lv = self.load_vec_lane(bb, lhs_slot, elem, i, span)?;
            let rv = self.load_vec_lane(bb, rhs_slot, elem, i, span)?;
            let dst = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            self.lower_lane_cmp(bb, op, elem, dst, lv, rv, span)?;
            self.store_vec_lane(bb, dst_slot, dst_elem, i, ValRepr::Scalar(dst), span)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "scalarizes lane-wise vector select across cond, then, else, and dst slots"
    )]
    pub(crate) fn lower_vec_select(
        &mut self,
        bb: LirBlockId,
        cond_slot: FrameSlotId,
        cond_elem: MirTypeId,
        then_slot: FrameSlotId,
        else_slot: FrameSlotId,
        dst_slot: FrameSlotId,
        elem: MirTypeId,
        lanes: u16,
        span: Span,
    ) -> Result<()> {
        for i in 0..usize::from(lanes) {
            let ValRepr::Scalar(cv) = self.load_vec_lane(bb, cond_slot, cond_elem, i, span)? else {
                continue;
            };
            let tv = self.load_vec_lane(bb, then_slot, elem, i, span)?;
            let ev = self.load_vec_lane(bb, else_slot, elem, i, span)?;
            let chosen = match (tv, ev) {
                (ValRepr::Scalar(t), ValRepr::Scalar(e)) => {
                    let d = self
                        .lfunc
                        .add_vreg(self.lfunc.vreg(t).ty, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::Select {
                            dst: d,
                            cond: cv,
                            then_val: t,
                            else_val: e,
                        },
                        span,
                    )?;
                    ValRepr::Scalar(d)
                }
                (ValRepr::Slot(ts), ValRepr::Slot(es)) => {
                    let tmp = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem, span)?;
                    let tp = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    let ep = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    let sp = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    self.emit(bb, LirInstKind::FrameAddr { dst: tp, slot: ts }, span)?;
                    self.emit(bb, LirInstKind::FrameAddr { dst: ep, slot: es }, span)?;
                    self.emit(
                        bb,
                        LirInstKind::Select {
                            dst: sp,
                            cond: cv,
                            then_val: tp,
                            else_val: ep,
                        },
                        span,
                    )?;
                    let sz = self.dl.size_of(self.mir, elem);
                    crate::lower_mir::emit_slot_copy_from_ptr(
                        self.lfunc,
                        bb,
                        tmp,
                        sp,
                        sz,
                        self.target,
                        span,
                    )?;
                    ValRepr::Slot(tmp)
                }
                _ => tv,
            };
            self.store_vec_lane(bb, dst_slot, elem, i, chosen, span)?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "scalarizes lane-wise vector cast between source and destination element types"
    )]
    pub(crate) fn lower_vec_cast(
        &mut self,
        bb: LirBlockId,
        op: CastOp,
        from_slot: FrameSlotId,
        from_elem: MirTypeId,
        to_slot: FrameSlotId,
        to_elem: MirTypeId,
        lanes: u16,
        span: Span,
    ) -> Result<()> {
        for i in 0..usize::from(lanes) {
            let sv = self.load_vec_lane(bb, from_slot, from_elem, i, span)?;
            let dv = if is_slot_value_type(self.mir.ty(to_elem)) {
                ValRepr::Slot(alloc_temp_agg_slot(
                    self.mir, self.dl, self.lfunc, to_elem, span,
                )?)
            } else {
                let lty = legalize_scalar_type(self.mir, to_elem)?;
                ValRepr::Scalar(self.lfunc.add_vreg(lty, RegRole::General)?)
            };
            self.lower_ext_cast(bb, op, sv, from_elem, dv, to_elem, span)?;
            self.store_vec_lane(bb, to_slot, to_elem, i, dv, span)?;
        }
        Ok(())
    }

    pub(crate) fn lower_vec_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        args: &[ValueId],
        dst_slot: FrameSlotId,
        vec_ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        let MirType::Vector { elem, lanes } = *self.mir.ty(vec_ty) else {
            return Ok(());
        };
        for i in 0..usize::from(lanes) {
            let mut lane_args = Vec::with_capacity(args.len());
            for &aid in args {
                let (aslot, aty) = self.agg(aid);
                let ae = match *self.mir.ty(aty) {
                    MirType::Vector { elem: e, .. } => e,
                    _ => elem,
                };
                lane_args.push(self.load_vec_lane(bb, aslot, ae, i, span)?);
            }
            let out = self.lower_lane_intrinsic(bb, intrinsic, elem, &lane_args, span)?;
            self.store_vec_lane(bb, dst_slot, elem, i, out, span)?;
        }
        Ok(())
    }

    fn lower_lane_binary(
        &mut self,
        bb: LirBlockId,
        op: BinOp,
        elem_ty: MirTypeId,
        lhs: ValRepr,
        rhs: ValRepr,
        span: Span,
    ) -> Result<ValRepr> {
        match *self.mir.ty(elem_ty) {
            MirType::Int(bits) if bits.bits() > 64 => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                if let (ValRepr::Slot(ls), ValRepr::Slot(rs)) = (lhs, rhs) {
                    self.lower_wide_int_binary(bb, op, bits, dst, ls, rs, span)?;
                }
                Ok(ValRepr::Slot(dst))
            }
            MirType::Float(FloatKind::F128) => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                if let (ValRepr::Slot(ls), ValRepr::Slot(rs)) = (lhs, rhs) {
                    self.lower_f128_binary(bb, op, dst, ls, rs, span)?;
                }
                Ok(ValRepr::Slot(dst))
            }
            _ => {
                let (ValRepr::Scalar(lv), ValRepr::Scalar(rv)) = (lhs, rhs) else {
                    return Ok(lhs);
                };
                let lty = legalize_scalar_type(self.mir, elem_ty)?;
                let dst = self.lfunc.add_vreg(lty, RegRole::General)?;
                self.lower_scalar_binary(bb, op, elem_ty, dst, lv, rv, span)?;
                Ok(ValRepr::Scalar(dst))
            }
        }
    }

    fn lower_lane_unary(
        &mut self,
        bb: LirBlockId,
        op: stratum_mir::UnOp,
        elem_ty: MirTypeId,
        src: ValRepr,
        span: Span,
    ) -> Result<ValRepr> {
        match *self.mir.ty(elem_ty) {
            MirType::Int(bits) if bits.bits() > 64 => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                if let ValRepr::Slot(ss) = src {
                    self.lower_wide_int_unary(bb, op, bits, dst, ss, span)?;
                }
                Ok(ValRepr::Slot(dst))
            }
            MirType::Float(FloatKind::F128) => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                if let ValRepr::Slot(ss) = src {
                    self.lower_f128_neg(bb, dst, ss, span)?;
                }
                Ok(ValRepr::Slot(dst))
            }
            _ => {
                let ValRepr::Scalar(sv) = src else {
                    return Ok(src);
                };
                let lty = legalize_scalar_type(self.mir, elem_ty)?;
                let dst = self.lfunc.add_vreg(lty, RegRole::General)?;
                self.lower_scalar_unary(bb, op, elem_ty, dst, sv, span)?;
                Ok(ValRepr::Scalar(dst))
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "lowers one vector lane comparison across wide-int, f128, and scalar elements"
    )]
    fn lower_lane_cmp(
        &mut self,
        bb: LirBlockId,
        op: CmpOp,
        elem_ty: MirTypeId,
        dst: VReg,
        lhs: ValRepr,
        rhs: ValRepr,
        span: Span,
    ) -> Result<()> {
        match *self.mir.ty(elem_ty) {
            MirType::Int(bits) if bits.bits() > 64 => {
                if let (ValRepr::Slot(ls), ValRepr::Slot(rs)) = (lhs, rhs) {
                    self.lower_wide_int_cmp(bb, op, bits, dst, ls, rs, span)?;
                }
            }
            MirType::Float(FloatKind::F128) => {
                if let (ValRepr::Slot(ls), ValRepr::Slot(rs)) = (lhs, rhs) {
                    self.lower_f128_cmp(bb, op, dst, ls, rs, span)?;
                }
            }
            _ => {
                if let (ValRepr::Scalar(lv), ValRepr::Scalar(rv)) = (lhs, rhs) {
                    self.lower_scalar_cmp(bb, op, elem_ty, dst, lv, rv, span)?;
                }
            }
        }
        Ok(())
    }

    fn lower_lane_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        elem_ty: MirTypeId,
        args: &[ValRepr],
        span: Span,
    ) -> Result<ValRepr> {
        match *self.mir.ty(elem_ty) {
            MirType::Int(bits) if bits.bits() > 64 => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                self.lower_wide_int_intrinsic(
                    bb,
                    intrinsic,
                    bits.bits(),
                    args,
                    ValRepr::Slot(dst),
                    elem_ty,
                    span,
                )?;
                Ok(ValRepr::Slot(dst))
            }
            MirType::Float(FloatKind::F128) => {
                let dst = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, elem_ty, span)?;
                self.lower_f128_intrinsic(bb, intrinsic, args, dst, span)?;
                Ok(ValRepr::Slot(dst))
            }
            _ => {
                let lty = legalize_scalar_type(self.mir, elem_ty)?;
                let dst = self.lfunc.add_vreg(lty, RegRole::General)?;
                let sargs: Vec<VReg> = args
                    .iter()
                    .filter_map(|r| match *r {
                        ValRepr::Scalar(v) => Some(v),
                        ValRepr::Slot(_) => None,
                    })
                    .collect();
                self.lower_scalar_math_intrinsic(bb, intrinsic, elem_ty, &sargs, dst, span)?;
                Ok(ValRepr::Scalar(dst))
            }
        }
    }

    // =========================================================================
    // Wide Atomics (i65..=i128 / f128)
    // =========================================================================

    pub(crate) fn lower_wide_atomic_load(
        &mut self,
        bb: LirBlockId,
        ptr: VReg,
        dst_slot: FrameSlotId,
        ty: MirTypeId,
        ordering: AtomicOrdering,
        span: Span,
    ) -> Result<()> {
        let p2 = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::PtrAddImm {
                dst: p2,
                base: ptr,
                offset: 8,
            },
            span,
        )?;
        let w0 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let w1 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::AtomicLoad {
                dst: w0,
                ptr,
                size: MemSize::B8,
                ordering,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::AtomicLoad {
                dst: w1,
                ptr: p2,
                size: MemSize::B8,
                ordering: AtomicOrdering::Relaxed,
            },
            span,
        )?;
        let (lo, hi) = if self.dl.endian == Endian::Big {
            (w1, w0)
        } else {
            (w0, w1)
        };
        let (mlo, mhi) = if let MirType::Int(bits) = *self.mir.ty(ty) {
            self.mask_wide_pair(bb, lo, hi, bits.bits(), span)?
        } else {
            (lo, hi)
        };
        self.store_i128_slot(bb, dst_slot, mlo, mhi, span)
    }

    pub(crate) fn lower_wide_atomic_store(
        &mut self,
        bb: LirBlockId,
        ptr: VReg,
        val_slot: FrameSlotId,
        ordering: AtomicOrdering,
        span: Span,
    ) -> Result<()> {
        let (lo, hi) = self.load_i128_slot(bb, val_slot, span)?;
        let (w0, w1) = if self.dl.endian == Endian::Big {
            (hi, lo)
        } else {
            (lo, hi)
        };
        let p2 = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::PtrAddImm {
                dst: p2,
                base: ptr,
                offset: 8,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::AtomicStore {
                ptr: p2,
                val: w1,
                size: MemSize::B8,
                ordering: AtomicOrdering::Relaxed,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::AtomicStore {
                ptr,
                val: w0,
                size: MemSize::B8,
                ordering,
            },
            span,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "emits fenced 128-bit atomic read-modify-write"
    )]
    pub(crate) fn lower_wide_atomic_rmw(
        &mut self,
        bb: LirBlockId,
        op: AtomicRmwOp,
        ptr: VReg,
        val_slot: FrameSlotId,
        dst_slot: FrameSlotId,
        ty: MirTypeId,
        ordering: AtomicOrdering,
        span: Span,
    ) -> Result<()> {
        self.emit(bb, LirInstKind::Fence { ordering }, span)?;
        self.lower_wide_atomic_load(bb, ptr, dst_slot, ty, AtomicOrdering::Relaxed, span)?;
        let MirType::Int(bits) = *self.mir.ty(ty) else {
            return Ok(());
        };
        let next_slot = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, ty, span)?;
        match op {
            AtomicRmwOp::Xchg => {
                emit_slot_copy_to_slot(self.lfunc, bb, next_slot, val_slot, 16, self.target, span)?;
            }
            AtomicRmwOp::Add
            | AtomicRmwOp::Sub
            | AtomicRmwOp::And
            | AtomicRmwOp::Or
            | AtomicRmwOp::Xor => {
                let bop = match op {
                    AtomicRmwOp::Add => BinOp::Add,
                    AtomicRmwOp::Sub => BinOp::Sub,
                    AtomicRmwOp::And => BinOp::And,
                    AtomicRmwOp::Or => BinOp::Or,
                    _ => BinOp::Xor,
                };
                self.lower_wide_int_binary(bb, bop, bits, next_slot, dst_slot, val_slot, span)?;
            }
            AtomicRmwOp::Nand => {
                let tmp = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, ty, span)?;
                self.lower_wide_int_binary(bb, BinOp::And, bits, tmp, dst_slot, val_slot, span)?;
                self.lower_wide_int_unary(bb, stratum_mir::UnOp::Not, bits, next_slot, tmp, span)?;
            }
            AtomicRmwOp::SMax | AtomicRmwOp::SMin | AtomicRmwOp::UMax | AtomicRmwOp::UMin => {
                let cmp = match op {
                    AtomicRmwOp::SMax => CmpOp::SGe,
                    AtomicRmwOp::SMin => CmpOp::SLe,
                    AtomicRmwOp::UMax => CmpOp::UGe,
                    _ => CmpOp::ULe,
                };
                let take_old = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.lower_wide_int_cmp(bb, cmp, bits, take_old, dst_slot, val_slot, span)?;
                let (ol, oh) = self.load_i128_slot(bb, dst_slot, span)?;
                let (vl, vh) = self.load_i128_slot(bb, val_slot, span)?;
                let (nl, nh) = {
                    let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
                    (b.sel(take_old, ol, vl)?, b.sel(take_old, oh, vh)?)
                };
                self.store_i128_slot(bb, next_slot, nl, nh, span)?;
            }
        }
        self.lower_wide_atomic_store(bb, ptr, next_slot, ordering, span)?;
        self.emit(bb, LirInstKind::Fence { ordering }, span)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "emits fenced 128-bit atomic compare-exchange"
    )]
    pub(crate) fn lower_wide_atomic_cmpxchg(
        &mut self,
        bb: LirBlockId,
        ptr: VReg,
        exp_slot: FrameSlotId,
        des_slot: FrameSlotId,
        res_slot: FrameSlotId,
        res_ty: MirTypeId,
        val_ty: MirTypeId,
        success: AtomicOrdering,
        span: Span,
    ) -> Result<()> {
        self.emit(bb, LirInstKind::Fence { ordering: success }, span)?;
        let cur_slot = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, val_ty, span)?;
        self.lower_wide_atomic_load(bb, ptr, cur_slot, val_ty, AtomicOrdering::Relaxed, span)?;
        let MirType::Int(bits) = *self.mir.ty(val_ty) else {
            return Ok(());
        };
        let eq = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.lower_wide_int_cmp(bb, CmpOp::Eq, bits, eq, cur_slot, exp_slot, span)?;
        let (cl, ch) = self.load_i128_slot(bb, cur_slot, span)?;
        let (dl, dh) = self.load_i128_slot(bb, des_slot, span)?;
        let (nl, nh) = {
            let mut b = LirFnBuilder::new(self.lfunc, bb, None, span);
            (b.sel(eq, dl, cl)?, b.sel(eq, dh, ch)?)
        };
        let next_slot = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, val_ty, span)?;
        self.store_i128_slot(bb, next_slot, nl, nh, span)?;
        self.lower_wide_atomic_store(bb, ptr, next_slot, success, span)?;
        self.emit(bb, LirInstKind::Fence { ordering: success }, span)?;

        self.store_i128_slot(bb, res_slot, cl, ch, span)?;
        let ok_off =
            i32::try_from(self.dl.field_offset(self.mir, res_ty, 1).unwrap_or(16)).unwrap_or(16);
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: res_slot,
                    offset: ok_off,
                },
                val: eq,
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )
    }

    // =========================================================================
    // Wide Switch Lowering
    // =========================================================================

    pub(crate) fn lower_wide_switch(
        &mut self,
        bb: LirBlockId,
        scrut_slot: FrameSlotId,
        bits: IntBits,
        default: &BlockTarget,
        cases: &[(u128, BlockTarget)],
        span: Span,
    ) -> Result<()> {
        let default_bb = self.lower_edge_target(default, span)?;
        if cases.is_empty() {
            self.lfunc.set_terminator(bb, LirTerm::Jump(default_bb));
            return Ok(());
        }
        let (sl0, sh0) = self.load_i128_slot(bb, scrut_slot, span)?;
        let (sl, sh) = self.mask_wide_pair(bb, sl0, sh0, bits.bits(), span)?;
        let mut cur_bb = bb;
        for (idx, (key, target)) in cases.iter().enumerate() {
            let target_bb = self.lower_edge_target(target, span)?;
            let next_bb = if idx + 1 == cases.len() {
                default_bb
            } else {
                self.lfunc.add_block(None, span)?
            };
            let key_u = bits.trunc(*key);
            #[expect(clippy::cast_possible_truncation, reason = "explicit 128-bit split")]
            let (kl, kh) = (
                self.const_int(cur_bb, LirType::I64, key_u as u64, span)?,
                self.const_int(cur_bb, LirType::I64, (key_u >> 64) as u64, span)?,
            );
            let eq = {
                let mut b = LirFnBuilder::new(self.lfunc, cur_bb, None, span);
                let e_lo = b.icmp(IntPred::Eq, IntWidth::I64, sl, kl)?;
                let e_hi = b.icmp(IntPred::Eq, IntWidth::I64, sh, kh)?;
                b.ibin(IntBinOp::And, IntWidth::I8, e_lo, e_hi)?
            };
            self.lfunc.set_terminator(
                cur_bb,
                LirTerm::CondBranch {
                    cond: eq,
                    then_bb: target_bb,
                    else_bb: next_bb,
                },
            );
            cur_bb = next_bb;
        }
        Ok(())
    }

    // =========================================================================
    // Variadic va_list Intrinsics
    // =========================================================================

    #[expect(
        clippy::too_many_lines,
        reason = "handles VaStart, VaArg (scalar, wide, aggregate), VaCopy, and VaEnd"
    )]
    pub(crate) fn lower_va_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        args: &[ValueId],
        res_id: Option<ValueId>,
        span: Span,
    ) -> Result<()> {
        let ptr_sz = self.target.ptr_mem_size();
        match intrinsic {
            Intrinsic::VaStart => {
                let ap = self.scalar(*args.first().unwrap_or(&ValueId::from_raw(0)));
                let pack = match self.va_pack_ptr {
                    Some(p) => p,
                    None => self.const_int(bb, LirType::Ptr, 0, span)?,
                };
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::BaseOffset {
                            base: ap,
                            offset: 0,
                        },
                        val: pack,
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )
            }
            Intrinsic::VaCopy => {
                let dst_ap = self.scalar(*args.first().unwrap_or(&ValueId::from_raw(0)));
                let src_ap = self.scalar(*args.get(1).unwrap_or(&ValueId::from_raw(0)));
                let cur = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::Load {
                        dst: cur,
                        addr: AddrMode::BaseOffset {
                            base: src_ap,
                            offset: 0,
                        },
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::BaseOffset {
                            base: dst_ap,
                            offset: 0,
                        },
                        val: cur,
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )
            }
            Intrinsic::VaEnd => {
                let ap = self.scalar(*args.first().unwrap_or(&ValueId::from_raw(0)));
                let null_p = self.const_int(bb, LirType::Ptr, 0, span)?;
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::BaseOffset {
                            base: ap,
                            offset: 0,
                        },
                        val: null_p,
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )
            }
            Intrinsic::VaArg { ty } => {
                let ap = self.scalar(*args.first().unwrap_or(&ValueId::from_raw(0)));
                let cur = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::Load {
                        dst: cur,
                        addr: AddrMode::BaseOffset {
                            base: ap,
                            offset: 0,
                        },
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )?;
                let stride = i64::try_from(va_arg_stride(self.dl, self.mir, ty)).unwrap_or(8);
                let next = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::PtrAddImm {
                        dst: next,
                        base: cur,
                        offset: stride,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::Store {
                        addr: AddrMode::BaseOffset {
                            base: ap,
                            offset: 0,
                        },
                        val: next,
                        size: ptr_sz,
                        volatile: false,
                    },
                    span,
                )?;
                if let Some(rid) = res_id {
                    if let Some(&(dst_slot, _)) = self.agg_map.get(&rid) {
                        let sz = self.dl.size_of(self.mir, ty);
                        crate::lower_mir::emit_slot_copy_from_ptr(
                            self.lfunc,
                            bb,
                            dst_slot,
                            cur,
                            sz,
                            self.target,
                            span,
                        )?;
                    } else {
                        let dst = self.scalar(rid);
                        let size = self.lfunc.vreg(dst).ty.mem_size_for(self.target);
                        self.emit(
                            bb,
                            LirInstKind::Load {
                                dst,
                                addr: AddrMode::BaseOffset {
                                    base: cur,
                                    offset: 0,
                                },
                                size,
                                volatile: false,
                            },
                            span,
                        )?;
                        self.mask_subwidth_in_place(bb, dst, ty, span)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // =========================================================================
    // Portable Exception Unwinding (Invoke / Throw / Resume + Call propagation)
    // =========================================================================

    /// Emits an early-return propagation check after a normal `InstKind::Call` when the module
    /// uses exception unwinding and the current function can unwind.
    pub(crate) fn emit_call_unwind_check(
        &mut self,
        bb: LirBlockId,
        span: Span,
    ) -> Result<LirBlockId> {
        let Some(exc) = self.exc_state else {
            return Ok(bb);
        };
        let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::GlobalAddr {
                dst: base,
                global: exc.global_id,
            },
            span,
        )?;
        let active = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: active,
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::ACTIVE_OFF,
                },
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )?;
        let prop_bb = self.lfunc.add_block(None, span)?;
        let cont_bb = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(
            bb,
            LirTerm::CondBranch {
                cond: active,
                then_bb: prop_bb,
                else_bb: cont_bb,
            },
        );
        self.emit_dummy_unwind_return(prop_bb, span)?;
        Ok(cont_bb)
    }

    /// Emits a zero-valued return from `bb` to unwind the current stack frame cleanly through its
    /// standard epilogue (restoring callee-saved registers and SP/FP on every ISA).
    fn emit_dummy_unwind_return(&mut self, bb: LirBlockId, span: Span) -> Result<()> {
        let mut rets = Vec::new();
        for ret_spec in self.lfunc.returns.clone() {
            let v = self.lfunc.add_vreg(ret_spec.ty, RegRole::General)?;
            match ret_spec.ty {
                LirType::F32 => {
                    self.emit(bb, LirInstKind::ConstFloat32 { dst: v, bits: 0 }, span)?;
                }
                LirType::F64 => {
                    self.emit(bb, LirInstKind::ConstFloat64 { dst: v, bits: 0 }, span)?;
                }
                _ => {
                    self.emit(bb, LirInstKind::ConstInt { dst: v, value: 0 }, span)?;
                }
            }
            rets.push(crate::inst::CallRet {
                vreg: v,
                loc: ret_spec.loc,
            });
        }
        self.lfunc.set_terminator(bb, LirTerm::Return(rets));
        Ok(())
    }

    /// Lowers `Terminator::Throw` and `Terminator::Resume`.
    pub(crate) fn lower_throw_or_resume(
        &mut self,
        bb: LirBlockId,
        exception: ValueId,
        selector: ValueId,
        span: Span,
    ) -> Result<()> {
        let Some(exc) = self.exc_state else {
            self.lfunc.set_terminator(bb, LirTerm::Trap(1));
            return Ok(());
        };
        let exc_v = self.scalar(exception);
        let sel_v = self.scalar(selector);
        let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::GlobalAddr {
                dst: base,
                global: exc.global_id,
            },
            span,
        )?;
        let depth = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: depth,
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::DEPTH_OFF,
                },
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;
        let c0 = self.const_int(bb, LirType::I32, 0, span)?;
        let uncaught = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I32,
                dst: uncaught,
                lhs: depth,
                rhs: c0,
            },
            span,
        )?;
        let trap_bb = self.lfunc.add_block(None, span)?;
        let unwind_bb = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(
            bb,
            LirTerm::CondBranch {
                cond: uncaught,
                then_bb: trap_bb,
                else_bb: unwind_bb,
            },
        );
        self.lfunc.set_terminator(trap_bb, LirTerm::Trap(1));

        let c1 = self.const_int(unwind_bb, LirType::I8, 1, span)?;
        self.emit(
            unwind_bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::ACTIVE_OFF,
                },
                val: c1,
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            unwind_bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::SELECTOR_OFF,
                },
                val: sel_v,
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            unwind_bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::EXCEPTION_OFF,
                },
                val: exc_v,
                size: self.target.ptr_mem_size(),
                volatile: false,
            },
            span,
        )?;
        self.emit_dummy_unwind_return(unwind_bb, span)
    }

    /// Lowers `Terminator::Invoke { callee, args, normal, unwind }`.
    #[expect(
        clippy::too_many_lines,
        reason = "coordinates handler depth tracking, invoke call, normal return edge, and unwind landing pad"
    )]
    pub(crate) fn lower_invoke(
        &mut self,
        bb: LirBlockId,
        callee: Callee,
        args: &[ValueId],
        normal: &BlockTarget,
        unwind: &BlockTarget,
        span: Span,
    ) -> Result<()> {
        let Some(exc) = self.exc_state else {
            return Ok(());
        };
        let ret_ty = match callee {
            Callee::Direct(fid) => {
                let (_, rt, _) = crate::lower_mir::mir_func_sig(self.mir, self.mir.func(fid).sig);
                rt
            }
            Callee::Indirect { sig, .. } => {
                let (_, rt, _) = crate::lower_mir::mir_func_sig(self.mir, sig);
                rt
            }
        };
        let has_ret = !matches!(self.mir.ty(ret_ty), MirType::Void);

        // Increment active handler depth before the invoke call.
        let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::GlobalAddr {
                dst: base,
                global: exc.global_id,
            },
            span,
        )?;
        let depth0 = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: depth0,
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::DEPTH_OFF,
                },
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;
        let c1_32 = self.const_int(bb, LirType::I32, 1, span)?;
        let depth1 = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: depth1,
                lhs: depth0,
                rhs: c1_32,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base,
                    offset: ExcStateGlobal::DEPTH_OFF,
                },
                val: depth1,
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;

        // Determine implicit return destination (first block parameter of `normal` when non-void).
        let normal_ret_val = if has_ret {
            self.mfunc.block(normal.block).params.first().copied()
        } else {
            None
        };
        let call_ret_temp = if let Some(rv) = normal_ret_val {
            if let Some(&(_, ty)) = self.agg_map.get(&rv) {
                Some(ValRepr::Slot(alloc_temp_agg_slot(
                    self.mir, self.dl, self.lfunc, ty, span,
                )?))
            } else {
                let lty = legalize_scalar_type(self.mir, ret_ty)?;
                Some(ValRepr::Scalar(self.lfunc.add_vreg(lty, RegRole::General)?))
            }
        } else {
            None
        };

        self.lower_call_with_ret(bb, callee, args, call_ret_temp, false, span)?;

        // Restore handler depth after call returns (reload base since call clobbers caller-saved regs).
        let base2 = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::GlobalAddr {
                dst: base2,
                global: exc.global_id,
            },
            span,
        )?;
        let depth_after = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: depth_after,
                addr: AddrMode::BaseOffset {
                    base: base2,
                    offset: ExcStateGlobal::DEPTH_OFF,
                },
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;
        let c1_after = self.const_int(bb, LirType::I32, 1, span)?;
        let depth_dec = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width: IntWidth::I32,
                dst: depth_dec,
                lhs: depth_after,
                rhs: c1_after,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: base2,
                    offset: ExcStateGlobal::DEPTH_OFF,
                },
                val: depth_dec,
                size: MemSize::B4,
                volatile: false,
            },
            span,
        )?;

        let active = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::Load {
                dst: active,
                addr: AddrMode::BaseOffset {
                    base: base2,
                    offset: ExcStateGlobal::ACTIVE_OFF,
                },
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )?;

        let normal_tramp = self.lfunc.add_block(None, span)?;
        let unwind_tramp = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(
            bb,
            LirTerm::CondBranch {
                cond: active,
                then_bb: unwind_tramp,
                else_bb: normal_tramp,
            },
        );

        // Normal continuation trampoline: pass implicit return value + normal.args.
        {
            let prefix: Vec<ValRepr> = call_ret_temp.into_iter().collect();
            self.emit_edge_copies_with_prefix(normal_tramp, normal, &prefix, span)?;
            let dest = self.block_map[&normal.block];
            self.lfunc.set_terminator(normal_tramp, LirTerm::Jump(dest));
        }

        // Unwind continuation trampoline: clear active, load (exc_ptr, selector), jump to unwind.
        {
            let c0_8 = self.const_int(unwind_tramp, LirType::I8, 0, span)?;
            self.emit(
                unwind_tramp,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: base2,
                        offset: ExcStateGlobal::ACTIVE_OFF,
                    },
                    val: c0_8,
                    size: MemSize::B1,
                    volatile: false,
                },
                span,
            )?;
            let exc_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
            let sel = self.lfunc.add_vreg(LirType::I32, RegRole::General)?;
            self.emit(
                unwind_tramp,
                LirInstKind::Load {
                    dst: exc_ptr,
                    addr: AddrMode::BaseOffset {
                        base: base2,
                        offset: ExcStateGlobal::EXCEPTION_OFF,
                    },
                    size: self.target.ptr_mem_size(),
                    volatile: false,
                },
                span,
            )?;
            self.emit(
                unwind_tramp,
                LirInstKind::Load {
                    dst: sel,
                    addr: AddrMode::BaseOffset {
                        base: base2,
                        offset: ExcStateGlobal::SELECTOR_OFF,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                span,
            )?;
            let prefix = [ValRepr::Scalar(exc_ptr), ValRepr::Scalar(sel)];
            self.emit_edge_copies_with_prefix(unwind_tramp, unwind, &prefix, span)?;
            let dest = self.block_map[&unwind.block];
            self.lfunc.set_terminator(unwind_tramp, LirTerm::Jump(dest));
        }

        Ok(())
    }
}

/// Arithmetic right shift of a 128-bit `(hi, lo)` pair by `0 <= sh < 128`.
fn pair_ashr(b: &mut LirFnBuilder<'_>, hi: VReg, lo: VReg, sh: VReg) -> Result<(VReg, VReg)> {
    let c0 = b.c64(0)?;
    let c63 = b.c64(63)?;
    let c64 = b.c64(64)?;

    let is_z = b.icmp(IntPred::Eq, IntWidth::I64, sh, c0)?;
    let ge64 = b.icmp(IntPred::UGe, IntWidth::I64, sh, c64)?;

    // Case 1: 1 <= sh < 64
    let small_bad = b.ibin(IntBinOp::Or, IntWidth::I8, is_z, ge64)?;
    let s1 = b.sel(small_bad, c0, sh)?;
    let inv1_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c64, s1)?;
    let inv1 = b.sel(small_bad, c0, inv1_raw)?;
    let hi_s1 = b.ibin(IntBinOp::AShr, IntWidth::I64, hi, s1)?;
    let lo_r1 = b.ibin(IntBinOp::LShr, IntWidth::I64, lo, s1)?;
    let hi_l1 = b.ibin(IntBinOp::Shl, IntWidth::I64, hi, inv1)?;
    let lo_s1 = b.ibin(IntBinOp::Or, IntWidth::I64, lo_r1, hi_l1)?;

    // Case 2: 64 <= sh < 128
    let s2_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, sh, c64)?;
    let s2 = b.sel(ge64, s2_raw, c0)?;
    let hi_s2 = b.ibin(IntBinOp::AShr, IntWidth::I64, hi, c63)?;
    let lo_s2 = b.ibin(IntBinOp::AShr, IntWidth::I64, hi, s2)?;

    let hi_nz = b.sel(ge64, hi_s2, hi_s1)?;
    let lo_nz = b.sel(ge64, lo_s2, lo_s1)?;
    Ok((b.sel(is_z, hi, hi_nz)?, b.sel(is_z, lo, lo_nz)?))
}

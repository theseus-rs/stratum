//! On-demand target-portable LIR helper synthesis for 128-bit integer division, wide-integer ↔
//! floating-point conversions, and IEEE-754 binary128 (`f128`) arithmetic.
//!
//! Every helper operates on canonical `(lo: i64, hi: i64)` little-endian limb pairs (returning
//! 128-bit values through an explicit output pointer `[lo @ +0, hi @ +8]`) and mirrors
//! `stratum_mir::const_eval` bit-for-bit across all edge cases (NaN, ±Inf, ±0.0, subnormals,
//! and round-to-nearest-even).

#![expect(
    clippy::similar_names,
    reason = "multi-limb 128-bit/256-bit arithmetic and binary128 exponent/mantissa helpers use parallel limb suffixes"
)]

use crate::error::Result;
use crate::inst::{AddrMode, IntBinOp, IntPred, IntUnOp, IntWidth, LirType, MemSize, VReg};
use crate::lower_helpers::{
    LirFnBuilder, mul_wide, pair_add, pair_lshr, pair_shl, pair_shr_sticky, pair_sub, pair_ugt,
};
use crate::model::{LirBlockId, LirFuncId, LirModule};
use stratum_diagnostics::Span;

const F128_SIGN_HI: u64 = 0x8000_0000_0000_0000;
const F128_INF_HI: u64 = 0x7fff_0000_0000_0000;
const F128_QNAN_HI: u64 = 0x7fff_8000_0000_0000;
const F128_FRAC_HI_MASK: u64 = 0x0000_ffff_ffff_ffff;
const F128_IMP_HI: u64 = 1_u64 << 48;
const F128_EXP_BIAS: u64 = 16383;

fn store_pair(b: &mut LirFnBuilder<'_>, ptr: VReg, off: i32, lo: VReg, hi: VReg) -> Result<()> {
    b.store(
        AddrMode::BaseOffset {
            base: ptr,
            offset: off,
        },
        lo,
        MemSize::B8,
    )?;
    b.store(
        AddrMode::BaseOffset {
            base: ptr,
            offset: off + 8,
        },
        hi,
        MemSize::B8,
    )
}

fn pair_uge(
    b: &mut LirFnBuilder<'_>,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<VReg> {
    let hi_gt = b.icmp(IntPred::UGt, IntWidth::I64, a_hi, b_hi)?;
    let hi_eq = b.icmp(IntPred::Eq, IntWidth::I64, a_hi, b_hi)?;
    let lo_ge = b.icmp(IntPred::UGe, IntWidth::I64, a_lo, b_lo)?;
    let tie = b.ibin(IntBinOp::And, IntWidth::I8, hi_eq, lo_ge)?;
    b.ibin(IntBinOp::Or, IntWidth::I8, hi_gt, tie)
}

fn pair_eq(
    b: &mut LirFnBuilder<'_>,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<VReg> {
    let hi_eq = b.icmp(IntPred::Eq, IntWidth::I64, a_hi, b_hi)?;
    let lo_eq = b.icmp(IntPred::Eq, IntWidth::I64, a_lo, b_lo)?;
    b.ibin(IntBinOp::And, IntWidth::I8, hi_eq, lo_eq)
}

fn pair_is_zero(b: &mut LirFnBuilder<'_>, hi: VReg, lo: VReg) -> Result<VReg> {
    let or = b.ibin(IntBinOp::Or, IntWidth::I64, hi, lo)?;
    let zero = b.c64(0)?;
    b.icmp(IntPred::Eq, IntWidth::I64, or, zero)
}

fn pair_clz(b: &mut LirFnBuilder<'_>, hi: VReg, lo: VReg) -> Result<VReg> {
    let zero = b.c64(0)?;
    let c64 = b.c64(64)?;
    let hi_z = b.icmp(IntPred::Eq, IntWidth::I64, hi, zero)?;
    let clz_hi = b.iun(IntUnOp::Clz, IntWidth::I64, hi)?;
    let clz_lo = b.iun(IntUnOp::Clz, IntWidth::I64, lo)?;
    let clz_lo_plus = b.ibin(IntBinOp::Add, IntWidth::I64, clz_lo, c64)?;
    b.sel(hi_z, clz_lo_plus, clz_hi)
}

fn pair_ilog2(b: &mut LirFnBuilder<'_>, hi: VReg, lo: VReg) -> Result<VReg> {
    let c127 = b.c64(127)?;
    let lz = pair_clz(b, hi, lo)?;
    b.ibin(IntBinOp::Sub, IntWidth::I64, c127, lz)
}

/// 256-bit product `(w3, w2, w1, w0)` of two 128-bit unsigned pairs `(a_hi, a_lo) * (b_hi, b_lo)`.
fn mul_u128_to_256(
    b: &mut LirFnBuilder<'_>,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<(VReg, VReg, VReg, VReg)> {
    let (p0_hi, p0_lo) = mul_wide(b, IntWidth::I64, a_lo, b_lo)?;
    let (p1_hi, p1_lo) = mul_wide(b, IntWidth::I64, a_lo, b_hi)?;
    let (p2_hi, p2_lo) = mul_wide(b, IntWidth::I64, a_hi, b_lo)?;
    let (p3_hi, p3_lo) = mul_wide(b, IntWidth::I64, a_hi, b_hi)?;

    let w0 = p0_lo;
    // w1 = p0_hi + p1_lo + p2_lo (with 2 carries into w2)
    let s1a = b.ibin(IntBinOp::Add, IntWidth::I64, p0_hi, p1_lo)?;
    let c1a_b = b.icmp(IntPred::ULt, IntWidth::I64, s1a, p0_hi)?;
    let c1a = b.zext(IntWidth::I8, IntWidth::I64, c1a_b)?;
    let w1 = b.ibin(IntBinOp::Add, IntWidth::I64, s1a, p2_lo)?;
    let c1b_b = b.icmp(IntPred::ULt, IntWidth::I64, w1, s1a)?;
    let c1b = b.zext(IntWidth::I8, IntWidth::I64, c1b_b)?;
    let carry1 = b.ibin(IntBinOp::Add, IntWidth::I64, c1a, c1b)?;

    // w2 = p1_hi + p2_hi + p3_lo + carry1 (with carries into w3)
    let s2a = b.ibin(IntBinOp::Add, IntWidth::I64, p1_hi, p2_hi)?;
    let c2a_b = b.icmp(IntPred::ULt, IntWidth::I64, s2a, p1_hi)?;
    let c2a = b.zext(IntWidth::I8, IntWidth::I64, c2a_b)?;
    let s2b = b.ibin(IntBinOp::Add, IntWidth::I64, s2a, p3_lo)?;
    let c2b_b = b.icmp(IntPred::ULt, IntWidth::I64, s2b, s2a)?;
    let c2b = b.zext(IntWidth::I8, IntWidth::I64, c2b_b)?;
    let w2 = b.ibin(IntBinOp::Add, IntWidth::I64, s2b, carry1)?;
    let c2c_b = b.icmp(IntPred::ULt, IntWidth::I64, w2, s2b)?;
    let c2c = b.zext(IntWidth::I8, IntWidth::I64, c2c_b)?;

    let c2_0 = b.ibin(IntBinOp::Add, IntWidth::I64, c2a, c2b)?;
    let carry2 = b.ibin(IntBinOp::Add, IntWidth::I64, c2_0, c2c)?;
    let w3 = b.ibin(IntBinOp::Add, IntWidth::I64, p3_hi, carry2)?;
    Ok((w3, w2, w1, w0))
}

/// 256-bit unsigned addition `(a3, a2, a1, a0) + (b3, b2, b1, b0)`.
fn add256(
    b: &mut LirFnBuilder<'_>,
    a: (VReg, VReg, VReg, VReg),
    bv: (VReg, VReg, VReg, VReg),
) -> Result<(VReg, VReg, VReg, VReg)> {
    let (h_lo, l_lo) = pair_add(b, IntWidth::I64, a.2, a.3, bv.2, bv.3)?;
    // Carry out of lower 128 bits: (h_lo, l_lo) <u (a.2, a.3)
    let c_lo_b = pair_ugt(b, IntWidth::I64, a.2, a.3, h_lo, l_lo)?;
    let c_lo = b.zext(IntWidth::I8, IntWidth::I64, c_lo_b)?;
    let zero = b.c64(0)?;
    let (t3, t2) = pair_add(b, IntWidth::I64, a.0, a.1, bv.0, bv.1)?;
    let (r3, r2) = pair_add(b, IntWidth::I64, t3, t2, zero, c_lo)?;
    Ok((r3, r2, h_lo, l_lo))
}

/// 256-bit unsigned subtraction `(a3, a2, a1, a0) - (b3, b2, b1, b0)`.
fn sub256(
    b: &mut LirFnBuilder<'_>,
    a: (VReg, VReg, VReg, VReg),
    bv: (VReg, VReg, VReg, VReg),
) -> Result<(VReg, VReg, VReg, VReg)> {
    let borrow_b = pair_ugt(b, IntWidth::I64, bv.2, bv.3, a.2, a.3)?;
    let borrow = b.zext(IntWidth::I8, IntWidth::I64, borrow_b)?;
    let (h_lo, l_lo) = pair_sub(b, IntWidth::I64, a.2, a.3, bv.2, bv.3)?;
    let zero = b.c64(0)?;
    let (t3, t2) = pair_sub(b, IntWidth::I64, a.0, a.1, bv.0, bv.1)?;
    let (r3, r2) = pair_sub(b, IntWidth::I64, t3, t2, zero, borrow)?;
    Ok((r3, r2, h_lo, l_lo))
}

/// 256-bit unsigned greater-than `a > b`.
fn ugt256(
    b: &mut LirFnBuilder<'_>,
    a: (VReg, VReg, VReg, VReg),
    bv: (VReg, VReg, VReg, VReg),
) -> Result<VReg> {
    let hi_gt = pair_ugt(b, IntWidth::I64, a.0, a.1, bv.0, bv.1)?;
    let hi_eq = pair_eq(b, a.0, a.1, bv.0, bv.1)?;
    let lo_gt = pair_ugt(b, IntWidth::I64, a.2, a.3, bv.2, bv.3)?;
    let tie = b.ibin(IntBinOp::And, IntWidth::I8, hi_eq, lo_gt)?;
    b.ibin(IntBinOp::Or, IntWidth::I8, hi_gt, tie)
}

/// 256-bit logical right shift by `sh: i64` (returns 0 if `sh >= 256`).
fn shr256(
    b: &mut LirFnBuilder<'_>,
    v: (VReg, VReg, VReg, VReg),
    sh: VReg,
) -> Result<(VReg, VReg, VReg, VReg)> {
    let c0 = b.c64(0)?;
    let c128 = b.c64(128)?;
    let c256 = b.c64(256)?;

    let is_z = b.icmp(IntPred::Eq, IntWidth::I64, sh, c0)?;
    let ge128 = b.icmp(IntPred::UGe, IntWidth::I64, sh, c128)?;
    let ge256 = b.icmp(IntPred::UGe, IntWidth::I64, sh, c256)?;

    // Case 1: 1 <= sh < 128
    let small_bad = b.ibin(IntBinOp::Or, IntWidth::I8, is_z, ge128)?;
    let s1 = b.sel(small_bad, c0, sh)?;
    let inv1_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, s1)?;
    let inv1 = b.sel(small_bad, c0, inv1_raw)?;
    let (hi1_h, hi1_l) = pair_lshr(b, IntWidth::I64, v.0, v.1, s1)?;
    let (lo1_r_h, lo1_r_l) = pair_lshr(b, IntWidth::I64, v.2, v.3, s1)?;
    let (hi1_l_h, hi1_l_l) = pair_shl(b, IntWidth::I64, v.0, v.1, inv1)?;
    let lo1_h = b.ibin(IntBinOp::Or, IntWidth::I64, lo1_r_h, hi1_l_h)?;
    let lo1_l = b.ibin(IntBinOp::Or, IntWidth::I64, lo1_r_l, hi1_l_l)?;

    // Case 2: 128 <= sh < 256
    let lt128 = b.icmp(IntPred::ULt, IntWidth::I64, sh, c128)?;
    let big_bad = b.ibin(IntBinOp::Or, IntWidth::I8, lt128, ge256)?;
    let s2_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, sh, c128)?;
    let s2 = b.sel(big_bad, c0, s2_raw)?;
    let (lo2_h, lo2_l) = pair_lshr(b, IntWidth::I64, v.0, v.1, s2)?;

    let r3_a = b.sel(ge128, c0, hi1_h)?;
    let r2_a = b.sel(ge128, c0, hi1_l)?;
    let r1_a = b.sel(ge128, lo2_h, lo1_h)?;
    let r0_a = b.sel(ge128, lo2_l, lo1_l)?;

    let r3_b = b.sel(ge256, c0, r3_a)?;
    let r2_b = b.sel(ge256, c0, r2_a)?;
    let r1_b = b.sel(ge256, c0, r1_a)?;
    let r0_b = b.sel(ge256, c0, r0_a)?;

    let r3 = b.sel(is_z, v.0, r3_b)?;
    let r2 = b.sel(is_z, v.1, r2_b)?;
    let r1 = b.sel(is_z, v.2, r1_b)?;
    let r0 = b.sel(is_z, v.3, r0_b)?;
    Ok((r3, r2, r1, r0))
}

/// Returns `I8` (`0`/`1`) indicating whether any of the lowest `count` bits of `v` are non-zero.
fn low_bits_nonzero_256(
    b: &mut LirFnBuilder<'_>,
    v: (VReg, VReg, VReg, VReg),
    count: VReg,
) -> Result<VReg> {
    let c0 = b.c64(0)?;
    let c128 = b.c64(128)?;
    let c256 = b.c64(256)?;
    let is_z = b.icmp(IntPred::Eq, IntWidth::I64, count, c0)?;
    let ge128 = b.icmp(IntPred::UGe, IntWidth::I64, count, c128)?;
    let ge256 = b.icmp(IntPred::UGe, IntWidth::I64, count, c256)?;

    // Low 128: `(v.2, v.3) << (128 - count) != 0` when `1 <= count < 128`
    let bad1 = b.ibin(IntBinOp::Or, IntWidth::I8, is_z, ge128)?;
    let lsh1_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, count)?;
    let lsh1 = b.sel(bad1, c0, lsh1_raw)?;
    let (m1_h, m1_l) = pair_shl(b, IntWidth::I64, v.2, v.3, lsh1)?;
    let m1_or = b.ibin(IntBinOp::Or, IntWidth::I64, m1_h, m1_l)?;
    let nz1 = b.icmp(IntPred::Ne, IntWidth::I64, m1_or, c0)?;

    // High 128: `(v.2 | v.3 != 0) || ((v.0, v.1) << (256 - count) != 0)` when `128 <= count < 256`
    let lt128 = b.icmp(IntPred::ULt, IntWidth::I64, count, c128)?;
    let eq128 = b.icmp(IntPred::Eq, IntWidth::I64, count, c128)?;
    let bad2a = b.ibin(IntBinOp::Or, IntWidth::I8, lt128, ge256)?;
    let bad2 = b.ibin(IntBinOp::Or, IntWidth::I8, bad2a, eq128)?;
    let lsh2_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c256, count)?;
    let lsh2 = b.sel(bad2, c0, lsh2_raw)?;
    let (m2_h, m2_l) = pair_shl(b, IntWidth::I64, v.0, v.1, lsh2)?;
    let m2_or = b.ibin(IntBinOp::Or, IntWidth::I64, m2_h, m2_l)?;
    let hi_nz2_raw = b.icmp(IntPred::Ne, IntWidth::I64, m2_or, c0)?;
    let c8_z = b.c8(0)?;
    let hi_nz2 = b.sel(eq128, c8_z, hi_nz2_raw)?;
    let lo_all = b.ibin(IntBinOp::Or, IntWidth::I64, v.2, v.3)?;
    let lo_nz = b.icmp(IntPred::Ne, IntWidth::I64, lo_all, c0)?;
    let nz2 = b.ibin(IntBinOp::Or, IntWidth::I8, lo_nz, hi_nz2)?;

    let all_hi = b.ibin(IntBinOp::Or, IntWidth::I64, v.0, v.1)?;
    let all_or = b.ibin(IntBinOp::Or, IntWidth::I64, all_hi, lo_all)?;
    let nz_all = b.icmp(IntPred::Ne, IntWidth::I64, all_or, c0)?;

    let r_lt256 = b.sel(ge128, nz2, nz1)?;
    let r_nz = b.sel(ge256, nz_all, r_lt256)?;
    b.sel(is_z, c8_z, r_nz)
}

/// 256-bit right shift with sticky bit OR'd into bit 0.
fn shr_sticky_256(
    b: &mut LirFnBuilder<'_>,
    v: (VReg, VReg, VReg, VReg),
    sh: VReg,
) -> Result<(VReg, VReg, VReg, VReg)> {
    let (r3, r2, r1, r0_raw) = shr256(b, v, sh)?;
    let st_b = low_bits_nonzero_256(b, v, sh)?;
    let st = b.zext(IntWidth::I8, IntWidth::I64, st_b)?;
    let r0 = b.ibin(IntBinOp::Or, IntWidth::I64, r0_raw, st)?;
    Ok((r3, r2, r1, r0))
}

/// Builds 128-bit unsigned division & remainder helper:
/// `fn(a_lo: i64, a_hi: i64, b_lo: i64, b_hi: i64, out_ptr: ptr) -> void`
/// writing `[q_lo @ 0, q_hi @ 8, r_lo @ 16, r_hi @ 24]`. Traps with code 0 if `b == 0`.
pub(crate) fn build_udivrem_i128(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(4).unwrap_or(&VReg::from_raw(0));

    let b_z = pair_is_zero(&mut b, b_hi, b_lo)?;
    let bb_trap = b.new_block()?;
    let bb_init = b.new_block()?;
    let bb_loop = b.new_block()?;
    let bb_body = b.new_block()?;
    let bb_done = b.new_block()?;
    b.br(b_z, bb_trap, bb_init);

    b.switch_to(bb_trap);
    b.trap(0);

    b.switch_to(bb_init);
    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c63 = b.c64(63)?;
    let c128 = b.c64(128)?;

    let q_lo = b.vreg(LirType::I64)?;
    let q_hi = b.vreg(LirType::I64)?;
    let r_lo = b.vreg(LirType::I64)?;
    let r_hi = b.vreg(LirType::I64)?;
    let n_lo = b.vreg(LirType::I64)?;
    let n_hi = b.vreg(LirType::I64)?;
    let cnt = b.vreg(LirType::I64)?;
    b.mov(q_lo, c0)?;
    b.mov(q_hi, c0)?;
    b.mov(r_lo, c0)?;
    b.mov(r_hi, c0)?;
    b.mov(n_lo, a_lo)?;
    b.mov(n_hi, a_hi)?;
    b.mov(cnt, c128)?;
    b.jump(bb_loop);

    b.switch_to(bb_loop);
    let more = b.icmp(IntPred::UGt, IntWidth::I64, cnt, c0)?;
    b.br(more, bb_body, bb_done);

    b.switch_to(bb_body);
    let top_bit = b.ibin(IntBinOp::LShr, IntWidth::I64, n_hi, c63)?;
    let n_lo_top = b.ibin(IntBinOp::LShr, IntWidth::I64, n_lo, c63)?;
    let n_hi_s = b.ibin(IntBinOp::Shl, IntWidth::I64, n_hi, c1)?;
    let next_n_hi = b.ibin(IntBinOp::Or, IntWidth::I64, n_hi_s, n_lo_top)?;
    let next_n_lo = b.ibin(IntBinOp::Shl, IntWidth::I64, n_lo, c1)?;

    let r_lo_top = b.ibin(IntBinOp::LShr, IntWidth::I64, r_lo, c63)?;
    let r_hi_s = b.ibin(IntBinOp::Shl, IntWidth::I64, r_hi, c1)?;
    let r_hi_1 = b.ibin(IntBinOp::Or, IntWidth::I64, r_hi_s, r_lo_top)?;
    let r_lo_s = b.ibin(IntBinOp::Shl, IntWidth::I64, r_lo, c1)?;
    let r_lo_1 = b.ibin(IntBinOp::Or, IntWidth::I64, r_lo_s, top_bit)?;

    let q_lo_top = b.ibin(IntBinOp::LShr, IntWidth::I64, q_lo, c63)?;
    let q_hi_s = b.ibin(IntBinOp::Shl, IntWidth::I64, q_hi, c1)?;
    let next_q_hi = b.ibin(IntBinOp::Or, IntWidth::I64, q_hi_s, q_lo_top)?;
    let q_lo_s = b.ibin(IntBinOp::Shl, IntWidth::I64, q_lo, c1)?;

    let ge = pair_uge(&mut b, r_hi_1, r_lo_1, b_hi, b_lo)?;
    let (sub_hi, sub_lo) = pair_sub(&mut b, IntWidth::I64, r_hi_1, r_lo_1, b_hi, b_lo)?;
    let next_r_hi = b.sel(ge, sub_hi, r_hi_1)?;
    let next_r_lo = b.sel(ge, sub_lo, r_lo_1)?;
    let q_bit = b.zext(IntWidth::I8, IntWidth::I64, ge)?;
    let next_q_lo = b.ibin(IntBinOp::Or, IntWidth::I64, q_lo_s, q_bit)?;
    let next_cnt = b.ibin(IntBinOp::Sub, IntWidth::I64, cnt, c1)?;

    b.mov(n_lo, next_n_lo)?;
    b.mov(n_hi, next_n_hi)?;
    b.mov(r_lo, next_r_lo)?;
    b.mov(r_hi, next_r_hi)?;
    b.mov(q_lo, next_q_lo)?;
    b.mov(q_hi, next_q_hi)?;
    b.mov(cnt, next_cnt)?;
    b.jump(bb_loop);

    b.switch_to(bb_done);
    store_pair(&mut b, out_ptr, 0, q_lo, q_hi)?;
    store_pair(&mut b, out_ptr, 16, r_lo, r_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds exact round-to-nearest-even `u128 -> f32` or `u128 -> f64`.
pub(crate) fn build_u128_to_float(
    lir: &mut LirModule,
    name: &str,
    is_f32: bool,
    span: Span,
) -> Result<LirFuncId> {
    let fty = if is_f32 { LirType::F32 } else { LirType::F64 };
    let (frac_bits, bias, frac_mask, carry_bit) = if is_f32 {
        (23_u64, 127_u64, 0x007f_ffff_u64, 1_u64 << 24)
    } else {
        (52_u64, 1023_u64, (1_u64 << 52) - 1, 1_u64 << 53)
    };
    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[LirType::I64, LirType::I64], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let hi = *params.get(1).unwrap_or(&VReg::from_raw(0));

    let is_z = pair_is_zero(&mut b, hi, lo)?;
    let bb_zero = b.new_block()?;
    let bb_nz = b.new_block()?;
    b.br(is_z, bb_zero, bb_nz);

    b.switch_to(bb_zero);
    let zf = if is_f32 { b.cf32(0)? } else { b.cf64(0)? };
    b.ret_val(zf);

    b.switch_to(bb_nz);
    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c_fb = b.c64(frac_bits)?;
    let c_bias = b.c64(bias)?;
    let c_fmask = b.c64(frac_mask)?;
    let c_carry = b.c64(carry_bit)?;

    let top = pair_ilog2(&mut b, hi, lo)?;
    let le_fb = b.icmp(IntPred::ULe, IntWidth::I64, top, c_fb)?;

    // Case 1: top <= frac_bits -> exact shift left into low limb.
    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c_fb, top)?;
    let lsh = b.sel(le_fb, lsh_raw, c0)?;
    let (_, sig_exact) = pair_shl(&mut b, IntWidth::I64, hi, lo, lsh)?;

    // Case 2: top > frac_bits -> right shift by `sh = top - frac_bits` with RNE.
    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, top, c_fb)?;
    let rsh = b.sel(le_fb, c1, rsh_raw)?;
    let (_, q_lo) = pair_lshr(&mut b, IntWidth::I64, hi, lo, rsh)?;
    let sh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, rsh, c1)?;
    let (_, r_lo) = pair_lshr(&mut b, IntWidth::I64, hi, lo, sh_m1)?;
    let r_bit_w = b.ibin(IntBinOp::And, IntWidth::I64, r_lo, c1)?;
    let round_b = b.icmp(IntPred::Ne, IntWidth::I64, r_bit_w, c0)?;

    let c128 = b.c64(128)?;
    let has_below = b.icmp(IntPred::UGt, IntWidth::I64, rsh, c1)?;
    let st_lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, sh_m1)?;
    let st_lsh = b.sel(has_below, st_lsh_raw, c0)?;
    let (st_h, st_l) = pair_shl(&mut b, IntWidth::I64, hi, lo, st_lsh)?;
    let st_or = b.ibin(IntBinOp::Or, IntWidth::I64, st_h, st_l)?;
    let st_nz = b.icmp(IntPred::Ne, IntWidth::I64, st_or, c0)?;
    let c8_z = b.c8(0)?;
    let sticky_b = b.sel(has_below, st_nz, c8_z)?;

    let q_odd_w = b.ibin(IntBinOp::And, IntWidth::I64, q_lo, c1)?;
    let q_odd = b.icmp(IntPred::Ne, IntWidth::I64, q_odd_w, c0)?;
    let tie_or_st = b.ibin(IntBinOp::Or, IntWidth::I8, sticky_b, q_odd)?;
    let inc_b = b.ibin(IntBinOp::And, IntWidth::I8, round_b, tie_or_st)?;
    let inc = b.zext(IntWidth::I8, IntWidth::I64, inc_b)?;
    let sig_rnd = b.ibin(IntBinOp::Add, IntWidth::I64, q_lo, inc)?;

    let sig = b.sel(le_fb, sig_exact, sig_rnd)?;
    let did_carry = b.icmp(IntPred::Eq, IntWidth::I64, sig, c_carry)?;
    let sig_norm = b.ibin(IntBinOp::LShr, IntWidth::I64, sig, c1)?;
    let final_sig = b.sel(did_carry, sig_norm, sig)?;
    let exp0 = b.ibin(IntBinOp::Add, IntWidth::I64, top, c_bias)?;
    let exp_inc = b.zext(IntWidth::I8, IntWidth::I64, did_carry)?;
    let exp = b.ibin(IntBinOp::Add, IntWidth::I64, exp0, exp_inc)?;

    let exp_sh = b.ibin(IntBinOp::Shl, IntWidth::I64, exp, c_fb)?;
    let frac = b.ibin(IntBinOp::And, IntWidth::I64, final_sig, c_fmask)?;
    let bits64 = b.ibin(IntBinOp::Or, IntWidth::I64, exp_sh, frac)?;
    let res = if is_f32 {
        let bits32 = b.trunc(IntWidth::I64, IntWidth::I32, bits64)?;
        b.bitcast(LirType::F32, bits32)?
    } else {
        b.bitcast(LirType::F64, bits64)?
    };
    b.ret_val(res);
    Ok(fid)
}

/// Builds saturating `f64 -> u128` or `f64 -> i128`: `fn(x: f64, out_ptr: ptr) -> void`.
pub(crate) fn build_f64_to_int128(
    lir: &mut LirModule,
    name: &str,
    signed: bool,
    span: Span,
) -> Result<LirFuncId> {
    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[LirType::F64, LirType::Ptr], None, span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let x = *params.first().unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(1).unwrap_or(&VReg::from_raw(0));

    let bits = b.bitcast(LirType::I64, x)?;
    let c0 = b.c64(0)?;
    let c52 = b.c64(52)?;
    let c63 = b.c64(63)?;
    let c_emask = b.c64(0x7ff)?;
    let c_fmask = b.c64((1_u64 << 52) - 1)?;
    let c_imp = b.c64(1_u64 << 52)?;
    let c_bias = b.c64(1023)?;

    let sign = b.ibin(IntBinOp::LShr, IntWidth::I64, bits, c63)?;
    let is_neg = b.icmp(IntPred::Ne, IntWidth::I64, sign, c0)?;
    let exp_s = b.ibin(IntBinOp::LShr, IntWidth::I64, bits, c52)?;
    let exp_raw = b.ibin(IntBinOp::And, IntWidth::I64, exp_s, c_emask)?;
    let frac = b.ibin(IntBinOp::And, IntWidth::I64, bits, c_fmask)?;

    let is_max = b.icmp(IntPred::Eq, IntWidth::I64, exp_raw, c_emask)?;
    let frac_nz = b.icmp(IntPred::Ne, IntWidth::I64, frac, c0)?;
    let is_nan = b.ibin(IntBinOp::And, IntWidth::I8, is_max, frac_nz)?;
    let lt_one = b.icmp(IntPred::ULt, IntWidth::I64, exp_raw, c_bias)?;
    let ret_zero_0 = b.ibin(IntBinOp::Or, IntWidth::I8, is_nan, lt_one)?;
    let ret_zero = if signed {
        ret_zero_0
    } else {
        b.ibin(IntBinOp::Or, IntWidth::I8, ret_zero_0, is_neg)?
    };

    let bb_zero = b.new_block()?;
    let bb_chk_ovf = b.new_block()?;
    let bb_sat = b.new_block()?;
    let bb_conv = b.new_block()?;
    b.br(ret_zero, bb_zero, bb_chk_ovf);

    b.switch_to(bb_zero);
    store_pair(&mut b, out_ptr, 0, c0, c0)?;
    b.ret_void();

    b.switch_to(bb_chk_ovf);
    let unbiased = b.ibin(IntBinOp::Sub, IntWidth::I64, exp_raw, c_bias)?;
    let limit = b.c64(if signed { 127 } else { 128 })?;
    let ovf = b.icmp(IntPred::UGe, IntWidth::I64, unbiased, limit)?;
    b.br(ovf, bb_sat, bb_conv);

    b.switch_to(bb_sat);
    if signed {
        let min_hi = b.c64(0x8000_0000_0000_0000)?;
        let max_hi = b.c64(0x7fff_ffff_ffff_ffff)?;
        let max_lo = b.c64(u64::MAX)?;
        let sh = b.sel(is_neg, min_hi, max_hi)?;
        let sl = b.sel(is_neg, c0, max_lo)?;
        store_pair(&mut b, out_ptr, 0, sl, sh)?;
    } else {
        let max_u = b.c64(u64::MAX)?;
        store_pair(&mut b, out_ptr, 0, max_u, max_u)?;
    }
    b.ret_void();

    b.switch_to(bb_conv);
    let sig = b.ibin(IntBinOp::Or, IntWidth::I64, frac, c_imp)?;
    let ge52 = b.icmp(IntPred::UGe, IntWidth::I64, unbiased, c52)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, unbiased, c52)?;
    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c52, unbiased)?;
    let lsh = b.sel(ge52, lsh_raw, c0)?;
    let rsh = b.sel(ge52, c0, rsh_raw)?;
    let (l_hi, l_lo) = pair_shl(&mut b, IntWidth::I64, c0, sig, lsh)?;
    let r_lo = b.ibin(IntBinOp::LShr, IntWidth::I64, sig, rsh)?;
    let mag_hi = b.sel(ge52, l_hi, c0)?;
    let mag_lo = b.sel(ge52, l_lo, r_lo)?;

    let (res_hi, res_lo) = if signed {
        let (neg_hi, neg_lo) = pair_sub(&mut b, IntWidth::I64, c0, c0, mag_hi, mag_lo)?;
        (
            b.sel(is_neg, neg_hi, mag_hi)?,
            b.sel(is_neg, neg_lo, mag_lo)?,
        )
    } else {
        (mag_hi, mag_lo)
    };
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Decomposes a finite non-zero binary128 `(hi, lo)` into `(unbiased_exp: i64, sig_hi: i64, sig_lo: i64)`
/// with `2^112 <= sig < 2^113`.
fn decompose_f128_ir(b: &mut LirFnBuilder<'_>, hi: VReg, lo: VReg) -> Result<(VReg, VReg, VReg)> {
    let c0 = b.c64(0)?;
    let c15 = b.c64(15)?;
    let c48 = b.c64(48)?;
    let c_emask = b.c64(0x7fff)?;
    let c_fmask = b.c64(F128_FRAC_HI_MASK)?;
    let c_imp = b.c64(F128_IMP_HI)?;
    let c_bias = b.c64(F128_EXP_BIAS)?;
    let c_min_exp = b.c64(1_u64.wrapping_sub(F128_EXP_BIAS))?;

    let exp_s = b.ibin(IntBinOp::LShr, IntWidth::I64, hi, c48)?;
    let exp_raw = b.ibin(IntBinOp::And, IntWidth::I64, exp_s, c_emask)?;
    let f_hi = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_fmask)?;
    let is_sub = b.icmp(IntPred::Eq, IntWidth::I64, exp_raw, c0)?;

    let lz = pair_clz(b, f_hi, lo)?;
    let sh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, lz, c15)?;
    let sh = b.sel(is_sub, sh_raw, c0)?;
    let (sub_hi, sub_lo) = pair_shl(b, IntWidth::I64, f_hi, lo, sh)?;
    let norm_hi = b.ibin(IntBinOp::Or, IntWidth::I64, f_hi, c_imp)?;
    let sig_hi = b.sel(is_sub, sub_hi, norm_hi)?;
    let sig_lo = b.sel(is_sub, sub_lo, lo)?;

    let exp_sub = b.ibin(IntBinOp::Sub, IntWidth::I64, c_min_exp, sh)?;
    let exp_norm = b.ibin(IntBinOp::Sub, IntWidth::I64, exp_raw, c_bias)?;
    let exp = b.sel(is_sub, exp_sub, exp_norm)?;
    Ok((exp, sig_hi, sig_lo))
}

/// Packs `(sign_bit_hi: i64, unbiased_exp: i64, sig_hi: i64, sig_lo: i64, round: i8, sticky: i8)`
/// into IEEE-754 binary128 `(hi, lo)` with round-to-nearest-even (`2^112 <= sig < 2^113`).
fn pack_f128_ir(
    b: &mut LirFnBuilder<'_>,
    sign_bit_hi: VReg,
    unbiased_exp: VReg,
    sig_hi: VReg,
    sig_lo: VReg,
    round_b: VReg,
    sticky_b: VReg,
) -> Result<(VReg, VReg)> {
    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c48 = b.c64(48)?;
    let c113 = b.c64(113)?;
    let c128 = b.c64(128)?;
    let c_bias = b.c64(F128_EXP_BIAS)?;
    let c_max_exp = b.c64(0x7fff)?;
    let c_inf = b.c64(F128_INF_HI)?;
    let c_fmask = b.c64(F128_FRAC_HI_MASK)?;
    let c_carry = b.c64(F128_IMP_HI << 1)?;

    let biased = b.ibin(IntBinOp::Add, IntWidth::I64, unbiased_exp, c_bias)?;
    let is_ovf = b.icmp(IntPred::SGe, IntWidth::I64, biased, c_max_exp)?;
    let is_sub = b.icmp(IntPred::SLe, IntWidth::I64, biased, c0)?;

    // Normal rounding: inc = round && (sticky || (sig_lo & 1) != 0)
    let odd_w = b.ibin(IntBinOp::And, IntWidth::I64, sig_lo, c1)?;
    let is_odd = b.icmp(IntPred::Ne, IntWidth::I64, odd_w, c0)?;
    let tie_or_st = b.ibin(IntBinOp::Or, IntWidth::I8, sticky_b, is_odd)?;
    let inc_n_b = b.ibin(IntBinOp::And, IntWidth::I8, round_b, tie_or_st)?;
    let inc_n = b.zext(IntWidth::I8, IntWidth::I64, inc_n_b)?;
    let (n_hi0, n_lo0) = pair_add(b, IntWidth::I64, sig_hi, sig_lo, c0, inc_n)?;
    let did_carry = b.icmp(IntPred::Eq, IntWidth::I64, n_hi0, c_carry)?;
    let (n_hi_s, n_lo_s) = pair_lshr(b, IntWidth::I64, n_hi0, n_lo0, c1)?;
    let n_hi_f = b.sel(did_carry, n_hi_s, n_hi0)?;
    let n_lo_f = b.sel(did_carry, n_lo_s, n_lo0)?;
    let carry_inc = b.zext(IntWidth::I8, IntWidth::I64, did_carry)?;
    let n_exp = b.ibin(IntBinOp::Add, IntWidth::I64, biased, carry_inc)?;
    let n_ovf = b.icmp(IntPred::SGe, IntWidth::I64, n_exp, c_max_exp)?;

    let n_exp_sh = b.ibin(IntBinOp::Shl, IntWidth::I64, n_exp, c48)?;
    let n_frac_hi = b.ibin(IntBinOp::And, IntWidth::I64, n_hi_f, c_fmask)?;
    let n_body_hi = b.ibin(IntBinOp::Or, IntWidth::I64, n_exp_sh, n_frac_hi)?;
    let norm_hi_ok = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit_hi, n_body_hi)?;
    let inf_hi = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit_hi, c_inf)?;
    let norm_hi = b.sel(n_ovf, inf_hi, norm_hi_ok)?;
    let norm_lo = b.sel(n_ovf, c0, n_lo_f)?;

    // Subnormal rounding: rshift = 1 - biased
    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c1, biased)?;
    let too_small = b.icmp(IntPred::SGt, IntWidth::I64, rsh_raw, c113)?;
    let sub_bad = b.ibin(IntBinOp::Or, IntWidth::I8, too_small, is_ovf)?;
    let rsh_safe = b.sel(is_sub, rsh_raw, c1)?;
    let rsh_clamped = b.sel(sub_bad, c1, rsh_safe)?;

    let (s_hi0, s_lo0) = pair_lshr(b, IntWidth::I64, sig_hi, sig_lo, rsh_clamped)?;
    let rsh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, rsh_clamped, c1)?;
    let (_, sr_lo) = pair_lshr(b, IntWidth::I64, sig_hi, sig_lo, rsh_m1)?;
    let sr_w = b.ibin(IntBinOp::And, IntWidth::I64, sr_lo, c1)?;
    let sr_b = b.icmp(IntPred::Ne, IntWidth::I64, sr_w, c0)?;

    let has_low = b.icmp(IntPred::UGt, IntWidth::I64, rsh_clamped, c1)?;
    let lsh_st_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, rsh_m1)?;
    let lsh_st = b.sel(has_low, lsh_st_raw, c0)?;
    let (sl_h, sl_l) = pair_shl(b, IntWidth::I64, sig_hi, sig_lo, lsh_st)?;
    let sl_or = b.ibin(IntBinOp::Or, IntWidth::I64, sl_h, sl_l)?;
    let sl_nz = b.icmp(IntPred::Ne, IntWidth::I64, sl_or, c0)?;
    let c8_z = b.c8(0)?;
    let low_nz = b.sel(has_low, sl_nz, c8_z)?;
    let rs_or = b.ibin(IntBinOp::Or, IntWidth::I8, round_b, sticky_b)?;
    let sst_b = b.ibin(IntBinOp::Or, IntWidth::I8, low_nz, rs_or)?;

    let s_odd_w = b.ibin(IntBinOp::And, IntWidth::I64, s_lo0, c1)?;
    let s_odd = b.icmp(IntPred::Ne, IntWidth::I64, s_odd_w, c0)?;
    let s_tie = b.ibin(IntBinOp::Or, IntWidth::I8, sst_b, s_odd)?;
    let s_inc_b = b.ibin(IntBinOp::And, IntWidth::I8, sr_b, s_tie)?;
    let s_inc = b.zext(IntWidth::I8, IntWidth::I64, s_inc_b)?;
    let (s_hi1, s_lo1) = pair_add(b, IntWidth::I64, s_hi0, s_lo0, c0, s_inc)?;
    let sub_hi_ok = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit_hi, s_hi1)?;
    let sub_hi = b.sel(too_small, sign_bit_hi, sub_hi_ok)?;
    let sub_lo = b.sel(too_small, c0, s_lo1)?;

    let res_hi0 = b.sel(is_sub, sub_hi, norm_hi)?;
    let res_lo0 = b.sel(is_sub, sub_lo, norm_lo)?;
    let res_hi = b.sel(is_ovf, inf_hi, res_hi0)?;
    let res_lo = b.sel(is_ovf, c0, res_lo0)?;
    Ok((res_hi, res_lo))
}

fn split_f128_fields(
    b: &mut LirFnBuilder<'_>,
    hi: VReg,
    lo: VReg,
) -> Result<(VReg, VReg, VReg, VReg, VReg)> {
    let c0 = b.c64(0)?;
    let c48 = b.c64(48)?;
    let c_sign = b.c64(F128_SIGN_HI)?;
    let c_emask = b.c64(0x7fff)?;
    let c_fmask = b.c64(F128_FRAC_HI_MASK)?;

    let sign_hi = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_sign)?;
    let exp_s = b.ibin(IntBinOp::LShr, IntWidth::I64, hi, c48)?;
    let exp = b.ibin(IntBinOp::And, IntWidth::I64, exp_s, c_emask)?;
    let f_hi = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_fmask)?;

    let is_max = b.icmp(IntPred::Eq, IntWidth::I64, exp, c_emask)?;
    let f_or = b.ibin(IntBinOp::Or, IntWidth::I64, f_hi, lo)?;
    let f_nz = b.icmp(IntPred::Ne, IntWidth::I64, f_or, c0)?;
    let f_z = b.icmp(IntPred::Eq, IntWidth::I64, f_or, c0)?;
    let is_nan = b.ibin(IntBinOp::And, IntWidth::I8, is_max, f_nz)?;
    let is_inf = b.ibin(IntBinOp::And, IntWidth::I8, is_max, f_z)?;
    let e_z = b.icmp(IntPred::Eq, IntWidth::I64, exp, c0)?;
    let is_zero = b.ibin(IntBinOp::And, IntWidth::I8, e_z, f_z)?;
    Ok((sign_hi, exp, is_nan, is_inf, is_zero))
}

/// Builds IEEE-754 binary128 addition: `fn(a_lo, a_hi, b_lo, b_hi, out_ptr) -> void`.
#[expect(
    clippy::too_many_lines,
    reason = "complete binary128 addition handling NaN, Inf, signed zero, alignment, and cancellation"
)]
pub(crate) fn build_f128_add(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(4).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c2 = b.c64(2)?;
    let c3 = b.c64(3)?;
    let c4 = b.c64(4)?;
    let c7 = b.c64(7)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (sb, _, b_nan, b_inf, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;

    let any_nan = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
    let any_inf = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_inf)?;
    let any_zero = b.ibin(IntBinOp::Or, IntWidth::I8, a_zero, b_zero)?;
    let special0 = b.ibin(IntBinOp::Or, IntWidth::I8, any_nan, any_inf)?;
    let special = b.ibin(IntBinOp::Or, IntWidth::I8, special0, any_zero)?;

    let bb_spec = b.new_block()?;
    let bb_main = b.new_block()?;
    let bb_same = b.new_block()?;
    let bb_diff = b.new_block()?;
    let bb_diff_nz = b.new_block()?;
    let bb_ret_z = b.new_block()?;
    b.br(special, bb_spec, bb_main);

    // Special cases: NaN, Inf, zero.
    b.switch_to(bb_spec);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let b_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, b_hi, c_qbit)?;
    let both_inf = b.ibin(IntBinOp::And, IntWidth::I8, a_inf, b_inf)?;
    let same_s = b.icmp(IntPred::Eq, IntWidth::I64, sa, sb)?;
    let inf_hi = b.sel(same_s, a_hi, c_qnan)?;
    let inf_lo = b.sel(same_s, a_lo, c0)?;
    let one_inf_hi = b.sel(a_inf, a_hi, b_hi)?;
    let one_inf_lo = b.sel(a_inf, a_lo, b_lo)?;
    let r_inf_hi = b.sel(both_inf, inf_hi, one_inf_hi)?;
    let r_inf_lo = b.sel(both_inf, inf_lo, one_inf_lo)?;

    let both_z = b.ibin(IntBinOp::And, IntWidth::I8, a_zero, b_zero)?;
    let both_neg = b.ibin(IntBinOp::And, IntWidth::I64, sa, sb)?;
    let one_z_hi = b.sel(a_zero, b_hi, a_hi)?;
    let one_z_lo = b.sel(a_zero, b_lo, a_lo)?;
    let r_z_hi = b.sel(both_z, both_neg, one_z_hi)?;
    let r_z_lo = b.sel(both_z, c0, one_z_lo)?;

    let r0_hi = b.sel(any_inf, r_inf_hi, r_z_hi)?;
    let r0_lo = b.sel(any_inf, r_inf_lo, r_z_lo)?;
    let r1_hi = b.sel(b_nan, b_qhi, r0_hi)?;
    let r1_lo = b.sel(b_nan, b_lo, r0_lo)?;
    let rs_hi = b.sel(a_nan, a_qhi, r1_hi)?;
    let rs_lo = b.sel(a_nan, a_lo, r1_lo)?;
    store_pair(&mut b, out_ptr, 0, rs_lo, rs_hi)?;
    b.ret_void();

    // Main finite non-zero path.
    b.switch_to(bb_main);
    let (ea0, ma_hi0, ma_lo0) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let (eb0, mb_hi0, mb_lo0) = decompose_f128_ir(&mut b, b_hi, b_lo)?;

    let ea_lt = b.icmp(IntPred::SLt, IntWidth::I64, ea0, eb0)?;
    let ea_eq = b.icmp(IntPred::Eq, IntWidth::I64, ea0, eb0)?;
    let ma_lt = pair_ugt(&mut b, IntWidth::I64, mb_hi0, mb_lo0, ma_hi0, ma_lo0)?;
    let tie_lt = b.ibin(IntBinOp::And, IntWidth::I8, ea_eq, ma_lt)?;
    let swap = b.ibin(IntBinOp::Or, IntWidth::I8, ea_lt, tie_lt)?;

    let s1 = b.sel(swap, sb, sa)?;
    let s2 = b.sel(swap, sa, sb)?;
    let e1 = b.sel(swap, eb0, ea0)?;
    let e2 = b.sel(swap, ea0, eb0)?;
    let m1_hi = b.sel(swap, mb_hi0, ma_hi0)?;
    let m1_lo = b.sel(swap, mb_lo0, ma_lo0)?;
    let m2_hi = b.sel(swap, ma_hi0, mb_hi0)?;
    let m2_lo = b.sel(swap, ma_lo0, mb_lo0)?;

    let diff = b.ibin(IntBinOp::Sub, IntWidth::I64, e1, e2)?;
    let (a_ext_hi, a_ext_lo) = pair_shl(&mut b, IntWidth::I64, m1_hi, m1_lo, c3)?;
    let (b_raw_hi, b_raw_lo) = pair_shl(&mut b, IntWidth::I64, m2_hi, m2_lo, c3)?;
    let (b_ext_hi, b_ext_lo) = pair_shr_sticky(&mut b, IntWidth::I64, b_raw_hi, b_raw_lo, diff)?;

    let same_sign = b.icmp(IntPred::Eq, IntWidth::I64, s1, s2)?;
    b.br(same_sign, bb_same, bb_diff);

    b.switch_to(bb_same);
    let (sum_hi, sum_lo) = pair_add(
        &mut b,
        IntWidth::I64,
        a_ext_hi,
        a_ext_lo,
        b_ext_hi,
        b_ext_lo,
    )?;
    let carry_bit = b.c64(1_u64 << 52)?; // bit 116 = bit 52 of hi
    let carry_w = b.ibin(IntBinOp::And, IntWidth::I64, sum_hi, carry_bit)?;
    let did_carry = b.icmp(IntPred::Ne, IntWidth::I64, carry_w, c0)?;

    let (sh4_hi, sh4_lo) = pair_lshr(&mut b, IntWidth::I64, sum_hi, sum_lo, c4)?;
    let (sh3_hi, sh3_lo) = pair_lshr(&mut b, IntWidth::I64, sum_hi, sum_lo, c3)?;
    let p_sig_hi = b.sel(did_carry, sh4_hi, sh3_hi)?;
    let p_sig_lo = b.sel(did_carry, sh4_lo, sh3_lo)?;
    let e_plus1 = b.ibin(IntBinOp::Add, IntWidth::I64, e1, c1)?;
    let p_exp = b.sel(did_carry, e_plus1, e1)?;

    let r4_w = {
        let s = b.ibin(IntBinOp::LShr, IntWidth::I64, sum_lo, c3)?;
        b.ibin(IntBinOp::And, IntWidth::I64, s, c1)?
    };
    let st4_w = b.ibin(IntBinOp::And, IntWidth::I64, sum_lo, c7)?;
    let r3_w = {
        let s = b.ibin(IntBinOp::LShr, IntWidth::I64, sum_lo, c2)?;
        b.ibin(IntBinOp::And, IntWidth::I64, s, c1)?
    };
    let st3_w = b.ibin(IntBinOp::And, IntWidth::I64, sum_lo, c3)?;
    let r_w = b.sel(did_carry, r4_w, r3_w)?;
    let st_w = b.sel(did_carry, st4_w, st3_w)?;
    let r_b = b.icmp(IntPred::Ne, IntWidth::I64, r_w, c0)?;
    let st_b = b.icmp(IntPred::Ne, IntWidth::I64, st_w, c0)?;
    let (out_hi, out_lo) = pack_f128_ir(&mut b, s1, p_exp, p_sig_hi, p_sig_lo, r_b, st_b)?;
    store_pair(&mut b, out_ptr, 0, out_lo, out_hi)?;
    b.ret_void();

    // Opposite signs.
    b.switch_to(bb_diff);
    let eq_cancel = pair_eq(&mut b, a_ext_hi, a_ext_lo, b_ext_hi, b_ext_lo)?;
    b.br(eq_cancel, bb_ret_z, bb_diff_nz);

    b.switch_to(bb_ret_z);
    store_pair(&mut b, out_ptr, 0, c0, c0)?;
    b.ret_void();

    b.switch_to(bb_diff_nz);
    let (rem_hi, rem_lo) = pair_sub(
        &mut b,
        IntWidth::I64,
        a_ext_hi,
        a_ext_lo,
        b_ext_hi,
        b_ext_lo,
    )?;
    let top = pair_ilog2(&mut b, rem_hi, rem_lo)?;
    let c112 = b.c64(112)?;
    let c115 = b.c64(115)?;
    let new_exp = {
        let d = b.ibin(IntBinOp::Sub, IntWidth::I64, c115, top)?;
        b.ibin(IntBinOp::Sub, IntWidth::I64, e1, d)?
    };
    let ge112 = b.icmp(IntPred::UGe, IntWidth::I64, top, c112)?;
    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, top, c112)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c112, top)?;
    let rsh = b.sel(ge112, rsh_raw, c0)?;
    let lsh = b.sel(ge112, c0, lsh_raw)?;
    let (r_sig_hi, r_sig_lo) = pair_lshr(&mut b, IntWidth::I64, rem_hi, rem_lo, rsh)?;
    let (l_sig_hi, l_sig_lo) = pair_shl(&mut b, IntWidth::I64, rem_hi, rem_lo, lsh)?;
    let d_sig_hi = b.sel(ge112, r_sig_hi, l_sig_hi)?;
    let d_sig_lo = b.sel(ge112, r_sig_lo, l_sig_lo)?;

    // Round & sticky for rsh in {0, 1, 2, 3}.
    let c8_z = b.c8(0)?;
    let gt0 = b.icmp(IntPred::UGt, IntWidth::I64, rsh, c0)?;
    let rsh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, rsh, c1)?;
    let rsh_m1_safe = b.sel(gt0, rsh_m1, c0)?;
    let dr_bit = {
        let s = b.ibin(IntBinOp::LShr, IntWidth::I64, rem_lo, rsh_m1_safe)?;
        let m = b.ibin(IntBinOp::And, IntWidth::I64, s, c1)?;
        let nz = b.icmp(IntPred::Ne, IntWidth::I64, m, c0)?;
        b.sel(gt0, nz, c8_z)?
    };
    let gt1 = b.icmp(IntPred::UGt, IntWidth::I64, rsh, c1)?;
    let dst_bit = {
        let p2 = b.ibin(IntBinOp::Shl, IntWidth::I64, c1, rsh_m1_safe)?;
        let mask = b.ibin(IntBinOp::Sub, IntWidth::I64, p2, c1)?;
        let low = b.ibin(IntBinOp::And, IntWidth::I64, rem_lo, mask)?;
        let nz = b.icmp(IntPred::Ne, IntWidth::I64, low, c0)?;
        b.sel(gt1, nz, c8_z)?
    };
    let (d_out_hi, d_out_lo) =
        pack_f128_ir(&mut b, s1, new_exp, d_sig_hi, d_sig_lo, dr_bit, dst_bit)?;
    store_pair(&mut b, out_ptr, 0, d_out_lo, d_out_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 multiplication: `fn(a_lo, a_hi, b_lo, b_hi, out_ptr) -> void`.
pub(crate) fn build_f128_mul(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(4).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;
    let c_inf_hi = b.c64(F128_INF_HI)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (sb, _, b_nan, b_inf, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;
    let out_sign = b.ibin(IntBinOp::Xor, IntWidth::I64, sa, sb)?;

    let any_nan = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
    let any_inf = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_inf)?;
    let any_zero = b.ibin(IntBinOp::Or, IntWidth::I8, a_zero, b_zero)?;
    let spec0 = b.ibin(IntBinOp::Or, IntWidth::I8, any_nan, any_inf)?;
    let spec = b.ibin(IntBinOp::Or, IntWidth::I8, spec0, any_zero)?;

    let bb_spec = b.new_block()?;
    let bb_main = b.new_block()?;
    b.br(spec, bb_spec, bb_main);

    b.switch_to(bb_spec);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let b_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, b_hi, c_qbit)?;
    let inf_hi = b.ibin(IntBinOp::Or, IntWidth::I64, out_sign, c_inf_hi)?;
    let inf_zero = b.ibin(IntBinOp::And, IntWidth::I8, any_inf, any_zero)?;
    let inf_res_hi = b.sel(inf_zero, c_qnan, inf_hi)?;
    let r0_hi = b.sel(any_inf, inf_res_hi, out_sign)?;
    let r1_hi = b.sel(b_nan, b_qhi, r0_hi)?;
    let r1_lo = b.sel(b_nan, b_lo, c0)?;
    let rs_hi = b.sel(a_nan, a_qhi, r1_hi)?;
    let rs_lo = b.sel(a_nan, a_lo, r1_lo)?;
    store_pair(&mut b, out_ptr, 0, rs_lo, rs_hi)?;
    b.ret_void();

    b.switch_to(bb_main);
    let (ea, ma_hi, ma_lo) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let (eb, mb_hi, mb_lo) = decompose_f128_ir(&mut b, b_hi, b_lo)?;
    let exp0 = b.ibin(IntBinOp::Add, IntWidth::I64, ea, eb)?;
    let (w3, w2, w1, w0) = mul_u128_to_256(&mut b, ma_hi, ma_lo, mb_hi, mb_lo)?;

    // Check bit 225 = bit 33 of w3 (`(hi >> 97) != 0`).
    let bit33 = b.c64(1_u64 << 33)?;
    let high_set_w = b.ibin(IntBinOp::And, IntWidth::I64, w3, bit33)?;
    let high_set = b.icmp(IntPred::Ne, IntWidth::I64, high_set_w, c0)?;

    let c113 = b.c64(113)?;
    let c112 = b.c64(112)?;
    let c111 = b.c64(111)?;
    let shift = b.sel(high_set, c113, c112)?;
    let (_, _, sig_hi, sig_lo) = shr256(&mut b, (w3, w2, w1, w0), shift)?;

    let r_pos = b.sel(high_set, c112, c111)?;
    let (_, _, _, r_word) = shr256(&mut b, (w3, w2, w1, w0), r_pos)?;
    let r_bit_w = b.ibin(IntBinOp::And, IntWidth::I64, r_word, c1)?;
    let round_b = b.icmp(IntPred::Ne, IntWidth::I64, r_bit_w, c0)?;
    let sticky_b = low_bits_nonzero_256(&mut b, (w3, w2, w1, w0), r_pos)?;

    let exp_inc = b.zext(IntWidth::I8, IntWidth::I64, high_set)?;
    let out_exp = b.ibin(IntBinOp::Add, IntWidth::I64, exp0, exp_inc)?;
    let (res_hi, res_lo) =
        pack_f128_ir(&mut b, out_sign, out_exp, sig_hi, sig_lo, round_b, sticky_b)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 division: `fn(a_lo, a_hi, b_lo, b_hi, out_ptr) -> void`.
#[expect(
    clippy::too_many_lines,
    reason = "exact binary128 restoring division loop with 114 quotient bits plus sticky remainder"
)]
pub(crate) fn build_f128_div(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(4).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c114 = b.c64(114)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;
    let c_inf_hi = b.c64(F128_INF_HI)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (sb, _, b_nan, b_inf, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;
    let out_sign = b.ibin(IntBinOp::Xor, IntWidth::I64, sa, sb)?;

    let any_nan = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
    let any_inf = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_inf)?;
    let any_zero = b.ibin(IntBinOp::Or, IntWidth::I8, a_zero, b_zero)?;
    let spec0 = b.ibin(IntBinOp::Or, IntWidth::I8, any_nan, any_inf)?;
    let spec = b.ibin(IntBinOp::Or, IntWidth::I8, spec0, any_zero)?;

    let bb_spec = b.new_block()?;
    let bb_main = b.new_block()?;
    let bb_loop = b.new_block()?;
    let bb_body = b.new_block()?;
    let bb_done = b.new_block()?;
    b.br(spec, bb_spec, bb_main);

    b.switch_to(bb_spec);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let b_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, b_hi, c_qbit)?;
    let both_inf = b.ibin(IntBinOp::And, IntWidth::I8, a_inf, b_inf)?;
    let both_z = b.ibin(IntBinOp::And, IntWidth::I8, a_zero, b_zero)?;
    let indet = b.ibin(IntBinOp::Or, IntWidth::I8, both_inf, both_z)?;
    let ret_inf = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_zero)?;
    let inf_hi = b.ibin(IntBinOp::Or, IntWidth::I64, out_sign, c_inf_hi)?;
    let r0_hi = b.sel(ret_inf, inf_hi, out_sign)?;
    let r1_hi = b.sel(indet, c_qnan, r0_hi)?;
    let r2_hi = b.sel(b_nan, b_qhi, r1_hi)?;
    let r2_lo = b.sel(b_nan, b_lo, c0)?;
    let rs_hi = b.sel(a_nan, a_qhi, r2_hi)?;
    let rs_lo = b.sel(a_nan, a_lo, r2_lo)?;
    store_pair(&mut b, out_ptr, 0, rs_lo, rs_hi)?;
    b.ret_void();

    b.switch_to(bb_main);
    let (ea, ma_hi0, ma_lo0) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let (eb, mb_hi, mb_lo) = decompose_f128_ir(&mut b, b_hi, b_lo)?;
    let exp0 = b.ibin(IntBinOp::Sub, IntWidth::I64, ea, eb)?;
    let ma_lt = pair_ugt(&mut b, IntWidth::I64, mb_hi, mb_lo, ma_hi0, ma_lo0)?;
    let (ma_hi_s, ma_lo_s) = pair_shl(&mut b, IntWidth::I64, ma_hi0, ma_lo0, c1)?;
    let init_rem_hi = b.sel(ma_lt, ma_hi_s, ma_hi0)?;
    let init_rem_lo = b.sel(ma_lt, ma_lo_s, ma_lo0)?;
    let exp_dec = b.zext(IntWidth::I8, IntWidth::I64, ma_lt)?;
    let out_exp = b.ibin(IntBinOp::Sub, IntWidth::I64, exp0, exp_dec)?;

    let q_hi = b.vreg(LirType::I64)?;
    let q_lo = b.vreg(LirType::I64)?;
    let rem_hi = b.vreg(LirType::I64)?;
    let rem_lo = b.vreg(LirType::I64)?;
    let cnt = b.vreg(LirType::I64)?;
    b.mov(q_hi, c0)?;
    b.mov(q_lo, c0)?;
    b.mov(rem_hi, init_rem_hi)?;
    b.mov(rem_lo, init_rem_lo)?;
    b.mov(cnt, c114)?;
    b.jump(bb_loop);

    b.switch_to(bb_loop);
    let more = b.icmp(IntPred::UGt, IntWidth::I64, cnt, c0)?;
    b.br(more, bb_body, bb_done);

    b.switch_to(bb_body);
    let (q_s_hi, q_s_lo) = pair_shl(&mut b, IntWidth::I64, q_hi, q_lo, c1)?;
    let ge = pair_uge(&mut b, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let (sub_hi, sub_lo) = pair_sub(&mut b, IntWidth::I64, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let rem_r_hi = b.sel(ge, sub_hi, rem_hi)?;
    let rem_r_lo = b.sel(ge, sub_lo, rem_lo)?;
    let q_bit = b.zext(IntWidth::I8, IntWidth::I64, ge)?;
    let next_q_lo = b.ibin(IntBinOp::Or, IntWidth::I64, q_s_lo, q_bit)?;
    let (next_r_hi, next_r_lo) = pair_shl(&mut b, IntWidth::I64, rem_r_hi, rem_r_lo, c1)?;
    let next_cnt = b.ibin(IntBinOp::Sub, IntWidth::I64, cnt, c1)?;
    b.mov(q_hi, q_s_hi)?;
    b.mov(q_lo, next_q_lo)?;
    b.mov(rem_hi, next_r_hi)?;
    b.mov(rem_lo, next_r_lo)?;
    b.mov(cnt, next_cnt)?;
    b.jump(bb_loop);

    b.switch_to(bb_done);
    let (sig_hi, sig_lo) = pair_lshr(&mut b, IntWidth::I64, q_hi, q_lo, c1)?;
    let r_w = b.ibin(IntBinOp::And, IntWidth::I64, q_lo, c1)?;
    let round_b = b.icmp(IntPred::Ne, IntWidth::I64, r_w, c0)?;
    let rem_or = b.ibin(IntBinOp::Or, IntWidth::I64, rem_hi, rem_lo)?;
    let sticky_b = b.icmp(IntPred::Ne, IntWidth::I64, rem_or, c0)?;
    let (res_hi, res_lo) =
        pack_f128_ir(&mut b, out_sign, out_exp, sig_hi, sig_lo, round_b, sticky_b)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 remainder: `fn(a_lo, a_hi, b_lo, b_hi, out_ptr) -> void`.
#[expect(
    clippy::too_many_lines,
    reason = "bit-exact binary128 remainder reduction matching f128_rem"
)]
pub(crate) fn build_f128_rem(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(4).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c15 = b.c64(15)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (_, _, b_nan, b_inf, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;

    let ret_nan0 = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
    let ret_nan1 = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_zero)?;
    let ret_nan = b.ibin(IntBinOp::Or, IntWidth::I8, ret_nan0, ret_nan1)?;
    let ret_a_early = b.ibin(IntBinOp::Or, IntWidth::I8, a_zero, b_inf)?;

    let bb_nan = b.new_block()?;
    let bb_chk_a = b.new_block()?;
    let bb_ret_a = b.new_block()?;
    let bb_decomp = b.new_block()?;
    let bb_loop = b.new_block()?;
    let bb_body = b.new_block()?;
    let bb_after = b.new_block()?;
    let bb_ret_z = b.new_block()?;
    let bb_pack = b.new_block()?;
    b.br(ret_nan, bb_nan, bb_chk_a);

    b.switch_to(bb_nan);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let b_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, b_hi, c_qbit)?;
    let r1_hi = b.sel(b_nan, b_qhi, c_qnan)?;
    let r1_lo = b.sel(b_nan, b_lo, c0)?;
    let rn_hi = b.sel(a_nan, a_qhi, r1_hi)?;
    let rn_lo = b.sel(a_nan, a_lo, r1_lo)?;
    store_pair(&mut b, out_ptr, 0, rn_lo, rn_hi)?;
    b.ret_void();

    b.switch_to(bb_chk_a);
    b.br(ret_a_early, bb_ret_a, bb_decomp);

    b.switch_to(bb_ret_a);
    store_pair(&mut b, out_ptr, 0, a_lo, a_hi)?;
    b.ret_void();

    b.switch_to(bb_decomp);
    let (ea, ma_hi, ma_lo) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let (eb, mb_hi, mb_lo) = decompose_f128_ir(&mut b, b_hi, b_lo)?;
    let ea_lt = b.icmp(IntPred::SLt, IntWidth::I64, ea, eb)?;
    let ea_eq = b.icmp(IntPred::Eq, IntWidth::I64, ea, eb)?;
    let ma_lt = pair_ugt(&mut b, IntWidth::I64, mb_hi, mb_lo, ma_hi, ma_lo)?;
    let tie = b.ibin(IntBinOp::And, IntWidth::I8, ea_eq, ma_lt)?;
    let a_lt_b = b.ibin(IntBinOp::Or, IntWidth::I8, ea_lt, tie)?;

    let rem_hi = b.vreg(LirType::I64)?;
    let rem_lo = b.vreg(LirType::I64)?;
    let cnt = b.vreg(LirType::I64)?;
    b.mov(rem_hi, ma_hi)?;
    b.mov(rem_lo, ma_lo)?;
    let diff = b.ibin(IntBinOp::Sub, IntWidth::I64, ea, eb)?;
    b.mov(cnt, diff)?;
    b.br(a_lt_b, bb_ret_a, bb_loop);

    b.switch_to(bb_loop);
    let more = b.icmp(IntPred::SGt, IntWidth::I64, cnt, c0)?;
    b.br(more, bb_body, bb_after);

    b.switch_to(bb_body);
    let ge = pair_uge(&mut b, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let (sub_hi, sub_lo) = pair_sub(&mut b, IntWidth::I64, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let red_hi = b.sel(ge, sub_hi, rem_hi)?;
    let red_lo = b.sel(ge, sub_lo, rem_lo)?;
    let (sh_hi, sh_lo) = pair_shl(&mut b, IntWidth::I64, red_hi, red_lo, c1)?;
    let next_cnt = b.ibin(IntBinOp::Sub, IntWidth::I64, cnt, c1)?;
    b.mov(rem_hi, sh_hi)?;
    b.mov(rem_lo, sh_lo)?;
    b.mov(cnt, next_cnt)?;
    b.jump(bb_loop);

    b.switch_to(bb_after);
    let ge_f = pair_uge(&mut b, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let (sub_f_hi, sub_f_lo) = pair_sub(&mut b, IntWidth::I64, rem_hi, rem_lo, mb_hi, mb_lo)?;
    let fin_hi = b.sel(ge_f, sub_f_hi, rem_hi)?;
    let fin_lo = b.sel(ge_f, sub_f_lo, rem_lo)?;
    let is_z = pair_is_zero(&mut b, fin_hi, fin_lo)?;
    b.br(is_z, bb_ret_z, bb_pack);

    b.switch_to(bb_ret_z);
    store_pair(&mut b, out_ptr, 0, c0, sa)?;
    b.ret_void();

    b.switch_to(bb_pack);
    let lz = pair_clz(&mut b, fin_hi, fin_lo)?;
    let sh = b.ibin(IntBinOp::Sub, IntWidth::I64, lz, c15)?;
    let (sig_hi, sig_lo) = pair_shl(&mut b, IntWidth::I64, fin_hi, fin_lo, sh)?;
    let out_exp = b.ibin(IntBinOp::Sub, IntWidth::I64, eb, sh)?;
    let c8_z = b.c8(0)?;
    let (res_hi, res_lo) = pack_f128_ir(&mut b, sa, out_exp, sig_hi, sig_lo, c8_z, c8_z)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 square root: `fn(a_lo, a_hi, out_ptr) -> void`.
#[expect(
    clippy::too_many_lines,
    reason = "exact digit-by-digit binary128 square root matching f128_sqrt"
)]
pub(crate) fn build_f128_sqrt(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[LirType::I64, LirType::I64, LirType::Ptr],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(2).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c2 = b.c64(2)?;
    let c3 = b.c64(3)?;
    let c57 = b.c64(57)?;
    let c112 = b.c64(112)?;
    let c114 = b.c64(114)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let is_neg = b.icmp(IntPred::Ne, IntWidth::I64, sa, c0)?;
    let spec0 = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, a_zero)?;
    let spec1 = b.ibin(IntBinOp::Or, IntWidth::I8, is_neg, a_inf)?;
    let spec = b.ibin(IntBinOp::Or, IntWidth::I8, spec0, spec1)?;

    let bb_spec = b.new_block()?;
    let bb_main = b.new_block()?;
    let bb_loop = b.new_block()?;
    let bb_body = b.new_block()?;
    let bb_done = b.new_block()?;
    b.br(spec, bb_spec, bb_main);

    b.switch_to(bb_spec);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    // NaN -> quiet(a); zero -> a (preserves -0.0); neg -> QNaN; +Inf -> +Inf
    let r0_hi = b.sel(is_neg, c_qnan, a_hi)?;
    let r0_lo = b.sel(is_neg, c0, a_lo)?;
    let r1_hi = b.sel(a_zero, a_hi, r0_hi)?;
    let r1_lo = b.sel(a_zero, a_lo, r0_lo)?;
    let rs_hi = b.sel(a_nan, a_qhi, r1_hi)?;
    let rs_lo = b.sel(a_nan, a_lo, r1_lo)?;
    store_pair(&mut b, out_ptr, 0, rs_lo, rs_hi)?;
    b.ret_void();

    b.switch_to(bb_main);
    let (e0, m_hi0, m_lo0) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let e_odd_w = b.ibin(IntBinOp::And, IntWidth::I64, e0, c1)?;
    let e_odd = b.icmp(IntPred::Ne, IntWidth::I64, e_odd_w, c0)?;
    let (m_hi_s, m_lo_s) = pair_shl(&mut b, IntWidth::I64, m_hi0, m_lo0, c1)?;
    let m_hi = b.sel(e_odd, m_hi_s, m_hi0)?;
    let m_lo = b.sel(e_odd, m_lo_s, m_lo0)?;
    let e_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, e0, c1)?;
    let e = b.sel(e_odd, e_m1, e0)?;
    let res_exp = b.ibin(IntBinOp::AShr, IntWidth::I64, e, c1)?;

    let q_hi = b.vreg(LirType::I64)?;
    let q_lo = b.vreg(LirType::I64)?;
    let rem_hi = b.vreg(LirType::I64)?;
    let rem_lo = b.vreg(LirType::I64)?;
    let step = b.vreg(LirType::I64)?;
    b.mov(q_hi, c0)?;
    b.mov(q_lo, c0)?;
    b.mov(rem_hi, c0)?;
    b.mov(rem_lo, c0)?;
    b.mov(step, c0)?;
    b.jump(bb_loop);

    b.switch_to(bb_loop);
    let more = b.icmp(IntPred::ULt, IntWidth::I64, step, c114)?;
    b.br(more, bb_body, bb_done);

    b.switch_to(bb_body);
    let in_m = b.icmp(IntPred::ULt, IntWidth::I64, step, c57)?;
    let step2 = b.ibin(IntBinOp::Shl, IntWidth::I64, step, c1)?;
    let sh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c112, step2)?;
    let sh_safe = b.sel(in_m, sh_raw, c0)?;
    let (_, pair_w0) = pair_lshr(&mut b, IntWidth::I64, m_hi, m_lo, sh_safe)?;
    let pair_w1 = b.ibin(IntBinOp::And, IntWidth::I64, pair_w0, c3)?;
    let pair_w = b.sel(in_m, pair_w1, c0)?;

    let (r_s_hi, r_s_lo) = pair_shl(&mut b, IntWidth::I64, rem_hi, rem_lo, c2)?;
    let r_in_lo = b.ibin(IntBinOp::Or, IntWidth::I64, r_s_lo, pair_w)?;

    let (t_hi, t_lo0) = pair_shl(&mut b, IntWidth::I64, q_hi, q_lo, c2)?;
    let t_lo = b.ibin(IntBinOp::Or, IntWidth::I64, t_lo0, c1)?;

    let (q_s_hi, q_s_lo) = pair_shl(&mut b, IntWidth::I64, q_hi, q_lo, c1)?;
    let ge = pair_uge(&mut b, r_s_hi, r_in_lo, t_hi, t_lo)?;
    let (sub_hi, sub_lo) = pair_sub(&mut b, IntWidth::I64, r_s_hi, r_in_lo, t_hi, t_lo)?;
    let next_r_hi = b.sel(ge, sub_hi, r_s_hi)?;
    let next_r_lo = b.sel(ge, sub_lo, r_in_lo)?;
    let q_bit = b.zext(IntWidth::I8, IntWidth::I64, ge)?;
    let next_q_lo = b.ibin(IntBinOp::Or, IntWidth::I64, q_s_lo, q_bit)?;
    let next_step = b.ibin(IntBinOp::Add, IntWidth::I64, step, c1)?;

    b.mov(q_hi, q_s_hi)?;
    b.mov(q_lo, next_q_lo)?;
    b.mov(rem_hi, next_r_hi)?;
    b.mov(rem_lo, next_r_lo)?;
    b.mov(step, next_step)?;
    b.jump(bb_loop);

    b.switch_to(bb_done);
    let (sig_hi, sig_lo) = pair_lshr(&mut b, IntWidth::I64, q_hi, q_lo, c1)?;
    let r_w = b.ibin(IntBinOp::And, IntWidth::I64, q_lo, c1)?;
    let round_b = b.icmp(IntPred::Ne, IntWidth::I64, r_w, c0)?;
    let rem_or = b.ibin(IntBinOp::Or, IntWidth::I64, rem_hi, rem_lo)?;
    let sticky_b = b.icmp(IntPred::Ne, IntWidth::I64, rem_or, c0)?;
    let (res_hi, res_lo) = pack_f128_ir(&mut b, c0, res_exp, sig_hi, sig_lo, round_b, sticky_b)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 truncation toward zero: `fn(a_lo, a_hi, out_ptr) -> void`.
pub(crate) fn build_f128_trunc(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[LirType::I64, LirType::I64, LirType::Ptr],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(2).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c_bias = b.c64(F128_EXP_BIAS)?;
    let c_max_int = b.c64(F128_EXP_BIAS + 112)?;
    let c_qbit = b.c64(1_u64 << 47)?;

    let (sa, exp, a_nan, _, _) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let lt_one = b.icmp(IntPred::ULt, IntWidth::I64, exp, c_bias)?;
    let ge_int = b.icmp(IntPred::UGe, IntWidth::I64, exp, c_max_int)?;
    let skip = b.ibin(IntBinOp::Or, IntWidth::I8, lt_one, ge_int)?;

    let raw_fb = b.ibin(IntBinOp::Sub, IntWidth::I64, c_max_int, exp)?;
    let fb = b.sel(skip, c0, raw_fb)?;
    let (p2_hi, p2_lo) = pair_shl(&mut b, IntWidth::I64, c0, c1, fb)?;
    let (fmask_hi, fmask_lo) = pair_sub(&mut b, IntWidth::I64, p2_hi, p2_lo, c0, c1)?;
    let keep_hi = b.iun(IntUnOp::Not, IntWidth::I64, fmask_hi)?;
    let keep_lo = b.iun(IntUnOp::Not, IntWidth::I64, fmask_lo)?;
    let m_hi = b.ibin(IntBinOp::And, IntWidth::I64, a_hi, keep_hi)?;
    let m_lo = b.ibin(IntBinOp::And, IntWidth::I64, a_lo, keep_lo)?;

    let qnan_hi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let int_hi = b.sel(a_nan, qnan_hi, a_hi)?;
    let mid_hi = b.sel(ge_int, int_hi, m_hi)?;
    let mid_lo = b.sel(ge_int, a_lo, m_lo)?;
    let res_hi = b.sel(lt_one, sa, mid_hi)?;
    let res_lo = b.sel(lt_one, c0, mid_lo)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds IEEE-754 binary128 comparison: `fn(a_lo, a_hi, b_lo, b_hi) -> i8`
/// returning `0` (Eq), `1` (Lt), `2` (Gt), or `3` (Unordered).
pub(crate) fn build_f128_cmp(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[LirType::I64, LirType::I64, LirType::I64, LirType::I64],
        Some(LirType::I8),
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c_abs_mask = b.c64(!F128_SIGN_HI)?;
    let (sa, _, a_nan, _, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (sb, _, b_nan, _, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;
    let any_nan = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
    let both_z = b.ibin(IntBinOp::And, IntWidth::I8, a_zero, b_zero)?;

    let a_abs_hi = b.ibin(IntBinOp::And, IntWidth::I64, a_hi, c_abs_mask)?;
    let b_abs_hi = b.ibin(IntBinOp::And, IntWidth::I64, b_hi, c_abs_mask)?;
    let abs_eq = pair_eq(&mut b, a_abs_hi, a_lo, b_abs_hi, b_lo)?;
    let abs_gt = pair_ugt(&mut b, IntWidth::I64, a_abs_hi, a_lo, b_abs_hi, b_lo)?;
    let same_s = b.icmp(IntPred::Eq, IntWidth::I64, sa, sb)?;
    let a_neg = b.icmp(IntPred::Ne, IntWidth::I64, sa, c0)?;

    let c8_eq = b.c8(0)?;
    let c8_lt = b.c8(1)?;
    let c8_gt = b.c8(2)?;
    let c8_uno = b.c8(3)?;

    // Different signs (non-zero): a_neg ? Lt : Gt
    let diff_s_res = b.sel(a_neg, c8_lt, c8_gt)?;
    // Same sign: if abs_eq -> Eq; else if a_neg { abs_gt ? Lt : Gt } else { abs_gt ? Gt : Lt }
    let pos_cmp = b.sel(abs_gt, c8_gt, c8_lt)?;
    let neg_cmp = b.sel(abs_gt, c8_lt, c8_gt)?;
    let same_nz = b.sel(a_neg, neg_cmp, pos_cmp)?;
    let same_s_res = b.sel(abs_eq, c8_eq, same_nz)?;

    let ord_nz = b.sel(same_s, same_s_res, diff_s_res)?;
    let ord = b.sel(both_z, c8_eq, ord_nz)?;
    let res = b.sel(any_nan, c8_uno, ord)?;
    b.ret_val(res);
    Ok(fid)
}

/// Builds single-rounded IEEE-754 binary128 FMA:
/// `fn(a_lo, a_hi, b_lo, b_hi, c_lo, c_hi, out_ptr) -> void`.
#[expect(
    clippy::too_many_lines,
    reason = "exact 256-bit fixed-point binary128 FMA matching const_eval::f128_fma"
)]
pub(crate) fn build_f128_fma(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::I64,
            LirType::Ptr,
        ],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a_lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let a_hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let b_lo = *params.get(2).unwrap_or(&VReg::from_raw(0));
    let b_hi = *params.get(3).unwrap_or(&VReg::from_raw(0));
    let c_lo = *params.get(4).unwrap_or(&VReg::from_raw(0));
    let c_hi = *params.get(5).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(6).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c2 = b.c64(2)?;
    let c14 = b.c64(14)?;
    let c16 = b.c64(16)?;
    let c48 = b.c64(48)?;
    let c50 = b.c64(50)?;
    let c112 = b.c64(112)?;
    let c128 = b.c64(128)?;
    let c226 = b.c64(226)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_qbit = b.c64(1_u64 << 47)?;
    let c_inf_hi = b.c64(F128_INF_HI)?;

    let (sa, _, a_nan, a_inf, a_zero) = split_f128_fields(&mut b, a_hi, a_lo)?;
    let (sb, _, b_nan, b_inf, b_zero) = split_f128_fields(&mut b, b_hi, b_lo)?;
    let (sc, _, c_nan, c_inf, c_zero) = split_f128_fields(&mut b, c_hi, c_lo)?;
    let prod_sign = b.ibin(IntBinOp::Xor, IntWidth::I64, sa, sb)?;

    let any_nan = {
        let ab = b.ibin(IntBinOp::Or, IntWidth::I8, a_nan, b_nan)?;
        b.ibin(IntBinOp::Or, IntWidth::I8, ab, c_nan)?
    };
    let any_inf = {
        let ab = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_inf)?;
        b.ibin(IntBinOp::Or, IntWidth::I8, ab, c_inf)?
    };
    let ab_zero = b.ibin(IntBinOp::Or, IntWidth::I8, a_zero, b_zero)?;
    let spec0 = b.ibin(IntBinOp::Or, IntWidth::I8, any_nan, any_inf)?;
    let spec = b.ibin(IntBinOp::Or, IntWidth::I8, spec0, ab_zero)?;

    let bb_spec = b.new_block()?;
    let bb_main = b.new_block()?;
    let bb_ret_z = b.new_block()?;
    let bb_norm = b.new_block()?;
    b.br(spec, bb_spec, bb_main);

    b.switch_to(bb_spec);
    let a_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, a_hi, c_qbit)?;
    let b_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, b_hi, c_qbit)?;
    let c_qhi = b.ibin(IntBinOp::Or, IntWidth::I64, c_hi, c_qbit)?;
    let ab_inf = b.ibin(IntBinOp::Or, IntWidth::I8, a_inf, b_inf)?;
    let inf_x_z = b.ibin(IntBinOp::And, IntWidth::I8, ab_inf, ab_zero)?;
    let diff_inf_s = b.icmp(IntPred::Ne, IntWidth::I64, prod_sign, sc)?;
    let inf_cancel = b.ibin(IntBinOp::And, IntWidth::I8, c_inf, diff_inf_s)?;
    let prod_inf_hi = b.ibin(IntBinOp::Or, IntWidth::I64, prod_sign, c_inf_hi)?;
    let ab_inf_hi = b.sel(inf_cancel, c_qnan, prod_inf_hi)?;
    let both_z_sign = b.ibin(IntBinOp::And, IntWidth::I64, prod_sign, sc)?;
    let z_res_hi = b.sel(c_zero, both_z_sign, c_hi)?;
    let z_res_lo = b.sel(c_zero, c0, c_lo)?;

    let r0_hi = b.sel(c_inf, c_hi, z_res_hi)?;
    let r0_lo = b.sel(c_inf, c_lo, z_res_lo)?;
    let r1_hi = b.sel(ab_inf, ab_inf_hi, r0_hi)?;
    let r1_lo = b.sel(ab_inf, c0, r0_lo)?;
    let r2_hi = b.sel(inf_x_z, c_qnan, r1_hi)?;
    let r2_lo = b.sel(inf_x_z, c0, r1_lo)?;
    let r3_hi = b.sel(c_nan, c_qhi, r2_hi)?;
    let r3_lo = b.sel(c_nan, c_lo, r2_lo)?;
    let r4_hi = b.sel(b_nan, b_qhi, r3_hi)?;
    let r4_lo = b.sel(b_nan, b_lo, r3_lo)?;
    let rs_hi = b.sel(a_nan, a_qhi, r4_hi)?;
    let rs_lo = b.sel(a_nan, a_lo, r4_lo)?;
    store_pair(&mut b, out_ptr, 0, rs_lo, rs_hi)?;
    b.ret_void();

    // Main finite non-zero a, b (c may be zero; if c_zero, c_256 = 0 so p_256 wins automatically!).
    b.switch_to(bb_main);
    let (ea, ma_hi, ma_lo) = decompose_f128_ir(&mut b, a_hi, a_lo)?;
    let (eb, mb_hi, mb_lo) = decompose_f128_ir(&mut b, b_hi, b_lo)?;
    let (ec_raw, mc_hi_raw, mc_lo_raw) = decompose_f128_ir(&mut b, c_hi, c_lo)?;
    let mc_hi = b.sel(c_zero, c0, mc_hi_raw)?;
    let mc_lo = b.sel(c_zero, c0, mc_lo_raw)?;

    let p_exp = b.ibin(IntBinOp::Add, IntWidth::I64, ea, eb)?;
    let c_exp = b.sel(c_zero, p_exp, ec_raw)?;
    let (p3, p2, p1, p0) = mul_u128_to_256(&mut b, ma_hi, ma_lo, mb_hi, mb_lo)?;
    // p_256 = shl256((p3, p2, p1, p0), 2)
    let p_256 = {
        let (h3, h2) = pair_shl(&mut b, IntWidth::I64, p3, p2, c2)?;
        let (l1, l0) = pair_shl(&mut b, IntWidth::I64, p1, p0, c2)?;
        let c62 = b.c64(62)?;
        let carry = b.ibin(IntBinOp::LShr, IntWidth::I64, p1, c62)?;
        let h2_c = b.ibin(IntBinOp::Or, IntWidth::I64, h2, carry)?;
        (h3, h2_c, l1, l0)
    };
    // c_256 = mc << 114 (places implicit bit 112 at bit 226 = bit 34 of w3):
    //       = (mc_hi >> 14, (mc_hi << 50) | (mc_lo >> 14), mc_lo << 50, 0)
    let c_256 = {
        let ch3 = b.ibin(IntBinOp::LShr, IntWidth::I64, mc_hi, c14)?;
        let ch2_a = b.ibin(IntBinOp::Shl, IntWidth::I64, mc_hi, c50)?;
        let ch2_b = b.ibin(IntBinOp::LShr, IntWidth::I64, mc_lo, c14)?;
        let ch2 = b.ibin(IntBinOp::Or, IntWidth::I64, ch2_a, ch2_b)?;
        let ch1 = b.ibin(IntBinOp::Shl, IntWidth::I64, mc_lo, c50)?;
        let ch0 = c0;
        let _ = (c16, c48);
        (ch3, ch2, ch1, ch0)
    };

    let p_ge_c = b.icmp(IntPred::SGe, IntWidth::I64, p_exp, c_exp)?;
    let diff_pc = b.ibin(IntBinOp::Sub, IntWidth::I64, p_exp, c_exp)?;
    let diff_cp = b.ibin(IntBinOp::Sub, IntWidth::I64, c_exp, p_exp)?;
    let sh_c = b.sel(p_ge_c, diff_pc, c0)?;
    let sh_p = b.sel(p_ge_c, c0, diff_cp)?;
    let c_al = shr_sticky_256(&mut b, c_256, sh_c)?;
    let p_al = shr_sticky_256(&mut b, p_256, sh_p)?;

    let base_exp = b.sel(p_ge_c, p_exp, c_exp)?;
    let pa = (
        b.sel(p_ge_c, p_256.0, p_al.0)?,
        b.sel(p_ge_c, p_256.1, p_al.1)?,
        b.sel(p_ge_c, p_256.2, p_al.2)?,
        b.sel(p_ge_c, p_256.3, p_al.3)?,
    );
    let ca = (
        b.sel(p_ge_c, c_al.0, c_256.0)?,
        b.sel(p_ge_c, c_al.1, c_256.1)?,
        b.sel(p_ge_c, c_al.2, c_256.2)?,
        b.sel(p_ge_c, c_al.3, c_256.3)?,
    );

    let same_s = b.icmp(IntPred::Eq, IntWidth::I64, prod_sign, sc)?;
    let add_sign_eff = b.ibin(IntBinOp::Or, IntWidth::I8, same_s, c_zero)?;
    let sum = add256(&mut b, pa, ca)?;
    let pa_gt = ugt256(&mut b, pa, ca)?;
    let ca_gt = ugt256(&mut b, ca, pa)?;
    let d1 = sub256(&mut b, pa, ca)?;
    let d2 = sub256(&mut b, ca, pa)?;
    let diff256 = (
        b.sel(pa_gt, d1.0, d2.0)?,
        b.sel(pa_gt, d1.1, d2.1)?,
        b.sel(pa_gt, d1.2, d2.2)?,
        b.sel(pa_gt, d1.3, d2.3)?,
    );
    let diff_s = b.sel(pa_gt, prod_sign, sc)?;

    let mag = (
        b.sel(add_sign_eff, sum.0, diff256.0)?,
        b.sel(add_sign_eff, sum.1, diff256.1)?,
        b.sel(add_sign_eff, sum.2, diff256.2)?,
        b.sel(add_sign_eff, sum.3, diff256.3)?,
    );
    let out_sign = b.sel(add_sign_eff, prod_sign, diff_s)?;
    let exact_cancel = {
        let c8_z = b.c8(0)?;
        let not_add = b.icmp(IntPred::Eq, IntWidth::I8, add_sign_eff, c8_z)?;
        let any_gt = b.ibin(IntBinOp::Or, IntWidth::I8, pa_gt, ca_gt)?;
        let neither = b.icmp(IntPred::Eq, IntWidth::I8, any_gt, c8_z)?;
        b.ibin(IntBinOp::And, IntWidth::I8, not_add, neither)?
    };
    b.br(exact_cancel, bb_ret_z, bb_norm);

    b.switch_to(bb_ret_z);
    store_pair(&mut b, out_ptr, 0, c0, c0)?;
    b.ret_void();

    b.switch_to(bb_norm);
    let hi128_nz = {
        let o = b.ibin(IntBinOp::Or, IntWidth::I64, mag.0, mag.1)?;
        b.icmp(IntPred::Ne, IntWidth::I64, o, c0)?
    };
    let top_hi = {
        let t = pair_ilog2(&mut b, mag.0, mag.1)?;
        b.ibin(IntBinOp::Add, IntWidth::I64, t, c128)?
    };
    let top_lo = pair_ilog2(&mut b, mag.2, mag.3)?;
    let top_bit = b.sel(hi128_nz, top_hi, top_lo)?;

    let unbiased0 = b.ibin(IntBinOp::Sub, IntWidth::I64, base_exp, c226)?;
    let unbiased = b.ibin(IntBinOp::Add, IntWidth::I64, unbiased0, top_bit)?;

    let le112 = b.icmp(IntPred::ULe, IntWidth::I64, top_bit, c112)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c112, top_bit)?;
    let lsh = b.sel(le112, lsh_raw, c0)?;
    let (l_sig_hi, l_sig_lo) = pair_shl(&mut b, IntWidth::I64, mag.2, mag.3, lsh)?;

    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, top_bit, c112)?;
    let rsh = b.sel(le112, c1, rsh_raw)?;
    let (_, _, r_sig_hi, r_sig_lo) = shr256(&mut b, mag, rsh)?;
    let rsh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, rsh, c1)?;
    let (_, _, _, r_word) = shr256(&mut b, mag, rsh_m1)?;
    let r_bit_w = b.ibin(IntBinOp::And, IntWidth::I64, r_word, c1)?;
    let r_bit_nz = b.icmp(IntPred::Ne, IntWidth::I64, r_bit_w, c0)?;
    let st_nz = low_bits_nonzero_256(&mut b, mag, rsh_m1)?;

    let c8_z = b.c8(0)?;
    let sig_hi = b.sel(le112, l_sig_hi, r_sig_hi)?;
    let sig_lo = b.sel(le112, l_sig_lo, r_sig_lo)?;
    let round_b = b.sel(le112, c8_z, r_bit_nz)?;
    let sticky_b = b.sel(le112, c8_z, st_nz)?;

    let (res_hi, res_lo) = pack_f128_ir(
        &mut b, out_sign, unbiased, sig_hi, sig_lo, round_b, sticky_b,
    )?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds exact single-rounded `f128 -> f64` or `f128 -> f32`: `fn(lo: i64, hi: i64) -> f64/f32`.
#[expect(
    clippy::too_many_lines,
    reason = "single-rounded IEEE binary128 narrowing to binary64 or binary32"
)]
pub(crate) fn build_f128_to_float(
    lir: &mut LirModule,
    name: &str,
    is_f32: bool,
    span: Span,
) -> Result<LirFuncId> {
    let fty = if is_f32 { LirType::F32 } else { LirType::F64 };
    let (
        sign_shift,
        frac_bits,
        frac_mask,
        bias,
        max_exp,
        min_norm_e,
        min_sub_e,
        norm_shift,
        sub_base,
        carry_bit,
        qnan_base,
    ) = if is_f32 {
        (
            31_u64,
            23_u64,
            0x007f_ffff_u64,
            127_u64,
            0xff_u64,
            (-126_i64).cast_unsigned(),
            (-150_i64).cast_unsigned(),
            89_u64,
            (-37_i64).cast_unsigned(),
            0x0100_0000_u64,
            0x7fc0_0000_u64,
        )
    } else {
        (
            63_u64,
            52_u64,
            (1_u64 << 52) - 1,
            1023_u64,
            0x7ff_u64,
            (-1022_i64).cast_unsigned(),
            (-1075_i64).cast_unsigned(),
            60_u64,
            (-962_i64).cast_unsigned(),
            1_u64 << 53,
            0x7ff8_0000_0000_0000_u64,
        )
    };
    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[LirType::I64, LirType::I64], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let hi = *params.get(1).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c63 = b.c64(63)?;
    let c128 = b.c64(128)?;
    let c_fb = b.c64(frac_bits)?;
    let c_fmask = b.c64(frac_mask)?;
    let c_bias = b.c64(bias)?;
    let c_max_exp = b.c64(max_exp)?;
    let c_f128_bias = b.c64(F128_EXP_BIAS)?;
    let c_imp = b.c64(F128_IMP_HI)?;
    let c_f128_fmask = b.c64(F128_FRAC_HI_MASK)?;

    let (sa, exp_raw, is_nan, is_inf, _) = split_f128_fields(&mut b, hi, lo)?;
    let sign_bit = {
        let s1 = b.ibin(IntBinOp::LShr, IntWidth::I64, sa, c63)?;
        let c_ssh = b.c64(sign_shift)?;
        b.ibin(IntBinOp::Shl, IntWidth::I64, s1, c_ssh)?
    };
    let inf_bits = {
        let e = b.ibin(IntBinOp::Shl, IntWidth::I64, c_max_exp, c_fb)?;
        b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit, e)?
    };
    let e_is_zero = b.icmp(IntPred::Eq, IntWidth::I64, exp_raw, c0)?;

    let bb_spec = b.new_block()?;
    let bb_fin = b.new_block()?;
    let spec0 = b.ibin(IntBinOp::Or, IntWidth::I8, is_nan, is_inf)?;
    let spec = b.ibin(IntBinOp::Or, IntWidth::I8, spec0, e_is_zero)?;
    b.br(spec, bb_spec, bb_fin);

    b.switch_to(bb_spec);
    let payload_shift = b.c64(112 - frac_bits)?;
    let f_hi = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_f128_fmask)?;
    let (_, pay_lo) = pair_lshr(&mut b, IntWidth::I64, f_hi, lo, payload_shift)?;
    let pay = b.ibin(IntBinOp::And, IntWidth::I64, pay_lo, c_fmask)?;
    let c_qnb = b.c64(qnan_base)?;
    let qn0 = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit, c_qnb)?;
    let qn = b.ibin(IntBinOp::Or, IntWidth::I64, qn0, pay)?;
    let r0 = b.sel(is_inf, inf_bits, sign_bit)?;
    let rs = b.sel(is_nan, qn, r0)?;
    let rf = if is_f32 {
        let w = b.trunc(IntWidth::I64, IntWidth::I32, rs)?;
        b.bitcast(LirType::F32, w)?
    } else {
        b.bitcast(LirType::F64, rs)?
    };
    b.ret_val(rf);

    b.switch_to(bb_fin);
    let e = b.ibin(IntBinOp::Sub, IntWidth::I64, exp_raw, c_f128_bias)?;
    let c_max_e = b.c64(bias)?;
    let too_big = b.icmp(IntPred::SGt, IntWidth::I64, e, c_max_e)?;
    let c_min_sub = b.c64(min_sub_e)?;
    let too_small = b.icmp(IntPred::SLt, IntWidth::I64, e, c_min_sub)?;
    let c_min_norm = b.c64(min_norm_e)?;
    let is_norm = b.icmp(IntPred::SGe, IntWidth::I64, e, c_min_norm)?;

    let f_hi_2 = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_f128_fmask)?;
    let sig_hi = b.ibin(IntBinOp::Or, IntWidth::I64, f_hi_2, c_imp)?;

    let c_nsh = b.c64(norm_shift)?;
    let c_sbase = b.c64(sub_base)?;
    let sub_sh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c_sbase, e)?;
    let clamp_sh = b.ibin(IntBinOp::Or, IntWidth::I8, too_big, too_small)?;
    let raw_sh = b.sel(is_norm, c_nsh, sub_sh_raw)?;
    let sh = b.sel(clamp_sh, c_nsh, raw_sh)?;

    let (_, q_lo) = pair_lshr(&mut b, IntWidth::I64, sig_hi, lo, sh)?;
    let sh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, sh, c1)?;
    let (_, r_lo) = pair_lshr(&mut b, IntWidth::I64, sig_hi, lo, sh_m1)?;
    let r_w = b.ibin(IntBinOp::And, IntWidth::I64, r_lo, c1)?;
    let round_b = b.icmp(IntPred::Ne, IntWidth::I64, r_w, c0)?;

    let lsh_st = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, sh_m1)?;
    let (st_h, st_l) = pair_shl(&mut b, IntWidth::I64, sig_hi, lo, lsh_st)?;
    let st_or = b.ibin(IntBinOp::Or, IntWidth::I64, st_h, st_l)?;
    let sticky_b = b.icmp(IntPred::Ne, IntWidth::I64, st_or, c0)?;

    let q_odd_w = b.ibin(IntBinOp::And, IntWidth::I64, q_lo, c1)?;
    let q_odd = b.icmp(IntPred::Ne, IntWidth::I64, q_odd_w, c0)?;
    let tie = b.ibin(IntBinOp::Or, IntWidth::I8, sticky_b, q_odd)?;
    let inc_b = b.ibin(IntBinOp::And, IntWidth::I8, round_b, tie)?;
    let inc = b.zext(IntWidth::I8, IntWidth::I64, inc_b)?;
    let q = b.ibin(IntBinOp::Add, IntWidth::I64, q_lo, inc)?;

    // Normal packing
    let c_carry = b.c64(carry_bit)?;
    let did_carry = b.icmp(IntPred::Eq, IntWidth::I64, q, c_carry)?;
    let q_s = b.ibin(IntBinOp::LShr, IntWidth::I64, q, c1)?;
    let q_norm = b.sel(did_carry, q_s, q)?;
    let exp0 = b.ibin(IntBinOp::Add, IntWidth::I64, e, c_bias)?;
    let c_inc = b.zext(IntWidth::I8, IntWidth::I64, did_carry)?;
    let exp_f = b.ibin(IntBinOp::Add, IntWidth::I64, exp0, c_inc)?;
    let exp_ovf = b.icmp(IntPred::UGe, IntWidth::I64, exp_f, c_max_exp)?;
    let exp_sh = b.ibin(IntBinOp::Shl, IntWidth::I64, exp_f, c_fb)?;
    let frac = b.ibin(IntBinOp::And, IntWidth::I64, q_norm, c_fmask)?;
    let nb0 = b.ibin(IntBinOp::Or, IntWidth::I64, exp_sh, frac)?;
    let nb1 = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit, nb0)?;
    let norm_bits = b.sel(exp_ovf, inf_bits, nb1)?;

    // Subnormal packing (if q carries to 1<<frac_bits, sign_bit | q automatically sets exp=1, frac=0!)
    let sub_bits = b.ibin(IntBinOp::Or, IntWidth::I64, sign_bit, q)?;

    let fin0 = b.sel(is_norm, norm_bits, sub_bits)?;
    let fin1 = b.sel(too_small, sign_bit, fin0)?;
    let out_bits = b.sel(too_big, inf_bits, fin1)?;
    let out_f = if is_f32 {
        let w = b.trunc(IntWidth::I64, IntWidth::I32, out_bits)?;
        b.bitcast(LirType::F32, w)?
    } else {
        b.bitcast(LirType::F64, out_bits)?
    };
    b.ret_val(out_f);
    Ok(fid)
}

/// Builds exact widening `f64 -> f128`: `fn(x: f64, out_ptr: ptr) -> void`.
pub(crate) fn build_f64_to_f128(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[LirType::F64, LirType::Ptr], None, span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let x = *params.first().unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(1).unwrap_or(&VReg::from_raw(0));

    let bits = b.bitcast(LirType::I64, x)?;
    let c0 = b.c64(0)?;
    let c11 = b.c64(11)?;
    let c48 = b.c64(48)?;
    let c52 = b.c64(52)?;
    let c60 = b.c64(60)?;
    let c_sign = b.c64(F128_SIGN_HI)?;
    let c_emask = b.c64(0x7ff)?;
    let c_fmask = b.c64((1_u64 << 52) - 1)?;
    let c_inf = b.c64(F128_INF_HI)?;
    let c_qnan = b.c64(F128_QNAN_HI)?;
    let c_bias_diff = b.c64(F128_EXP_BIAS - 1023)?;
    let c_sub_base = b.c64(F128_EXP_BIAS - 1022)?;

    let sign_hi = b.ibin(IntBinOp::And, IntWidth::I64, bits, c_sign)?;
    let exp_s = b.ibin(IntBinOp::LShr, IntWidth::I64, bits, c52)?;
    let exp = b.ibin(IntBinOp::And, IntWidth::I64, exp_s, c_emask)?;
    let frac = b.ibin(IntBinOp::And, IntWidth::I64, bits, c_fmask)?;

    let is_max = b.icmp(IntPred::Eq, IntWidth::I64, exp, c_emask)?;
    let is_z_exp = b.icmp(IntPred::Eq, IntWidth::I64, exp, c0)?;
    let frac_z = b.icmp(IntPred::Eq, IntWidth::I64, frac, c0)?;

    // Inf / NaN
    let (nan_f_hi, nan_f_lo) = pair_shl(&mut b, IntWidth::I64, c0, frac, c60)?;
    let nan_hi0 = b.ibin(IntBinOp::Or, IntWidth::I64, sign_hi, c_qnan)?;
    let nan_hi = b.ibin(IntBinOp::Or, IntWidth::I64, nan_hi0, nan_f_hi)?;
    let inf_hi = b.ibin(IntBinOp::Or, IntWidth::I64, sign_hi, c_inf)?;
    let max_hi = b.sel(frac_z, inf_hi, nan_hi)?;
    let max_lo = b.sel(frac_z, c0, nan_f_lo)?;

    // Subnormal f64 -> normal f128
    let lz = b.iun(IntUnOp::Clz, IntWidth::I64, frac)?;
    let sh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, lz, c11)?;
    let sub_norm = b.ibin(IntBinOp::Shl, IntWidth::I64, frac, sh_raw)?;
    let sub_frac = b.ibin(IntBinOp::And, IntWidth::I64, sub_norm, c_fmask)?;
    let (sf_hi, sf_lo) = pair_shl(&mut b, IntWidth::I64, c0, sub_frac, c60)?;
    let sub_exp = b.ibin(IntBinOp::Sub, IntWidth::I64, c_sub_base, sh_raw)?;
    let sub_exp_sh = b.ibin(IntBinOp::Shl, IntWidth::I64, sub_exp, c48)?;
    let sub_body_hi = b.ibin(IntBinOp::Or, IntWidth::I64, sub_exp_sh, sf_hi)?;
    let sub_hi_nz = b.ibin(IntBinOp::Or, IntWidth::I64, sign_hi, sub_body_hi)?;
    let zero_or_sub_hi = b.sel(frac_z, sign_hi, sub_hi_nz)?;
    let zero_or_sub_lo = b.sel(frac_z, c0, sf_lo)?;

    // Normal f64 -> normal f128
    let (nf_hi, nf_lo) = pair_shl(&mut b, IntWidth::I64, c0, frac, c60)?;
    let n_exp = b.ibin(IntBinOp::Add, IntWidth::I64, exp, c_bias_diff)?;
    let n_exp_sh = b.ibin(IntBinOp::Shl, IntWidth::I64, n_exp, c48)?;
    let n_body_hi = b.ibin(IntBinOp::Or, IntWidth::I64, n_exp_sh, nf_hi)?;
    let norm_hi = b.ibin(IntBinOp::Or, IntWidth::I64, sign_hi, n_body_hi)?;

    let fin_hi = b.sel(is_z_exp, zero_or_sub_hi, norm_hi)?;
    let fin_lo = b.sel(is_z_exp, zero_or_sub_lo, nf_lo)?;
    let res_hi = b.sel(is_max, max_hi, fin_hi)?;
    let res_lo = b.sel(is_max, max_lo, fin_lo)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds exact round-to-nearest-even `u128 -> f128`: `fn(lo: i64, hi: i64, out_ptr: ptr) -> void`.
pub(crate) fn build_u128_to_f128(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[LirType::I64, LirType::I64, LirType::Ptr],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(2).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c1 = b.c64(1)?;
    let c112 = b.c64(112)?;
    let c128 = b.c64(128)?;
    let is_z = pair_is_zero(&mut b, hi, lo)?;

    let bb_z = b.new_block()?;
    let bb_nz = b.new_block()?;
    b.br(is_z, bb_z, bb_nz);

    b.switch_to(bb_z);
    store_pair(&mut b, out_ptr, 0, c0, c0)?;
    b.ret_void();

    b.switch_to(bb_nz);
    let top = pair_ilog2(&mut b, hi, lo)?;
    let le112 = b.icmp(IntPred::ULe, IntWidth::I64, top, c112)?;

    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c112, top)?;
    let lsh = b.sel(le112, lsh_raw, c0)?;
    let (l_hi, l_lo) = pair_shl(&mut b, IntWidth::I64, hi, lo, lsh)?;

    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, top, c112)?;
    let rsh = b.sel(le112, c1, rsh_raw)?;
    let (r_hi, r_lo) = pair_lshr(&mut b, IntWidth::I64, hi, lo, rsh)?;
    let rsh_m1 = b.ibin(IntBinOp::Sub, IntWidth::I64, rsh, c1)?;
    let (_, rb_lo) = pair_lshr(&mut b, IntWidth::I64, hi, lo, rsh_m1)?;
    let rb_w = b.ibin(IntBinOp::And, IntWidth::I64, rb_lo, c1)?;
    let rb_nz = b.icmp(IntPred::Ne, IntWidth::I64, rb_w, c0)?;

    let has_low = b.icmp(IntPred::UGt, IntWidth::I64, rsh, c1)?;
    let st_lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c128, rsh_m1)?;
    let st_lsh = b.sel(has_low, st_lsh_raw, c0)?;
    let (st_h, st_l) = pair_shl(&mut b, IntWidth::I64, hi, lo, st_lsh)?;
    let st_or = b.ibin(IntBinOp::Or, IntWidth::I64, st_h, st_l)?;
    let st_nz0 = b.icmp(IntPred::Ne, IntWidth::I64, st_or, c0)?;
    let c8_z = b.c8(0)?;
    let st_nz = b.sel(has_low, st_nz0, c8_z)?;

    let sig_hi = b.sel(le112, l_hi, r_hi)?;
    let sig_lo = b.sel(le112, l_lo, r_lo)?;
    let round_b = b.sel(le112, c8_z, rb_nz)?;
    let sticky_b = b.sel(le112, c8_z, st_nz)?;
    let (res_hi, res_lo) = pack_f128_ir(&mut b, c0, top, sig_hi, sig_lo, round_b, sticky_b)?;
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

/// Builds saturating `f128 -> u128` or `f128 -> i128`: `fn(lo: i64, hi: i64, out_ptr: ptr) -> void`.
pub(crate) fn build_f128_to_int128(
    lir: &mut LirModule,
    name: &str,
    signed: bool,
    span: Span,
) -> Result<LirFuncId> {
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(
        lir,
        name,
        &[LirType::I64, LirType::I64, LirType::Ptr],
        None,
        span,
    )?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let lo = *params.first().unwrap_or(&VReg::from_raw(0));
    let hi = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let out_ptr = *params.get(2).unwrap_or(&VReg::from_raw(0));

    let c0 = b.c64(0)?;
    let c112 = b.c64(112)?;
    let c_bias = b.c64(F128_EXP_BIAS)?;
    let c_fmask = b.c64(F128_FRAC_HI_MASK)?;
    let c_imp = b.c64(F128_IMP_HI)?;

    let (sa, exp_raw, is_nan, _, _) = split_f128_fields(&mut b, hi, lo)?;
    let is_neg = b.icmp(IntPred::Ne, IntWidth::I64, sa, c0)?;
    let lt_one = b.icmp(IntPred::ULt, IntWidth::I64, exp_raw, c_bias)?;
    let rz0 = b.ibin(IntBinOp::Or, IntWidth::I8, is_nan, lt_one)?;
    let ret_zero = if signed {
        rz0
    } else {
        b.ibin(IntBinOp::Or, IntWidth::I8, rz0, is_neg)?
    };

    let bb_zero = b.new_block()?;
    let bb_chk_ovf = b.new_block()?;
    let bb_sat = b.new_block()?;
    let bb_conv = b.new_block()?;
    b.br(ret_zero, bb_zero, bb_chk_ovf);

    b.switch_to(bb_zero);
    store_pair(&mut b, out_ptr, 0, c0, c0)?;
    b.ret_void();

    b.switch_to(bb_chk_ovf);
    let e = b.ibin(IntBinOp::Sub, IntWidth::I64, exp_raw, c_bias)?;
    let limit = b.c64(if signed { 127 } else { 128 })?;
    let ovf = b.icmp(IntPred::UGe, IntWidth::I64, e, limit)?;
    b.br(ovf, bb_sat, bb_conv);

    b.switch_to(bb_sat);
    if signed {
        let min_hi = b.c64(0x8000_0000_0000_0000)?;
        let max_hi = b.c64(0x7fff_ffff_ffff_ffff)?;
        let max_lo = b.c64(u64::MAX)?;
        let sh = b.sel(is_neg, min_hi, max_hi)?;
        let sl = b.sel(is_neg, c0, max_lo)?;
        store_pair(&mut b, out_ptr, 0, sl, sh)?;
    } else {
        let max_u = b.c64(u64::MAX)?;
        store_pair(&mut b, out_ptr, 0, max_u, max_u)?;
    }
    b.ret_void();

    b.switch_to(bb_conv);
    let f_hi = b.ibin(IntBinOp::And, IntWidth::I64, hi, c_fmask)?;
    let sig_hi = b.ibin(IntBinOp::Or, IntWidth::I64, f_hi, c_imp)?;
    let ge112 = b.icmp(IntPred::UGe, IntWidth::I64, e, c112)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, e, c112)?;
    let rsh_raw = b.ibin(IntBinOp::Sub, IntWidth::I64, c112, e)?;
    let lsh = b.sel(ge112, lsh_raw, c0)?;
    let rsh = b.sel(ge112, c0, rsh_raw)?;
    let (l_hi, l_lo) = pair_shl(&mut b, IntWidth::I64, sig_hi, lo, lsh)?;
    let (r_hi, r_lo) = pair_lshr(&mut b, IntWidth::I64, sig_hi, lo, rsh)?;
    let mag_hi = b.sel(ge112, l_hi, r_hi)?;
    let mag_lo = b.sel(ge112, l_lo, r_lo)?;

    let (res_hi, res_lo) = if signed {
        let (neg_hi, neg_lo) = pair_sub(&mut b, IntWidth::I64, c0, c0, mag_hi, mag_lo)?;
        (
            b.sel(is_neg, neg_hi, mag_hi)?,
            b.sel(is_neg, neg_lo, mag_lo)?,
        )
    } else {
        (mag_hi, mag_lo)
    };
    store_pair(&mut b, out_ptr, 0, res_lo, res_hi)?;
    b.ret_void();
    Ok(fid)
}

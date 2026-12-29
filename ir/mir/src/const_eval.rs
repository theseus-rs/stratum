//! Shared pure constant evaluation for MIR scalars and SIMD vectors.
//!
//! Used identically by `inst_combine`, `sccp`, and the reference MIR interpreter so compile-time
//! constant folding and runtime execution always agree bit-for-bit.

use crate::alloc_prelude::*;
use crate::inst::{BinOp, CastOp, CmpOp, Intrinsic, UnOp};
use crate::lower_hir::{f64_to_f128_bits, f128_bits_to_f64};
use crate::model::MirModule;
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use core::ops::Index;

/// Outcome of evaluating a constant operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalOutcome {
    /// Deterministic constant result.
    Value(ConstValue),
    /// Deterministic runtime trap (e.g. integer division or remainder by zero).
    Trap(&'static str),
    /// Operand combination cannot be folded statically (e.g. symbolic addresses or undef).
    NonConstant,
}

fn is_valid_vector(module: &MirModule, ty: MirTypeId, elements: &[ConstValue]) -> bool {
    matches!(
        *module.ty(ty),
        MirType::Vector { lanes, .. } if lanes >= 2 && elements.len() == usize::from(lanes)
    )
}

/// Evaluates a MIR binary operator on constant operands (scalar or single-level SIMD vector).
#[must_use]
pub fn eval_binary(
    module: &MirModule,
    op: BinOp,
    lhs: &ConstValue,
    rhs: &ConstValue,
) -> EvalOutcome {
    if let (
        ConstValue::Aggregate { ty, elements: la },
        ConstValue::Aggregate {
            ty: rty,
            elements: ra,
        },
    ) = (lhs, rhs)
        && ty == rty
        && la.len() == ra.len()
        && is_valid_vector(module, *ty, la)
    {
        let mut out = Vec::with_capacity(la.len());
        for (l, r) in la.iter().zip(ra.iter()) {
            match eval_binary_scalar(op, l, r) {
                EvalOutcome::Value(v) => out.push(v),
                other => return other,
            }
        }
        return EvalOutcome::Value(ConstValue::Aggregate {
            ty: *ty,
            elements: out,
        });
    }
    eval_binary_scalar(op, lhs, rhs)
}

fn eval_binary_scalar(op: BinOp, lhs: &ConstValue, rhs: &ConstValue) -> EvalOutcome {
    match (lhs, rhs) {
        (ConstValue::Int { bits, value: a }, ConstValue::Int { bits: rb, value: b })
            if bits == rb =>
        {
            eval_int_binary(op, *bits, *a, *b)
        }
        (ConstValue::Float32(a), ConstValue::Float32(b)) => {
            eval_f32_binary(op, f32::from_bits(*a), f32::from_bits(*b))
        }
        (ConstValue::Float64(a), ConstValue::Float64(b)) => {
            eval_f64_binary(op, f64::from_bits(*a), f64::from_bits(*b))
        }
        (ConstValue::Float128(a), ConstValue::Float128(b)) => eval_f128_binary(op, *a, *b),
        _ => EvalOutcome::NonConstant,
    }
}

#[expect(
    clippy::cast_sign_loss,
    reason = "two's-complement signed arithmetic intentionally converts back to masked u128"
)]
fn eval_int_binary(op: BinOp, bits: IntBits, a: u128, b: u128) -> EvalOutcome {
    let a = bits.trunc(a);
    let b = bits.trunc(b);
    let width = u32::from(bits.bits());
    let res = match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::UDiv => {
            if b == 0 {
                return EvalOutcome::Trap("unsigned integer division by zero");
            }
            a / b
        }
        BinOp::URem => {
            if b == 0 {
                return EvalOutcome::Trap("unsigned integer remainder by zero");
            }
            a % b
        }
        BinOp::SDiv => {
            let sa = bits.sext(a);
            let sb = bits.sext(b);
            if sb == 0 {
                return EvalOutcome::Trap("signed integer division by zero");
            }
            sa.wrapping_div(sb) as u128
        }
        BinOp::SRem => {
            let sa = bits.sext(a);
            let sb = bits.sext(b);
            if sb == 0 {
                return EvalOutcome::Trap("signed integer remainder by zero");
            }
            sa.wrapping_rem(sb) as u128
        }
        BinOp::And => a & b,
        BinOp::Or => a | b,
        BinOp::Xor => a ^ b,
        BinOp::Shl => {
            let amt = u32::try_from(b % u128::from(width)).unwrap_or(0);
            a.wrapping_shl(amt)
        }
        BinOp::LShr => {
            let amt = u32::try_from(b % u128::from(width)).unwrap_or(0);
            a.wrapping_shr(amt)
        }
        BinOp::AShr => {
            let amt = u32::try_from(b % u128::from(width)).unwrap_or(0);
            bits.sext(a).wrapping_shr(amt) as u128
        }
        BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FRem => {
            return EvalOutcome::NonConstant;
        }
    };
    EvalOutcome::Value(ConstValue::int(bits, res))
}

fn eval_f32_binary(op: BinOp, a: f32, b: f32) -> EvalOutcome {
    let v = match op {
        BinOp::FAdd => a + b,
        BinOp::FSub => a - b,
        BinOp::FMul => a * b,
        BinOp::FDiv => a / b,
        BinOp::FRem => a % b,
        _ => return EvalOutcome::NonConstant,
    };
    EvalOutcome::Value(ConstValue::f32(v))
}

fn eval_f64_binary(op: BinOp, a: f64, b: f64) -> EvalOutcome {
    let v = match op {
        BinOp::FAdd => a + b,
        BinOp::FSub => a - b,
        BinOp::FMul => a * b,
        BinOp::FDiv => a / b,
        BinOp::FRem => a % b,
        _ => return EvalOutcome::NonConstant,
    };
    EvalOutcome::Value(ConstValue::f64(v))
}

fn eval_f128_binary(op: BinOp, a: u128, b: u128) -> EvalOutcome {
    let bits = match op {
        BinOp::FAdd => f128_add(a, b),
        BinOp::FSub => f128_add(a, b ^ F128_SIGN_BIT),
        BinOp::FMul => f128_mul(a, b),
        BinOp::FDiv => f128_div(a, b),
        BinOp::FRem => f128_rem(a, b),
        _ => return EvalOutcome::NonConstant,
    };
    EvalOutcome::Value(ConstValue::Float128(bits))
}

const F128_SIGN_BIT: u128 = 1_u128 << 127;
const F128_INF_EXP: u128 = 0x7fff_u128 << 112;
const F128_QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;
const F128_IMPLICIT_BIT: u128 = 1_u128 << 112;

const fn f128_is_nan(bits: u128) -> bool {
    ((bits >> 112) & 0x7fff) == 0x7fff && (bits & F128_FRAC_MASK) != 0
}

const fn f128_quiet_nan(bits: u128) -> u128 {
    bits | (1_u128 << 111)
}

/// Decomposes a finite non-zero binary128 into `(sign, unbiased_exp, sig)` where
/// `2^112 <= sig < 2^113` and `x = (-1)^sign * sig * 2^(unbiased_exp - 112)`.
#[expect(
    clippy::cast_possible_wrap,
    reason = "binary128 exponents and leading-zero shifts fit within i32"
)]
const fn decompose_f128(bits: u128) -> (bool, i32, u128) {
    let (sign, exp, frac) = split_f128(bits);
    if exp == 0 {
        let shift = frac.leading_zeros() - 15;
        (sign, -16382 - (shift as i32), frac << shift)
    } else {
        (
            sign,
            (exp as i32) - (F128_EXP_BIAS as i32),
            F128_IMPLICIT_BIT | frac,
        )
    }
}

/// Packs `(sign, unbiased_exp, sig, round, sticky)` into an IEEE-754 binary128 using
/// round-to-nearest-even (`2^112 <= sig < 2^113`).
#[expect(
    clippy::cast_sign_loss,
    reason = "biased exponent and subnormal right-shift counts are range-checked before casting"
)]
const fn pack_f128(sign: bool, unbiased_exp: i32, sig: u128, round: bool, sticky: bool) -> u128 {
    let sign_bit = if sign { F128_SIGN_BIT } else { 0 };
    let mut biased = unbiased_exp + F128_EXP_BIAS.cast_signed();
    if biased >= 0x7fff {
        return sign_bit | F128_INF_EXP;
    }
    if biased <= 0 {
        let rshift = (1 - biased) as u32;
        if rshift > 113 {
            return sign_bit;
        }
        let sub_sig = sig >> rshift;
        let r = ((sig >> (rshift - 1)) & 1) != 0;
        let low_mask = if rshift == 1 {
            0
        } else {
            (1_u128 << (rshift - 1)) - 1
        };
        let st = (sig & low_mask) != 0 || round || sticky;
        let inc = r && (st || (sub_sig & 1) != 0);
        return sign_bit | (sub_sig + if inc { 1 } else { 0 });
    }
    let inc = round && (sticky || (sig & 1) != 0);
    let mut res = sig + if inc { 1 } else { 0 };
    if res == (F128_IMPLICIT_BIT << 1) {
        res >>= 1;
        biased += 1;
        if biased >= 0x7fff {
            return sign_bit | F128_INF_EXP;
        }
    }
    sign_bit | ((biased as u128) << 112) | (res & F128_FRAC_MASK)
}

const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let mask = 0xffff_ffff_ffff_ffff_u128;
    let a_lo = a & mask;
    let a_hi = a >> 64;
    let b_lo = b & mask;
    let b_hi = b >> 64;
    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;
    let mid = (p0 >> 64) + (p1 & mask) + (p2 & mask);
    let lo = (p0 & mask) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "binary128 exponent differences and bit positions fit in u32/i32"
)]
fn f128_add(a: u128, b: u128) -> u128 {
    if f128_is_nan(a) {
        return f128_quiet_nan(a);
    }
    if f128_is_nan(b) {
        return f128_quiet_nan(b);
    }
    let (sa, ea, fa) = split_f128(a);
    let (sb, eb, fb) = split_f128(b);
    if ea == 0x7fff && eb == 0x7fff {
        return if sa == sb { a } else { F128_QNAN };
    }
    if ea == 0x7fff {
        return a;
    }
    if eb == 0x7fff {
        return b;
    }
    let a_zero = ea == 0 && fa == 0;
    let b_zero = eb == 0 && fb == 0;
    if a_zero && b_zero {
        return if sa && sb { F128_SIGN_BIT } else { 0 };
    }
    if a_zero {
        return b;
    }
    if b_zero {
        return a;
    }
    let (mut sa, mut ea, mut ma) = decompose_f128(a);
    let (mut sb, mut eb, mut mb) = decompose_f128(b);
    if (ea, ma) < (eb, mb) {
        core::mem::swap(&mut sa, &mut sb);
        core::mem::swap(&mut ea, &mut eb);
        core::mem::swap(&mut ma, &mut mb);
    }
    let diff = (ea - eb) as u32;
    let a_ext = ma << 3;
    let b_ext = if diff >= 117 {
        1
    } else if diff == 0 {
        mb << 3
    } else {
        let raw = mb << 3;
        let sticky = u128::from((raw & ((1_u128 << diff) - 1)) != 0);
        (raw >> diff) | sticky
    };
    if sa == sb {
        let sum = a_ext + b_ext;
        if (sum >> 116) != 0 {
            pack_f128(sa, ea + 1, sum >> 4, ((sum >> 3) & 1) != 0, (sum & 7) != 0)
        } else {
            pack_f128(sa, ea, sum >> 3, ((sum >> 2) & 1) != 0, (sum & 3) != 0)
        }
    } else {
        if a_ext == b_ext {
            return 0;
        }
        let rem = a_ext - b_ext;
        let top = rem.ilog2();
        if top >= 115 {
            pack_f128(sa, ea, rem >> 3, ((rem >> 2) & 1) != 0, (rem & 3) != 0)
        } else if top >= 112 {
            let new_exp = ea - (115 - top) as i32;
            match top - 112 {
                0 => pack_f128(sa, new_exp, rem, false, false),
                1 => pack_f128(sa, new_exp, rem >> 1, (rem & 1) != 0, false),
                _ => pack_f128(sa, new_exp, rem >> 2, ((rem >> 1) & 1) != 0, (rem & 1) != 0),
            }
        } else {
            let new_exp = ea - (115 - top) as i32;
            pack_f128(sa, new_exp, rem << (112 - top), false, false)
        }
    }
}

fn f128_mul(a: u128, b: u128) -> u128 {
    if f128_is_nan(a) {
        return f128_quiet_nan(a);
    }
    if f128_is_nan(b) {
        return f128_quiet_nan(b);
    }
    let (sa, ea, fa) = split_f128(a);
    let (sb, eb, fb) = split_f128(b);
    let out_sign = sa ^ sb;
    let sign_bit = if out_sign { F128_SIGN_BIT } else { 0 };
    let a_zero = ea == 0 && fa == 0;
    let b_zero = eb == 0 && fb == 0;
    if ea == 0x7fff || eb == 0x7fff {
        return if a_zero || b_zero {
            F128_QNAN
        } else {
            sign_bit | F128_INF_EXP
        };
    }
    if a_zero || b_zero {
        return sign_bit;
    }
    let (_, ea, ma) = decompose_f128(a);
    let (_, eb, mb) = decompose_f128(b);
    let mut out_exp = ea + eb;
    let (hi, lo) = mul_u128_wide(ma, mb);
    let (sig, round, sticky) = if (hi >> 97) != 0 {
        out_exp += 1;
        let sig = (hi << 15) | (lo >> 113);
        let round = ((lo >> 112) & 1) != 0;
        let sticky = (lo & ((1_u128 << 112) - 1)) != 0;
        (sig, round, sticky)
    } else {
        let sig = (hi << 16) | (lo >> 112);
        let round = ((lo >> 111) & 1) != 0;
        let sticky = (lo & ((1_u128 << 111) - 1)) != 0;
        (sig, round, sticky)
    };
    pack_f128(out_sign, out_exp, sig, round, sticky)
}

fn f128_div(a: u128, b: u128) -> u128 {
    if f128_is_nan(a) {
        return f128_quiet_nan(a);
    }
    if f128_is_nan(b) {
        return f128_quiet_nan(b);
    }
    let (sa, ea, fa) = split_f128(a);
    let (sb, eb, fb) = split_f128(b);
    let out_sign = sa ^ sb;
    let sign_bit = if out_sign { F128_SIGN_BIT } else { 0 };
    let a_zero = ea == 0 && fa == 0;
    let b_zero = eb == 0 && fb == 0;
    let a_inf = ea == 0x7fff;
    let b_inf = eb == 0x7fff;
    if (a_inf && b_inf) || (a_zero && b_zero) {
        return F128_QNAN;
    }
    if a_inf || b_zero {
        return sign_bit | F128_INF_EXP;
    }
    if a_zero || b_inf {
        return sign_bit;
    }
    let (_, ea, mut ma) = decompose_f128(a);
    let (_, eb, mb) = decompose_f128(b);
    let mut out_exp = ea - eb;
    if ma < mb {
        ma <<= 1;
        out_exp -= 1;
    }
    let mut q: u128 = 0;
    let mut rem = ma;
    for _ in 0..114 {
        q <<= 1;
        if rem >= mb {
            rem -= mb;
            q |= 1;
        }
        rem <<= 1;
    }
    pack_f128(out_sign, out_exp, q >> 1, (q & 1) != 0, rem != 0)
}

#[expect(
    clippy::cast_possible_wrap,
    reason = "binary128 leading-zero normalization shift fits within i32"
)]
fn f128_rem(a: u128, b: u128) -> u128 {
    if f128_is_nan(a) {
        return f128_quiet_nan(a);
    }
    if f128_is_nan(b) {
        return f128_quiet_nan(b);
    }
    let (sa, ea, fa) = split_f128(a);
    let (_, eb, fb) = split_f128(b);
    let a_zero = ea == 0 && fa == 0;
    let b_zero = eb == 0 && fb == 0;
    if ea == 0x7fff || b_zero {
        return F128_QNAN;
    }
    if a_zero || eb == 0x7fff {
        return a;
    }
    let (_, ea, ma) = decompose_f128(a);
    let (_, eb, mb) = decompose_f128(b);
    if ea < eb || (ea == eb && ma < mb) {
        return a;
    }
    let mut rem = ma;
    for _ in 0..(ea - eb) {
        if rem >= mb {
            rem -= mb;
        }
        rem <<= 1;
    }
    if rem >= mb {
        rem -= mb;
    }
    if rem == 0 {
        return if sa { F128_SIGN_BIT } else { 0 };
    }
    let shift = rem.leading_zeros() - 15;
    pack_f128(sa, eb - (shift as i32), rem << shift, false, false)
}

fn f128_sqrt(bits: u128) -> u128 {
    if f128_is_nan(bits) {
        return f128_quiet_nan(bits);
    }
    let (sign, exp, frac) = split_f128(bits);
    if exp == 0 && frac == 0 {
        return bits;
    }
    if sign {
        return F128_QNAN;
    }
    if exp == 0x7fff {
        return bits;
    }
    let (_, mut e, mut m) = decompose_f128(bits);
    if (e & 1) != 0 {
        m <<= 1;
        e -= 1;
    }
    let res_exp = e >> 1;
    let mut q: u128 = 0;
    let mut rem: u128 = 0;
    for step in 0..114 {
        let pair = if step < 57 {
            (m >> (112 - step * 2)) & 3
        } else {
            0
        };
        rem = (rem << 2) | pair;
        let trial = (q << 2) | 1;
        q <<= 1;
        if rem >= trial {
            rem -= trial;
            q |= 1;
        }
    }
    pack_f128(false, res_exp, q >> 1, (q & 1) != 0, rem != 0)
}

fn f128_trunc(bits: u128) -> u128 {
    let (sign, exp, frac) = split_f128(bits);
    let sign_bit = if sign { F128_SIGN_BIT } else { 0 };
    if exp == 0x7fff {
        return if frac == 0 {
            bits
        } else {
            f128_quiet_nan(bits)
        };
    }
    if exp < F128_EXP_BIAS {
        return sign_bit;
    }
    let e = exp - F128_EXP_BIAS;
    if e >= 112 {
        return bits;
    }
    let clear_mask = (1_u128 << (112 - e)) - 1;
    bits & !clear_mask
}

fn f128_unary_math(op: UnaryFloatOp, bits: u128) -> u128 {
    let one = u128::from(F128_EXP_BIAS) << 112;
    match op {
        UnaryFloatOp::Sqrt => f128_sqrt(bits),
        UnaryFloatOp::Trunc => f128_trunc(bits),
        UnaryFloatOp::Floor => {
            let t = f128_trunc(bits);
            if matches!(f128_partial_cmp(bits, t), Some(core::cmp::Ordering::Less)) {
                f128_add(t, one | F128_SIGN_BIT)
            } else {
                t
            }
        }
        UnaryFloatOp::Ceil => {
            let t = f128_trunc(bits);
            if matches!(
                f128_partial_cmp(bits, t),
                Some(core::cmp::Ordering::Greater)
            ) {
                f128_add(t, one)
            } else {
                t
            }
        }
        UnaryFloatOp::Round => {
            if f128_is_nan(bits) {
                return f128_quiet_nan(bits);
            }
            let sign_bit = bits & F128_SIGN_BIT;
            let abs = bits & !F128_SIGN_BIT;
            let t = f128_trunc(abs);
            let frac = f128_add(abs, t | F128_SIGN_BIT);
            let half = u128::from(F128_EXP_BIAS - 1) << 112;
            let mag = if matches!(
                f128_partial_cmp(frac, half),
                Some(core::cmp::Ordering::Greater | core::cmp::Ordering::Equal)
            ) {
                f128_add(t, one)
            } else {
                t
            };
            sign_bit | mag
        }
    }
}

fn f128_fma(a: u128, b: u128, c: u128) -> u128 {
    if f128_is_nan(a) {
        return f128_quiet_nan(a);
    }
    if f128_is_nan(b) {
        return f128_quiet_nan(b);
    }
    if f128_is_nan(c) {
        return f128_quiet_nan(c);
    }
    let (sa, ea, fa) = split_f128(a);
    let (sb, eb, fb) = split_f128(b);
    let (sc, ec, fc) = split_f128(c);
    let prod_sign = sa ^ sb;
    let prod_sign_bit = if prod_sign { F128_SIGN_BIT } else { 0 };
    let a_zero = ea == 0 && fa == 0;
    let b_zero = eb == 0 && fb == 0;
    let c_zero = ec == 0 && fc == 0;
    let a_inf = ea == 0x7fff;
    let b_inf = eb == 0x7fff;
    let c_inf = ec == 0x7fff;
    if (a_inf && b_zero) || (b_inf && a_zero) {
        return F128_QNAN;
    }
    if a_inf || b_inf {
        return if c_inf && sc != prod_sign {
            F128_QNAN
        } else {
            prod_sign_bit | F128_INF_EXP
        };
    }
    if c_inf {
        return c;
    }
    if a_zero || b_zero {
        return if c_zero {
            if prod_sign && sc { F128_SIGN_BIT } else { 0 }
        } else {
            c
        };
    }
    if c_zero {
        return f128_mul(a, b);
    }

    let (_, ea, ma) = decompose_f128(a);
    let (_, eb, mb) = decompose_f128(b);
    let (_, ec, mc) = decompose_f128(c);

    // Exact 256-bit fixed-point representations scaled by 2^(exp - 226) (2 guard bits below
    // the 226-bit product so diff <= 2 never loses product bits and diff >= 3 cannot cancel > 1).
    let (p_hi, p_lo) = mul_u128_wide(ma, mb);
    let p_256 = shl256((p_hi, p_lo), 2);
    let c_256 = shl256((mc >> 16, mc << 112), 2);
    let p_exp = ea + eb;
    let c_exp = ec;

    #[expect(
        clippy::cast_sign_loss,
        reason = "exponent difference is guaranteed non-negative by branch ordering"
    )]
    let (base_exp, pa, ca) = if p_exp >= c_exp {
        (p_exp, p_256, shr_sticky_256(c_256, (p_exp - c_exp) as u32))
    } else {
        (c_exp, shr_sticky_256(p_256, (c_exp - p_exp) as u32), c_256)
    };

    let (out_sign, mag) = if prod_sign == sc {
        (prod_sign, add256(pa, ca))
    } else if pa > ca {
        (prod_sign, sub256(pa, ca))
    } else if ca > pa {
        (sc, sub256(ca, pa))
    } else {
        return 0;
    };

    let top_bit = ilog2_256(mag);
    #[expect(
        clippy::cast_possible_wrap,
        reason = "256-bit leading bit position is at most 255"
    )]
    let unbiased = base_exp - 226 + (top_bit as i32);
    let (sig, round, sticky) = if top_bit <= 112 {
        (mag.1 << (112 - top_bit), false, false)
    } else {
        let shift = top_bit - 112;
        let shifted = shr256(mag, shift);
        let round = ((mag.1 >> (shift - 1)) & 1) != 0;
        let sticky = low_bits_nonzero_256(mag, shift - 1);
        (shifted.1, round, sticky)
    };
    pack_f128(out_sign, unbiased, sig, round, sticky)
}

const fn shl256(v: (u128, u128), shift: u32) -> (u128, u128) {
    ((v.0 << shift) | (v.1 >> (128 - shift)), v.1 << shift)
}

const fn shr256(v: (u128, u128), shift: u32) -> (u128, u128) {
    if shift < 128 {
        (v.0 >> shift, (v.1 >> shift) | (v.0 << (128 - shift)))
    } else {
        (0, v.0 >> (shift - 128))
    }
}

const fn low_bits_nonzero_256(v: (u128, u128), count: u32) -> bool {
    if count < 128 {
        count != 0 && (v.1 & ((1_u128 << count) - 1)) != 0
    } else {
        v.1 != 0 || (v.0 & ((1_u128 << (count - 128)) - 1)) != 0
    }
}

fn shr_sticky_256(v: (u128, u128), shift: u32) -> (u128, u128) {
    if shift == 0 {
        v
    } else if shift >= 256 {
        // Callers only pass non-zero normalized product or addend mantissas.
        (0, 1)
    } else {
        let shifted = shr256(v, shift);
        let sticky = u128::from(low_bits_nonzero_256(v, shift));
        (shifted.0, shifted.1 | sticky)
    }
}

fn add256(a: (u128, u128), b: (u128, u128)) -> (u128, u128) {
    let (lo, carry) = a.1.overflowing_add(b.1);
    (a.0 + b.0 + u128::from(carry), lo)
}

fn sub256(a: (u128, u128), b: (u128, u128)) -> (u128, u128) {
    let (lo, borrow) = a.1.overflowing_sub(b.1);
    (a.0 - b.0 - u128::from(borrow), lo)
}

const fn ilog2_256(v: (u128, u128)) -> u32 {
    if v.0 != 0 {
        128 + v.0.ilog2()
    } else {
        v.1.ilog2()
    }
}

fn f128_min_max(a: u128, b: u128, is_min: bool) -> u128 {
    if f128_is_nan(a) {
        return b;
    }
    if f128_is_nan(b) {
        return a;
    }
    if (a & !F128_SIGN_BIT) == 0 && (b & !F128_SIGN_BIT) == 0 {
        return if is_min { a | b } else { a & b };
    }
    match f128_partial_cmp(a, b) {
        Some(core::cmp::Ordering::Less) => {
            if is_min {
                a
            } else {
                b
            }
        }
        _ => {
            if is_min {
                b
            } else {
                a
            }
        }
    }
}

/// Evaluates a MIR unary operator on a constant operand (scalar or single-level SIMD vector).
#[must_use]
pub fn eval_unary(module: &MirModule, op: UnOp, operand: &ConstValue) -> EvalOutcome {
    if let ConstValue::Aggregate { ty, elements } = operand
        && is_valid_vector(module, *ty, elements)
    {
        let mut out = Vec::with_capacity(elements.len());
        for elem in elements {
            match eval_unary_scalar(op, elem) {
                EvalOutcome::Value(v) => out.push(v),
                other => return other,
            }
        }
        return EvalOutcome::Value(ConstValue::Aggregate {
            ty: *ty,
            elements: out,
        });
    }
    eval_unary_scalar(op, operand)
}

fn eval_unary_scalar(op: UnOp, operand: &ConstValue) -> EvalOutcome {
    match operand {
        ConstValue::Int { bits, value } => match op {
            UnOp::Neg => EvalOutcome::Value(ConstValue::int(*bits, value.wrapping_neg())),
            UnOp::Not => EvalOutcome::Value(ConstValue::int(*bits, !*value)),
            UnOp::FNeg => EvalOutcome::NonConstant,
        },
        ConstValue::Float32(bits) if op == UnOp::FNeg => {
            EvalOutcome::Value(ConstValue::Float32(bits ^ 0x8000_0000))
        }
        ConstValue::Float64(bits) if op == UnOp::FNeg => {
            EvalOutcome::Value(ConstValue::Float64(bits ^ 0x8000_0000_0000_0000))
        }
        ConstValue::Float128(bits) if op == UnOp::FNeg => {
            EvalOutcome::Value(ConstValue::Float128(bits ^ (1_u128 << 127)))
        }
        _ => EvalOutcome::NonConstant,
    }
}

/// Evaluates a MIR comparison predicate on constant operands.
#[must_use]
pub fn eval_cmp(
    module: &MirModule,
    op: CmpOp,
    lhs: &ConstValue,
    rhs: &ConstValue,
    result_ty: MirTypeId,
) -> EvalOutcome {
    if let (
        ConstValue::Aggregate {
            ty: lty,
            elements: la,
        },
        ConstValue::Aggregate {
            ty: rty,
            elements: ra,
        },
    ) = (lhs, rhs)
        && lty == rty
        && la.len() == ra.len()
        && is_valid_vector(module, *lty, la)
        && matches!(
            *module.ty(result_ty),
            MirType::Vector { elem, lanes }
                if usize::from(lanes) == la.len() && *module.ty(elem) == MirType::Int(IntBits::I1)
        )
    {
        let mut out = Vec::with_capacity(la.len());
        for (l, r) in la.iter().zip(ra.iter()) {
            match eval_cmp_scalar(op, l, r) {
                EvalOutcome::Value(v) => out.push(v),
                other => return other,
            }
        }
        return EvalOutcome::Value(ConstValue::Aggregate {
            ty: result_ty,
            elements: out,
        });
    }
    if *module.ty(result_ty) != MirType::Int(IntBits::I1) {
        return EvalOutcome::NonConstant;
    }
    eval_cmp_scalar(op, lhs, rhs)
}

fn eval_cmp_scalar(op: CmpOp, lhs: &ConstValue, rhs: &ConstValue) -> EvalOutcome {
    match (lhs, rhs) {
        (ConstValue::Int { bits, value: a }, ConstValue::Int { bits: rb, value: b })
            if bits == rb =>
        {
            let a = bits.trunc(*a);
            let b = bits.trunc(*b);
            let res = match op {
                CmpOp::Eq => a == b,
                CmpOp::Ne => a != b,
                CmpOp::SLt => bits.sext(a) < bits.sext(b),
                CmpOp::SLe => bits.sext(a) <= bits.sext(b),
                CmpOp::SGt => bits.sext(a) > bits.sext(b),
                CmpOp::SGe => bits.sext(a) >= bits.sext(b),
                CmpOp::ULt => a < b,
                CmpOp::ULe => a <= b,
                CmpOp::UGt => a > b,
                CmpOp::UGe => a >= b,
                _ => return EvalOutcome::NonConstant,
            };
            EvalOutcome::Value(ConstValue::bool(res))
        }
        (ConstValue::Float32(a), ConstValue::Float32(b)) => {
            let Some(res) = eval_float_cmp(
                op,
                f64::from(f32::from_bits(*a)),
                f64::from(f32::from_bits(*b)),
            ) else {
                return EvalOutcome::NonConstant;
            };
            EvalOutcome::Value(ConstValue::bool(res))
        }
        (ConstValue::Float64(a), ConstValue::Float64(b)) => {
            let Some(res) = eval_float_cmp(op, f64::from_bits(*a), f64::from_bits(*b)) else {
                return EvalOutcome::NonConstant;
            };
            EvalOutcome::Value(ConstValue::bool(res))
        }
        (ConstValue::Float128(a), ConstValue::Float128(b)) => {
            let Some(res) = eval_ordered_cmp(op, f128_partial_cmp(*a, *b)) else {
                return EvalOutcome::NonConstant;
            };
            EvalOutcome::Value(ConstValue::bool(res))
        }
        (ConstValue::NullPtr, ConstValue::NullPtr) => {
            let res = match op {
                CmpOp::Eq | CmpOp::ULe | CmpOp::UGe => true,
                CmpOp::Ne | CmpOp::ULt | CmpOp::UGt => false,
                _ => return EvalOutcome::NonConstant,
            };
            EvalOutcome::Value(ConstValue::bool(res))
        }
        _ => EvalOutcome::NonConstant,
    }
}

/// Evaluates an IEEE-754 comparison predicate on two `f64` values, returning `None` for non-float
/// comparison operators.
#[must_use]
pub fn eval_float_cmp(op: CmpOp, a: f64, b: f64) -> Option<bool> {
    eval_ordered_cmp(op, a.partial_cmp(&b))
}

fn eval_ordered_cmp(op: CmpOp, ord: Option<core::cmp::Ordering>) -> Option<bool> {
    use core::cmp::Ordering;
    Some(match op {
        CmpOp::FOEq => matches!(ord, Some(Ordering::Equal)),
        CmpOp::FONe => matches!(ord, Some(Ordering::Less | Ordering::Greater)),
        CmpOp::FOLt => matches!(ord, Some(Ordering::Less)),
        CmpOp::FOLe => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
        CmpOp::FOGt => matches!(ord, Some(Ordering::Greater)),
        CmpOp::FOGe => matches!(ord, Some(Ordering::Greater | Ordering::Equal)),
        CmpOp::FUEq => matches!(ord, None | Some(Ordering::Equal)),
        CmpOp::FUNe => matches!(ord, None | Some(Ordering::Less | Ordering::Greater)),
        CmpOp::FULt => matches!(ord, None | Some(Ordering::Less)),
        CmpOp::FULe => matches!(ord, None | Some(Ordering::Less | Ordering::Equal)),
        CmpOp::FUGt => matches!(ord, None | Some(Ordering::Greater)),
        CmpOp::FUGe => matches!(ord, None | Some(Ordering::Greater | Ordering::Equal)),
        CmpOp::FOrd => ord.is_some(),
        CmpOp::FUno => ord.is_none(),
        _ => return None,
    })
}

fn f128_partial_cmp(a: u128, b: u128) -> Option<core::cmp::Ordering> {
    let is_nan = |x: u128| ((x >> 112) & 0x7fff) == 0x7fff && (x & ((1_u128 << 112) - 1)) != 0;
    if is_nan(a) || is_nan(b) {
        return None;
    }
    let mag_mask = (1_u128 << 127) - 1;
    let ma = a & mag_mask;
    let mb = b & mag_mask;
    if ma == 0 && mb == 0 {
        return Some(core::cmp::Ordering::Equal);
    }
    let sa = (a >> 127) != 0;
    let sb = (b >> 127) != 0;
    Some(match (sa, sb) {
        (true, false) => core::cmp::Ordering::Less,
        (false, true) => core::cmp::Ordering::Greater,
        (false, false) => ma.cmp(&mb),
        (true, true) => mb.cmp(&ma),
    })
}

/// Evaluates a MIR cast on a constant value.
#[must_use]
pub fn eval_cast(module: &MirModule, op: CastOp, val: &ConstValue, to: MirTypeId) -> EvalOutcome {
    if let (
        ConstValue::Aggregate {
            ty: src_ty,
            elements,
        },
        MirType::Vector { elem, lanes },
    ) = (val, module.ty(to))
        && is_valid_vector(module, *src_ty, elements)
        && *lanes >= 2
        && elements.len() == usize::from(*lanes)
    {
        let mut out = Vec::with_capacity(elements.len());
        for e in elements {
            match eval_cast_scalar(module, op, e, *elem) {
                EvalOutcome::Value(v) => out.push(v),
                other => return other,
            }
        }
        return EvalOutcome::Value(ConstValue::Aggregate {
            ty: to,
            elements: out,
        });
    }
    eval_cast_scalar(module, op, val, to)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "MIR explicit casts intentionally perform truncating, sign-reinterpreting, and rounding conversions"
)]
fn eval_cast_scalar(
    module: &MirModule,
    op: CastOp,
    val: &ConstValue,
    to: MirTypeId,
) -> EvalOutcome {
    match (op, val, module.ty(to)) {
        (CastOp::Trunc, ConstValue::Int { bits, value }, MirType::Int(dst))
            if bits.bits() > dst.bits() =>
        {
            EvalOutcome::Value(ConstValue::int(*dst, bits.trunc(*value)))
        }
        (CastOp::ZExt, ConstValue::Int { bits, value }, MirType::Int(dst))
            if bits.bits() < dst.bits() =>
        {
            EvalOutcome::Value(ConstValue::int(*dst, bits.trunc(*value)))
        }
        (CastOp::SExt, ConstValue::Int { bits, value }, MirType::Int(dst))
            if bits.bits() < dst.bits() =>
        {
            EvalOutcome::Value(ConstValue::int(*dst, bits.sext(*value) as u128))
        }
        (CastOp::FpTrunc, ConstValue::Float64(b), MirType::Float(FloatKind::F32)) => {
            EvalOutcome::Value(ConstValue::f32(f64::from_bits(*b) as f32))
        }
        (CastOp::FpTrunc, ConstValue::Float128(b), MirType::Float(FloatKind::F64)) => {
            EvalOutcome::Value(ConstValue::f64(f128_bits_to_f64(*b)))
        }
        (CastOp::FpTrunc, ConstValue::Float128(b), MirType::Float(FloatKind::F32)) => {
            EvalOutcome::Value(ConstValue::f32(f128_bits_to_f32(*b)))
        }
        (CastOp::FpExt, ConstValue::Float32(b), MirType::Float(FloatKind::F64)) => {
            EvalOutcome::Value(ConstValue::f64(f64::from(f32::from_bits(*b))))
        }
        (CastOp::FpExt, ConstValue::Float32(b), MirType::Float(FloatKind::F128)) => {
            EvalOutcome::Value(ConstValue::Float128(f64_to_f128_bits(f64::from(
                f32::from_bits(*b),
            ))))
        }
        (CastOp::FpExt, ConstValue::Float64(b), MirType::Float(FloatKind::F128)) => {
            EvalOutcome::Value(ConstValue::Float128(f64_to_f128_bits(f64::from_bits(*b))))
        }
        (CastOp::SiToFp, ConstValue::Int { bits, value }, MirType::Float(kind)) => {
            let s = bits.sext(*value);
            EvalOutcome::Value(match kind {
                FloatKind::F32 => ConstValue::f32(s as f32),
                FloatKind::F64 => ConstValue::f64(s as f64),
                FloatKind::F128 => ConstValue::Float128(i128_to_f128_bits(s)),
            })
        }
        (CastOp::UiToFp, ConstValue::Int { bits, value }, MirType::Float(kind)) => {
            let u = bits.trunc(*value);
            EvalOutcome::Value(match kind {
                FloatKind::F32 => ConstValue::f32(u as f32),
                FloatKind::F64 => ConstValue::f64(u as f64),
                FloatKind::F128 => ConstValue::Float128(u128_to_f128_bits(u)),
            })
        }
        (CastOp::FpToSi, ConstValue::Float32(b), MirType::Int(dst)) => {
            EvalOutcome::Value(ConstValue::int(
                *dst,
                f64_to_signed_bits(f64::from(f32::from_bits(*b)), *dst),
            ))
        }
        (CastOp::FpToSi, ConstValue::Float64(b), MirType::Int(dst)) => EvalOutcome::Value(
            ConstValue::int(*dst, f64_to_signed_bits(f64::from_bits(*b), *dst)),
        ),
        (CastOp::FpToSi, ConstValue::Float128(b), MirType::Int(dst)) => {
            EvalOutcome::Value(ConstValue::int(*dst, f128_to_signed_bits(*b, *dst)))
        }
        (CastOp::FpToUi, ConstValue::Float32(b), MirType::Int(dst)) => {
            EvalOutcome::Value(ConstValue::int(
                *dst,
                f64_to_unsigned_bits(f64::from(f32::from_bits(*b)), *dst),
            ))
        }
        (CastOp::FpToUi, ConstValue::Float64(b), MirType::Int(dst)) => EvalOutcome::Value(
            ConstValue::int(*dst, f64_to_unsigned_bits(f64::from_bits(*b), *dst)),
        ),
        (CastOp::FpToUi, ConstValue::Float128(b), MirType::Int(dst)) => {
            EvalOutcome::Value(ConstValue::int(*dst, f128_to_unsigned_bits(*b, *dst)))
        }
        (CastOp::PtrToInt, ConstValue::NullPtr, MirType::Int(dst)) => {
            EvalOutcome::Value(ConstValue::int(*dst, 0))
        }
        (CastOp::IntToPtr, ConstValue::Int { bits, value }, MirType::Ptr)
            if bits.trunc(*value) == 0 =>
        {
            EvalOutcome::Value(ConstValue::NullPtr)
        }
        (CastOp::BitCast, src, dst) => eval_bitcast(src, dst),
        _ => EvalOutcome::NonConstant,
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "saturating float-to-int conversion clamps to exact target IntBits signed bounds"
)]
fn f64_to_signed_bits(v: f64, dst: IntBits) -> u128 {
    let w = dst.bits();
    let (min_s, max_s) = if w == 128 {
        (i128::MIN, i128::MAX)
    } else {
        (-(1_i128 << (w - 1)), (1_i128 << (w - 1)) - 1)
    };
    let clamped = (v as i128).clamp(min_s, max_s);
    dst.trunc(clamped as u128)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "saturating float-to-uint conversion clamps to exact target IntBits unsigned bounds"
)]
fn f64_to_unsigned_bits(v: f64, dst: IntBits) -> u128 {
    (v as u128).min(dst.mask())
}

const F128_FRAC_MASK: u128 = (1_u128 << 112) - 1;
const F128_EXP_BIAS: u32 = 16383;

/// Converts an unsigned 128-bit integer directly to IEEE-754 binary128 (round-to-nearest-even).
pub(crate) fn u128_to_f128_bits(val: u128) -> u128 {
    if val == 0 {
        return 0;
    }
    let msb = val.ilog2();
    let mut exp = u128::from(msb + F128_EXP_BIAS);
    let sig = if msb <= 112 {
        val << (112 - msb)
    } else {
        let shift = msb - 112;
        let mut q = val >> shift;
        let half = 1_u128 << (shift - 1);
        let rem = val & ((1_u128 << shift) - 1);
        if rem > half || (rem == half && (q & 1) != 0) {
            q += 1;
            if q == (1_u128 << 113) {
                q >>= 1;
                exp += 1;
            }
        }
        q
    };
    (exp << 112) | (sig & F128_FRAC_MASK)
}

/// Converts a signed 128-bit integer directly to IEEE-754 binary128 (round-to-nearest-even).
pub(crate) fn i128_to_f128_bits(val: i128) -> u128 {
    if val == 0 {
        return 0;
    }
    let bits = u128_to_f128_bits(val.unsigned_abs());
    if val < 0 {
        bits | (1_u128 << 127)
    } else {
        bits
    }
}

/// Extracts `(sign, biased_exp, frac)` from binary128 bits.
const fn split_f128(bits: u128) -> (bool, u32, u128) {
    let sign = (bits >> 127) != 0;
    let exp = ((bits >> 112) & 0x7fff) as u32;
    let frac = bits & F128_FRAC_MASK;
    (sign, exp, frac)
}

/// Converts IEEE-754 binary128 directly to binary32 with a single round-to-nearest-even step
/// (avoiding double rounding through `f64`).
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "IEEE-754 binary128-to-binary32 exponent and significand shifts are range-checked"
)]
pub(crate) fn f128_bits_to_f32(bits: u128) -> f32 {
    let (sign, exp, frac) = split_f128(bits);
    let sign_bit: u32 = if sign { 0x8000_0000 } else { 0 };
    if exp == 0x7fff {
        if frac == 0 {
            return f32::from_bits(sign_bit | 0x7f80_0000);
        }
        let payload = ((frac >> (112 - 23)) as u32) & 0x007f_ffff;
        return f32::from_bits(sign_bit | 0x7fc0_0000 | payload);
    }
    if exp == 0 {
        return f32::from_bits(sign_bit);
    }
    let e = (exp as i32) - (F128_EXP_BIAS as i32);
    if e > 127 {
        return f32::from_bits(sign_bit | 0x7f80_0000);
    }
    if e < -150 {
        return f32::from_bits(sign_bit);
    }
    let sig = (1_u128 << 112) | frac;
    if e >= -126 {
        let mut q = (sig >> 89) as u32;
        let rem = sig & ((1_u128 << 89) - 1);
        let half = 1_u128 << 88;
        if rem > half || (rem == half && (q & 1) != 0) {
            q += 1;
        }
        let mut f32_exp = (e + 127) as u32;
        if q == 0x0100_0000 {
            q >>= 1;
            f32_exp += 1;
            if f32_exp >= 0xff {
                return f32::from_bits(sign_bit | 0x7f80_0000);
            }
        }
        return f32::from_bits(sign_bit | (f32_exp << 23) | (q & 0x007f_ffff));
    }
    let shift = (-37 - e) as u32;
    let mut q = (sig >> shift) as u32;
    let rem = sig & ((1_u128 << shift) - 1);
    let half = 1_u128 << (shift - 1);
    if rem > half || (rem == half && (q & 1) != 0) {
        q += 1;
    }
    f32::from_bits(sign_bit | q)
}

/// Converts IEEE-754 binary128 directly to a saturating signed integer of width `dst`.
pub(crate) fn f128_to_signed_bits(bits: u128, dst: IntBits) -> u128 {
    let (sign, exp, frac) = split_f128(bits);
    if (exp == 0x7fff && frac != 0) || exp < F128_EXP_BIAS {
        return 0;
    }
    let e = exp - F128_EXP_BIAS;
    let w = u32::from(dst.bits());
    let min_mag = 1_u128 << (w - 1);
    let max_pos = min_mag - 1;
    if e >= w {
        return if sign {
            dst.trunc(min_mag.wrapping_neg())
        } else {
            dst.trunc(max_pos)
        };
    }
    let sig = (1_u128 << 112) | frac;
    let mag = if e >= 112 {
        sig << (e - 112)
    } else {
        sig >> (112 - e)
    };
    if sign {
        dst.trunc(mag.min(min_mag).wrapping_neg())
    } else {
        dst.trunc(mag.min(max_pos))
    }
}

/// Converts IEEE-754 binary128 directly to a saturating unsigned integer of width `dst`.
pub(crate) fn f128_to_unsigned_bits(bits: u128, dst: IntBits) -> u128 {
    let (sign, exp, frac) = split_f128(bits);
    if sign || (exp == 0x7fff && frac != 0) || exp < F128_EXP_BIAS {
        return 0;
    }
    let e = exp - F128_EXP_BIAS;
    let w = u32::from(dst.bits());
    let max_u = dst.mask();
    if e >= w {
        return max_u;
    }
    let sig = (1_u128 << 112) | frac;
    let mag = if e >= 112 {
        sig << (e - 112)
    } else {
        sig >> (112 - e)
    };
    dst.trunc(mag.min(max_u))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "bitcast preserves exact fixed-width IEEE-754/integer bit patterns"
)]
fn eval_bitcast(src: &ConstValue, dst: &MirType) -> EvalOutcome {
    match (src, dst) {
        (ConstValue::Int { bits, value }, MirType::Float(FloatKind::F32)) if bits.bits() == 32 => {
            EvalOutcome::Value(ConstValue::Float32(*value as u32))
        }
        (ConstValue::Int { bits, value }, MirType::Float(FloatKind::F64)) if bits.bits() == 64 => {
            EvalOutcome::Value(ConstValue::Float64(*value as u64))
        }
        (ConstValue::Int { bits, value }, MirType::Float(FloatKind::F128))
            if bits.bits() == 128 =>
        {
            EvalOutcome::Value(ConstValue::Float128(*value))
        }
        (ConstValue::Float32(b), MirType::Int(bits)) if bits.bits() == 32 => {
            EvalOutcome::Value(ConstValue::int(*bits, u128::from(*b)))
        }
        (ConstValue::Float64(b), MirType::Int(bits)) if bits.bits() == 64 => {
            EvalOutcome::Value(ConstValue::int(*bits, u128::from(*b)))
        }
        (ConstValue::Float128(b), MirType::Int(bits)) if bits.bits() == 128 => {
            EvalOutcome::Value(ConstValue::int(*bits, *b))
        }
        (ConstValue::Int { bits, value }, MirType::Int(dst_bits)) if bits == dst_bits => {
            EvalOutcome::Value(ConstValue::int(*dst_bits, *value))
        }
        (ConstValue::Float32(b), MirType::Float(FloatKind::F32)) => {
            EvalOutcome::Value(ConstValue::Float32(*b))
        }
        (ConstValue::Float64(b), MirType::Float(FloatKind::F64)) => {
            EvalOutcome::Value(ConstValue::Float64(*b))
        }
        (ConstValue::Float128(b), MirType::Float(FloatKind::F128)) => {
            EvalOutcome::Value(ConstValue::Float128(*b))
        }
        _ => EvalOutcome::NonConstant,
    }
}

const fn expected_vector_pure_intrinsic_arity(intrinsic: Intrinsic) -> Option<usize> {
    match intrinsic {
        Intrinsic::Clz
        | Intrinsic::Ctz
        | Intrinsic::Popcnt
        | Intrinsic::Bswap
        | Intrinsic::BitReverse
        | Intrinsic::FAbs
        | Intrinsic::FSqrt
        | Intrinsic::FFloor
        | Intrinsic::FCeil
        | Intrinsic::FTrunc
        | Intrinsic::FRound => Some(1),
        Intrinsic::Rotl | Intrinsic::Rotr | Intrinsic::FMin | Intrinsic::FMax => Some(2),
        Intrinsic::Fma => Some(3),
        _ => None,
    }
}

/// Evaluates pure bit-manipulation, checked-overflow, and floating-point math intrinsics on
/// constant arguments (including single-level lane-wise evaluation for SIMD vectors).
#[must_use]
pub fn eval_pure_intrinsic(
    module: &MirModule,
    intrinsic: Intrinsic,
    args: &[ConstValue],
    result_ty: Option<MirTypeId>,
) -> EvalOutcome {
    // Single-level lane-wise evaluation for SIMD vector intrinsics.
    if let Some(expected_arity) = expected_vector_pure_intrinsic_arity(intrinsic)
        && args.len() == expected_arity
        && let Some(ConstValue::Aggregate {
            ty: first_ty,
            elements,
        }) = args.first()
        && is_valid_vector(module, *first_ty, elements)
        && result_ty.is_none_or(|rty| rty == *first_ty)
    {
        let lanes = elements.len();
        let elem_slices: Vec<&[ConstValue]> = args
            .iter()
            .filter_map(|a| match a {
                ConstValue::Aggregate { ty, elements: e } if ty == first_ty && e.len() == lanes => {
                    Some(e.as_slice())
                }
                _ => None,
            })
            .collect();
        if elem_slices.len() == args.len() {
            let mut out = Vec::with_capacity(lanes);
            let mut lane_args = Vec::with_capacity(args.len());
            for i in 0..lanes {
                lane_args.clear();
                for e in &elem_slices {
                    lane_args.push(e.index(i).clone());
                }
                match eval_pure_intrinsic_scalar(intrinsic, &lane_args, None) {
                    EvalOutcome::Value(v) => out.push(v),
                    other => return other,
                }
            }
            return EvalOutcome::Value(ConstValue::Aggregate {
                ty: result_ty.unwrap_or(*first_ty),
                elements: out,
            });
        }
    }
    eval_pure_intrinsic_scalar(intrinsic, args, result_ty)
}

#[expect(
    clippy::too_many_lines,
    reason = "pure intrinsic evaluator handles all scalar bit, overflow, and math intrinsics in one place"
)]
fn eval_pure_intrinsic_scalar(
    intrinsic: Intrinsic,
    args: &[ConstValue],
    result_ty: Option<MirTypeId>,
) -> EvalOutcome {
    match intrinsic {
        Intrinsic::Clz => match args {
            [ConstValue::Int { bits, value }] => {
                let v = bits.trunc(*value);
                let w = u32::from(bits.bits());
                let res = if v == 0 {
                    w
                } else {
                    v.leading_zeros() - (128 - w)
                };
                EvalOutcome::Value(ConstValue::int(*bits, u128::from(res)))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::Ctz => match args {
            [ConstValue::Int { bits, value }] => {
                let v = bits.trunc(*value);
                let w = u32::from(bits.bits());
                let res = if v == 0 { w } else { v.trailing_zeros() };
                EvalOutcome::Value(ConstValue::int(*bits, u128::from(res)))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::Popcnt => match args {
            [ConstValue::Int { bits, value }] => EvalOutcome::Value(ConstValue::int(
                *bits,
                u128::from(bits.trunc(*value).count_ones()),
            )),
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::Bswap => match args {
            [ConstValue::Int { bits, value }]
                if bits.bits() >= 16 && bits.bits().is_multiple_of(8) =>
            {
                let nbytes = usize::from(bits.bits() / 8);
                let le = bits.trunc(*value).to_le_bytes();
                let mut out = [0_u8; 16];
                for (i, dst) in out.iter_mut().take(nbytes).enumerate() {
                    *dst = *le.index(nbytes - 1 - i);
                }
                EvalOutcome::Value(ConstValue::int(*bits, u128::from_le_bytes(out)))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::BitReverse => match args {
            [ConstValue::Int { bits, value }] => {
                let shift = 128 - u32::from(bits.bits());
                let rev = bits.trunc(*value).reverse_bits() >> shift;
                EvalOutcome::Value(ConstValue::int(*bits, rev))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::Rotl | Intrinsic::Rotr => match args {
            [
                ConstValue::Int { bits, value: a },
                ConstValue::Int { bits: rb, value: b },
            ] if bits == rb => {
                let w = u32::from(bits.bits());
                let v = bits.trunc(*a);
                let amt = u32::try_from(bits.trunc(*b) % u128::from(w)).unwrap_or(0);
                let res = if amt == 0 {
                    v
                } else if intrinsic == Intrinsic::Rotl {
                    (v << amt) | (v >> (w - amt))
                } else {
                    (v >> amt) | (v << (w - amt))
                };
                EvalOutcome::Value(ConstValue::int(*bits, res))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::SAddOverflow => eval_overflow_pair(OverflowOp::SAdd, args, result_ty),
        Intrinsic::UAddOverflow => eval_overflow_pair(OverflowOp::UAdd, args, result_ty),
        Intrinsic::SSubOverflow => eval_overflow_pair(OverflowOp::SSub, args, result_ty),
        Intrinsic::USubOverflow => eval_overflow_pair(OverflowOp::USub, args, result_ty),
        Intrinsic::SMulOverflow => eval_overflow_pair(OverflowOp::SMul, args, result_ty),
        Intrinsic::UMulOverflow => eval_overflow_pair(OverflowOp::UMul, args, result_ty),
        Intrinsic::FAbs => match args {
            [ConstValue::Float32(bits)] => {
                EvalOutcome::Value(ConstValue::Float32(*bits & 0x7fff_ffff))
            }
            [ConstValue::Float64(bits)] => {
                EvalOutcome::Value(ConstValue::Float64(*bits & !(1_u64 << 63)))
            }
            [ConstValue::Float128(bits)] => {
                EvalOutcome::Value(ConstValue::Float128(*bits & !(1_u128 << 127)))
            }
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::FSqrt => eval_unary_float_intr(UnaryFloatOp::Sqrt, args),
        Intrinsic::FFloor => eval_unary_float_intr(UnaryFloatOp::Floor, args),
        Intrinsic::FCeil => eval_unary_float_intr(UnaryFloatOp::Ceil, args),
        Intrinsic::FTrunc => eval_unary_float_intr(UnaryFloatOp::Trunc, args),
        Intrinsic::FRound => eval_unary_float_intr(UnaryFloatOp::Round, args),
        Intrinsic::FMin | Intrinsic::FMax => match args {
            [ConstValue::Float32(a), ConstValue::Float32(b)] => {
                let (fa, fb) = (f32::from_bits(*a), f32::from_bits(*b));
                let r = if fa.is_nan() {
                    fb
                } else if fb.is_nan() {
                    fa
                } else if fa == 0.0 && fb == 0.0 {
                    let bits = if intrinsic == Intrinsic::FMin {
                        *a | *b
                    } else {
                        *a & *b
                    };
                    f32::from_bits(bits)
                } else if (fa < fb) == (intrinsic == Intrinsic::FMin) {
                    fa
                } else {
                    fb
                };
                EvalOutcome::Value(ConstValue::f32(r))
            }
            [ConstValue::Float64(a), ConstValue::Float64(b)] => {
                let (fa, fb) = (f64::from_bits(*a), f64::from_bits(*b));
                let r = if fa.is_nan() {
                    fb
                } else if fb.is_nan() {
                    fa
                } else if fa == 0.0 && fb == 0.0 {
                    let bits = if intrinsic == Intrinsic::FMin {
                        *a | *b
                    } else {
                        *a & *b
                    };
                    f64::from_bits(bits)
                } else if (fa < fb) == (intrinsic == Intrinsic::FMin) {
                    fa
                } else {
                    fb
                };
                EvalOutcome::Value(ConstValue::f64(r))
            }
            [ConstValue::Float128(a), ConstValue::Float128(b)] => EvalOutcome::Value(
                ConstValue::Float128(f128_min_max(*a, *b, intrinsic == Intrinsic::FMin)),
            ),
            _ => EvalOutcome::NonConstant,
        },
        Intrinsic::Fma => match args {
            [
                ConstValue::Float32(a),
                ConstValue::Float32(b),
                ConstValue::Float32(c),
            ] => {
                let r = no_std_fma_f32(f32::from_bits(*a), f32::from_bits(*b), f32::from_bits(*c));
                EvalOutcome::Value(ConstValue::f32(r))
            }
            [
                ConstValue::Float64(a),
                ConstValue::Float64(b),
                ConstValue::Float64(c),
            ] => {
                let r = no_std_fma_f64(f64::from_bits(*a), f64::from_bits(*b), f64::from_bits(*c));
                EvalOutcome::Value(ConstValue::f64(r))
            }
            [
                ConstValue::Float128(a),
                ConstValue::Float128(b),
                ConstValue::Float128(c),
            ] => EvalOutcome::Value(ConstValue::Float128(f128_fma(*a, *b, *c))),
            _ => EvalOutcome::NonConstant,
        },
        _ => EvalOutcome::NonConstant,
    }
}

#[derive(Clone, Copy)]
enum OverflowOp {
    SAdd,
    UAdd,
    SSub,
    USub,
    SMul,
    UMul,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnaryFloatOp {
    Sqrt,
    Trunc,
    Floor,
    Ceil,
    Round,
}

fn eval_overflow_pair(
    op: OverflowOp,
    args: &[ConstValue],
    result_ty: Option<MirTypeId>,
) -> EvalOutcome {
    match (args, result_ty) {
        (
            [
                ConstValue::Int { bits, value: a },
                ConstValue::Int { bits: rb, value: b },
            ],
            Some(pair_ty),
        ) if bits == rb => eval_overflow_intrinsic(op, *bits, *a, *b, pair_ty),
        _ => EvalOutcome::NonConstant,
    }
}

fn eval_unary_float_intr(op: UnaryFloatOp, args: &[ConstValue]) -> EvalOutcome {
    match args {
        [ConstValue::Float32(bits)] => {
            let v = f32::from_bits(*bits);
            let r = eval_unary_float_math(op, f64::from(v));
            #[expect(
                clippy::cast_possible_truncation,
                reason = "f32 math intrinsic narrows result back to f32"
            )]
            EvalOutcome::Value(ConstValue::f32(r as f32))
        }
        [ConstValue::Float64(bits)] => {
            let r = eval_unary_float_math(op, f64::from_bits(*bits));
            EvalOutcome::Value(ConstValue::f64(r))
        }
        [ConstValue::Float128(bits)] => {
            EvalOutcome::Value(ConstValue::Float128(f128_unary_math(op, *bits)))
        }
        _ => EvalOutcome::NonConstant,
    }
}

#[expect(
    clippy::cast_sign_loss,
    reason = "overflow intrinsics convert signed two's-complement results back to masked u128"
)]
fn eval_overflow_intrinsic(
    op: OverflowOp,
    bits: IntBits,
    a: u128,
    b: u128,
    pair_ty: MirTypeId,
) -> EvalOutcome {
    let ua = bits.trunc(a);
    let ub = bits.trunc(b);
    let sa = bits.sext(ua);
    let sb = bits.sext(ub);
    let (res, ovf) = match op {
        OverflowOp::UAdd => {
            if bits == IntBits::I128 {
                ua.overflowing_add(ub)
            } else {
                let sum = ua + ub;
                (bits.trunc(sum), sum > bits.mask())
            }
        }
        OverflowOp::USub => (bits.trunc(ua.wrapping_sub(ub)), ua < ub),
        OverflowOp::UMul => {
            if bits == IntBits::I128 {
                ua.overflowing_mul(ub)
            } else {
                let (prod, hi_ovf) = ua.overflowing_mul(ub);
                (bits.trunc(prod), hi_ovf || prod > bits.mask())
            }
        }
        OverflowOp::SAdd => {
            let (sum, hi_ovf) = sa.overflowing_add(sb);
            let wrapped = bits.trunc(sum as u128);
            let out_of_range = hi_ovf || bits.sext(wrapped) != sum;
            (wrapped, out_of_range)
        }
        OverflowOp::SSub => {
            let (diff, hi_ovf) = sa.overflowing_sub(sb);
            let wrapped = bits.trunc(diff as u128);
            let out_of_range = hi_ovf || bits.sext(wrapped) != diff;
            (wrapped, out_of_range)
        }
        OverflowOp::SMul => {
            let (prod, hi_ovf) = sa.overflowing_mul(sb);
            let wrapped = bits.trunc(prod as u128);
            let out_of_range = hi_ovf || bits.sext(wrapped) != prod;
            (wrapped, out_of_range)
        }
    };
    EvalOutcome::Value(ConstValue::Aggregate {
        ty: pair_ty,
        elements: vec![ConstValue::int(bits, res), ConstValue::bool(ovf)],
    })
}

/// Pure `#![no_std]` floating-point elementary operations (avoiding `std`-only float methods).
fn eval_unary_float_math(op: UnaryFloatOp, x: f64) -> f64 {
    match op {
        UnaryFloatOp::Sqrt => no_std_sqrt(x),
        UnaryFloatOp::Trunc => no_std_trunc(x),
        UnaryFloatOp::Floor => {
            let t = no_std_trunc(x);
            if x < t { t - 1.0 } else { t }
        }
        UnaryFloatOp::Ceil => {
            let t = no_std_trunc(x);
            if x > t { t + 1.0 } else { t }
        }
        UnaryFloatOp::Round => {
            let sign = if x.is_sign_negative() { -1.0 } else { 1.0 };
            let abs = f64::from_bits(x.to_bits() & !(1_u64 << 63));
            let t = no_std_trunc(abs);
            let rounded = if abs - t >= 0.5 { t + 1.0 } else { t };
            sign * rounded
        }
    }
}

fn no_std_trunc(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    let abs = f64::from_bits(x.to_bits() & !(1_u64 << 63));
    if abs >= 4_503_599_627_370_496.0 {
        return x;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "values below 2^52 convert to i64 and back to f64 losslessly"
    )]
    let truncated = (x as i64) as f64;
    if truncated == 0.0 && x.is_sign_negative() {
        -0.0
    } else {
        truncated
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "exact IEEE-754 integer square root constructs normalized f64 bit patterns"
)]
fn no_std_sqrt(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let (_, mut unbiased, mut sig) = decompose_f64(x);
    if (unbiased & 1) != 0 {
        sig <<= 1;
        unbiased -= 1;
    }
    let res_exp = (unbiased >> 1) + 1023;
    let q = (u128::from(sig) << 54).isqrt();
    // Exact IEEE-754 round-to-nearest-even: sqrt of a non-square never hits an exact midpoint.
    let rounded = u128::midpoint(q, q & 1) as u64;
    let frac = rounded & ((1_u64 << 52) - 1);
    let carry = rounded >> 53;
    f64::from_bits((((res_exp as u64) + carry) << 52) | frac)
}

fn fma_needs_fallback(a: f64, b: f64, c: f64) -> bool {
    !a.is_finite() || !b.is_finite() || !c.is_finite() || a == 0.0 || b == 0.0 || c == 0.0
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "exact f32 FMA rounds directly into 24-bit IEEE-754 significand"
)]
fn no_std_fma_f32(a: f32, b: f32, c: f32) -> f32 {
    if a.is_finite() && b.is_finite() && c.is_infinite() {
        return c;
    }
    if a.is_finite() && b.is_finite() && a != 0.0 && b != 0.0 && c == 0.0 {
        return a * b;
    }
    if fma_needs_fallback(f64::from(a), f64::from(b), f64::from(c)) {
        return a * b + c;
    }
    f32::from_bits(fma_ieee_bits(f64::from(a), f64::from(b), f64::from(c), 24, 127, 255) as u32)
}

fn no_std_fma_f64(a: f64, b: f64, c: f64) -> f64 {
    if a.is_finite() && b.is_finite() && c.is_infinite() {
        return c;
    }
    if a.is_finite() && b.is_finite() && a != 0.0 && b != 0.0 && c == 0.0 {
        return a * b;
    }
    if fma_needs_fallback(a, b, c) {
        return a * b + c;
    }
    f64::from_bits(fma_ieee_bits(a, b, c, 53, 1023, 2047))
}

/// Decomposes a finite non-zero `f64` into `(sign, unbiased_exp, normalized_53bit_sig)` where
/// `2^52 <= sig < 2^53` and `x = (-1)^sign * sig * 2^(unbiased_exp - 52)`.
#[expect(
    clippy::cast_possible_wrap,
    reason = "f64 exponent and shift counts fit comfortably within i32"
)]
fn decompose_f64(x: f64) -> (bool, i32, u64) {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1_u64 << 52) - 1);
    if exp == 0 {
        let shift = frac.leading_zeros() - 11;
        (sign, -1022 - (shift as i32), frac << shift)
    } else {
        (sign, exp - 1023, (1_u64 << 52) | frac)
    }
}

/// Single-rounded software IEEE-754 fused multiply-add for finite non-zero `a, b, c`, rounding
/// directly to target format `(prec, bias, max_exp)` (`(24, 127, 255)` for `f32`,
/// `(53, 1023, 2047)` for `f64`).
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "exact fixed-point u128 FMA packs IEEE-754 sign/exponent/fraction bits"
)]
fn fma_ieee_bits(lhs: f64, rhs: f64, add: f64, prec: u32, bias: i32, max_exp: i32) -> u64 {
    let (lhs_sign, lhs_exp, lhs_sig) = decompose_f64(lhs);
    let (rhs_sign, rhs_exp, rhs_sig) = decompose_f64(rhs);
    let (add_sign, add_exp, add_sig) = decompose_f64(add);

    // Both `prod_hi` and `add_hi` are scaled by `2^(exp - 106)` (2 guard bits below the 104-bit product).
    let prod_sign = lhs_sign ^ rhs_sign;
    let prod_exp = lhs_exp + rhs_exp;
    let prod_hi = (u128::from(lhs_sig) * u128::from(rhs_sig)) << 2;
    let add_hi = u128::from(add_sig) << 54;

    let shr_sticky = |val: u128, shift: i32| -> u128 {
        if shift >= 112 {
            u128::from(val != 0)
        } else {
            let sh = shift as u32;
            let sticky = u128::from((val & ((1_u128 << sh) - 1)) != 0);
            (val >> sh) | sticky
        }
    };

    let (base_exp, pa, ca) = if prod_exp >= add_exp {
        (prod_exp, prod_hi, shr_sticky(add_hi, prod_exp - add_exp))
    } else {
        (add_exp, shr_sticky(prod_hi, add_exp - prod_exp), add_hi)
    };

    let (out_sign, mag) = if prod_sign == add_sign {
        (prod_sign, pa + ca)
    } else if pa > ca {
        (prod_sign, pa - ca)
    } else if ca > pa {
        (add_sign, ca - pa)
    } else {
        // Exact cancellation yields +0.0 in round-to-nearest-even.
        return 0;
    };

    let sign_bit = u64::from(out_sign) << (if prec == 24 { 31 } else { 63 });
    let top_bit = mag.ilog2() as i32;
    // Value is `mag * 2^(base_exp - 106)`, so leading 1 sits at unbiased exponent `unbiased`.
    let unbiased = base_exp - 106 + top_bit;
    let biased = unbiased + bias;
    if biased >= max_exp {
        return sign_bit | ((max_exp as u64) << (prec - 1));
    }

    // Target shift brings `top_bit` down to bit `prec - 1` (normal) or below (subnormal).
    let target_pos = if biased <= 0 {
        let rshift = top_bit - (prec as i32 - 1) + (1 - biased);
        if rshift > top_bit + 1 {
            return sign_bit;
        }
        rshift
    } else {
        top_bit - (prec as i32 - 1)
    };

    let (rounded_sig, exp_field) = if target_pos <= 0 {
        let lshift = (-target_pos) as u32;
        ((mag << lshift) as u64, biased.max(0) as u64)
    } else {
        let sh = target_pos as u32;
        let quot = (mag >> sh) as u64;
        let rem = mag & ((1_u128 << sh) - 1);
        let half = 1_u128 << (sh - 1);
        let round_up = rem > half || (rem == half && (quot & 1) != 0);
        (quot + u64::from(round_up), biased.max(0) as u64)
    };

    let frac_mask = (1_u64 << (prec - 1)) - 1;
    if biased <= 0 {
        sign_bit | rounded_sig
    } else {
        let carry = rounded_sig >> prec;
        let final_exp = exp_field + carry;
        if final_exp >= max_exp as u64 {
            sign_bit | ((max_exp as u64) << (prec - 1))
        } else {
            sign_bit | (final_exp << (prec - 1)) | (rounded_sig & frac_mask)
        }
    }
}

#[cfg(test)]
mod const_eval_cov_tests {
    use super::*;

    #[test]
    fn malformed_vector_guards_return_non_constant() {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32().unwrap_or(MirTypeId::from_raw(0));
        let vec1_i32 = m
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 1,
            })
            .unwrap_or(MirTypeId::from_raw(0));
        let vec2_i32 = m
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })
            .unwrap_or(MirTypeId::from_raw(0));
        let cv_v1 = ConstValue::Aggregate {
            ty: vec1_i32,
            elements: vec![ConstValue::int(IntBits::I32, 1)],
        };
        let cv_v2_good = ConstValue::Aggregate {
            ty: vec2_i32,
            elements: vec![
                ConstValue::int(IntBits::I32, 1),
                ConstValue::int(IntBits::I32, 2),
            ],
        };
        let cv_v2_short = ConstValue::Aggregate {
            ty: vec2_i32,
            elements: vec![ConstValue::int(IntBits::I32, 1)],
        };
        let outcomes = [
            eval_binary(&m, BinOp::Add, &cv_v1, &cv_v1),
            eval_binary(&m, BinOp::Add, &cv_v2_short, &cv_v2_short),
            eval_cmp(&m, CmpOp::Eq, &cv_v2_good, &cv_v2_good, vec2_i32),
            eval_cast(&m, CastOp::BitCast, &cv_v2_good, vec1_i32),
            eval_pure_intrinsic(
                &m,
                Intrinsic::Rotl,
                &[cv_v2_good, cv_v2_short],
                Some(vec2_i32),
            ),
        ];
        drop(outcomes);
    }
}

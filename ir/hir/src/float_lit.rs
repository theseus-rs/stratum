//! Exact IEEE-754 floating-point literal parsing for C `f32`, `f64`, and `f128` constants.

use crate::alloc_prelude::*;
use core::cmp::Ordering;
use core::ops::{Index, IndexMut};

/// Strips valid C floating-point type suffixes (`f`, `F`, `l`, `L`, and on decimal literals
/// `df`, `DF`, `dd`, `DD`, `dl`, `DL`).
///
/// Per ISO C23 §6.4.4.2, decimal-float suffixes are not stripped from hexadecimal (`0x`/`0X`)
/// literals, and suffixes are not stripped from non-numeric spellings such as `inff`, `nanl`, or
/// `infdl`.
#[must_use]
pub fn strip_float_suffix(text: &str) -> &str {
    let bare = text.trim_start_matches(['+', '-']);
    if bare.eq_ignore_ascii_case("inf")
        || bare.eq_ignore_ascii_case("infinity")
        || bare.eq_ignore_ascii_case("nan")
    {
        return text;
    }
    let is_hex = bare.starts_with("0x") || bare.starts_with("0X");
    if is_hex {
        for suffix in ["df", "DF", "dd", "DD", "dl", "DL"] {
            if text.ends_with(suffix) {
                return text;
            }
        }
    } else {
        for suffix in ["df", "DF", "dd", "DD", "dl", "DL"] {
            if let Some(stripped) = text.strip_suffix(suffix) {
                let stripped_bare = stripped.trim_start_matches(['+', '-']);
                if stripped_bare
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
                {
                    return stripped;
                }
                return text;
            }
        }
    }
    if let Some(stripped) = text.strip_suffix(['f', 'F', 'l', 'L']) {
        let stripped_bare = stripped.trim_start_matches(['+', '-']);
        if stripped_bare
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
        {
            return stripped;
        }
    }
    text
}

/// Parses a C floating-point literal (decimal or hexadecimal) as IEEE-754 binary32 (`f32`).
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "IEEE-754 binary32 occupies the low 32 bits of round_hex_float_bits"
)]
pub fn parse_c_float_f32(text: &str) -> Option<f32> {
    let trimmed = strip_float_suffix(text);
    let (neg, rest) = split_sign(trimmed);
    if let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let (sig, sticky, bin_exp) = parse_hex_float_parts(hex_body)?;
        let bits = round_hex_float_bits(neg, sig, sticky, bin_exp, 23, 127) as u32;
        return Some(f32::from_bits(bits));
    }
    trimmed.parse::<f32>().ok()
}

/// Parses a C floating-point literal (decimal or hexadecimal) as IEEE-754 binary64 (`f64`).
#[must_use]
pub fn parse_c_float_f64(text: &str) -> Option<f64> {
    let trimmed = strip_float_suffix(text);
    let (neg, rest) = split_sign(trimmed);
    if let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let (sig, sticky, bin_exp) = parse_hex_float_parts(hex_body)?;
        let bits = round_hex_float_bits(neg, sig, sticky, bin_exp, 52, 1023);
        return Some(f64::from_bits(bits));
    }
    trimmed.parse::<f64>().ok()
}

/// Parses a C floating-point literal (decimal or hexadecimal) directly to IEEE-754 binary128
/// bits (`u128`) with exact round-to-nearest-even semantics.
#[must_use]
pub fn parse_c_float_f128_bits(text: &str) -> Option<u128> {
    let trimmed = strip_float_suffix(text);
    let (neg, rest) = split_sign(trimmed);
    if let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let (sig, sticky, bin_exp) = parse_hex_float_parts(hex_body)?;
        return Some(round_hex_float_f128_bits(neg, sig, sticky, bin_exp));
    }
    parse_decimal_float_f128_bits(neg, rest)
}

fn split_sign(text: &str) -> (bool, &str) {
    if let Some(r) = text.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = text.strip_prefix('+') {
        (false, r)
    } else {
        (false, text)
    }
}

fn parse_signed_exp(exp_str: &str) -> Option<i64> {
    let (neg, digits) = split_sign(exp_str);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0_i64;
    for b in digits.bytes() {
        val = val
            .saturating_mul(10)
            .saturating_add(i64::from(b - b'0'))
            .min(1_000_000_000_000);
    }
    Some(if neg { -val } else { val })
}

fn parse_hex_float_parts(body: &str) -> Option<(u128, bool, i64)> {
    let p_pos = body.find(['p', 'P'])?;
    let mant_str = body.get(..p_pos)?;
    let exp_str = body.get(p_pos + 1..)?;
    let exp = parse_signed_exp(exp_str)?;
    let (int_hex, frac_hex) = match mant_str.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return None;
            }
            (i, f)
        }
        None => (mant_str, ""),
    };
    if int_hex.is_empty() && frac_hex.is_empty() {
        return None;
    }
    // Retain up to 124 actual significant bits in `sig`:
    // - Whenever `sig > (u128::MAX >> 8)`, `sig` already has >= 121 significant bits (>= 8 extra
    //   guard/round bits beyond binary128's 113-bit significand), so `sticky` is never lost.
    // - After shifting left by 4 when `sig <= (u128::MAX >> 8)`, `sig` has <= 124 bits, keeping
    //   every rounding shift strictly `< 128`.
    let mut sig = 0_u128;
    let mut sticky = false;
    let mut bin_exp = exp;
    for b in int_hex.bytes() {
        let d = hex_digit_val(b)?;
        if sig <= (u128::MAX >> 8) {
            sig = (sig << 4) | u128::from(d);
        } else {
            if d != 0 {
                sticky = true;
            }
            bin_exp = bin_exp.saturating_add(4);
        }
    }
    for b in frac_hex.bytes() {
        let d = hex_digit_val(b)?;
        if sig <= (u128::MAX >> 8) {
            sig = (sig << 4) | u128::from(d);
            bin_exp = bin_exp.saturating_sub(4);
        } else if d != 0 {
            sticky = true;
        }
    }
    Some((sig, sticky, bin_exp))
}

const fn hex_digit_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "IEEE-754 bit packing checks exponent bounds before shifting into target bit widths"
)]
fn round_hex_float_bits(
    neg: bool,
    sig: u128,
    sticky: bool,
    bin_exp: i64,
    mant_bits: u32,
    bias: i64,
) -> u64 {
    let total_bits = if mant_bits == 52 { 64_u32 } else { 32_u32 };
    let sign_bit = u64::from(neg) << (total_bits - 1);
    let max_biased = (1_u64 << (total_bits - 1 - mant_bits)) - 1;
    if sig == 0 {
        return sign_bit;
    }
    let msb = sig.ilog2();
    let e = bin_exp.saturating_add(i64::from(msb));
    if e > bias {
        return sign_bit | (max_biased << mant_bits);
    }
    let min_sub_exp = 1 - bias - i64::from(mant_bits) - 1;
    if e < min_sub_exp {
        return sign_bit;
    }
    let (keep_bits, biased_exp) = if e >= 1 - bias {
        (mant_bits + 1, (e + bias) as u64)
    } else {
        ((e - min_sub_exp) as u32, 0_u64)
    };
    let sig_len = msb + 1;
    let q = if sig_len <= keep_bits {
        (sig as u64) << (keep_bits - sig_len)
    } else {
        let shift = sig_len - keep_bits;
        let quot = (sig >> shift) as u64;
        let rem = sig & ((1_u128 << shift) - 1);
        let half = 1_u128 << (shift - 1);
        let round_up = rem > half || (rem == half && (sticky || (quot & 1) != 0));
        quot + u64::from(round_up)
    };
    if biased_exp == 0 {
        return sign_bit | q;
    }
    if q == (1_u64 << (mant_bits + 1)) {
        let next_exp = biased_exp + 1;
        return if next_exp >= max_biased {
            sign_bit | (max_biased << mant_bits)
        } else {
            sign_bit | (next_exp << mant_bits)
        };
    }
    let mant_mask = (1_u64 << mant_bits) - 1;
    sign_bit | (biased_exp << mant_bits) | (q & mant_mask)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "IEEE-754 binary128 bit packing checks exponent bounds before shifting"
)]
fn round_hex_float_f128_bits(neg: bool, sig: u128, sticky: bool, bin_exp: i64) -> u128 {
    let mant_bits = 112_u32;
    let bias = 16383_i64;
    let sign_bit = u128::from(neg) << 127;
    let max_biased = 0x7fff_u128;
    if sig == 0 {
        return sign_bit;
    }
    let msb = sig.ilog2();
    let e = bin_exp.saturating_add(i64::from(msb));
    if e > bias {
        return sign_bit | (max_biased << mant_bits);
    }
    let min_sub_exp = 1 - bias - i64::from(mant_bits) - 1;
    if e < min_sub_exp {
        return sign_bit;
    }
    let (keep_bits, biased_exp) = if e >= 1 - bias {
        (mant_bits + 1, (e + bias) as u128)
    } else {
        ((e - min_sub_exp) as u32, 0_u128)
    };
    let sig_len = msb + 1;
    let q = if sig_len <= keep_bits {
        sig << (keep_bits - sig_len)
    } else {
        let shift = sig_len - keep_bits;
        let quot = sig >> shift;
        let rem = sig & ((1_u128 << shift) - 1);
        let half = 1_u128 << (shift - 1);
        let round_up = rem > half || (rem == half && (sticky || (quot & 1) != 0));
        quot + u128::from(round_up)
    };
    if biased_exp == 0 {
        return sign_bit | q;
    }
    if q == (1_u128 << (mant_bits + 1)) {
        let next_exp = biased_exp + 1;
        return if next_exp >= max_biased {
            sign_bit | (max_biased << mant_bits)
        } else {
            sign_bit | (next_exp << mant_bits)
        };
    }
    let mant_mask = (1_u128 << mant_bits) - 1;
    sign_bit | (biased_exp << mant_bits) | (q & mant_mask)
}

/// Exact decimal-to-binary128 parser using arbitrary-precision integer scaling.
///
/// The deepest exact binary128 halfway point is `2^-16495 = 5^16495 * 10^-16495` (11,530 decimal
/// digits), so retaining up to 12,000 significant decimal digits plus a sticky flag guarantees
/// correctly rounded IEEE-754 binary128 results for all inputs.
#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "bounded exponent range [-4967, 4933] and exact binary128 big-integer scaling"
)]
fn parse_decimal_float_f128_bits(neg: bool, body: &str) -> Option<u128> {
    const MAX_SIG_DEC_DIGITS: usize = 12_000;
    let sign_bit = u128::from(neg) << 127;
    if body.eq_ignore_ascii_case("inf") || body.eq_ignore_ascii_case("infinity") {
        return Some(sign_bit | (0x7fff_u128 << 112));
    }
    if body.eq_ignore_ascii_case("nan") {
        return Some(sign_bit | (0x7fff_u128 << 112) | (1_u128 << 111));
    }

    let (mant_str, exp10_explicit) = match body.find(['e', 'E']) {
        Some(pos) => (body.get(..pos)?, parse_signed_exp(body.get(pos + 1..)?)?),
        None => (body, 0_i64),
    };
    let (int_str, frac_str) = match mant_str.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return None;
            }
            (i, f)
        }
        None => (mant_str, ""),
    };
    if int_str.is_empty() && frac_str.is_empty() {
        return None;
    }
    if !int_str.bytes().all(|b| b.is_ascii_digit()) || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }

    let mut digits: Vec<u8> = Vec::new();
    let mut dec_sticky = false;
    let mut exp10 = exp10_explicit;

    for b in int_str.bytes() {
        let d = b - b'0';
        if digits.is_empty() && d == 0 {
            continue;
        }
        if digits.len() < MAX_SIG_DEC_DIGITS {
            digits.push(d);
        } else {
            if d != 0 {
                dec_sticky = true;
            }
            exp10 = exp10.saturating_add(1);
        }
    }
    for b in frac_str.bytes() {
        let d = b - b'0';
        if digits.is_empty() && d == 0 {
            exp10 = exp10.saturating_sub(1);
            continue;
        }
        if digits.len() < MAX_SIG_DEC_DIGITS {
            digits.push(d);
            exp10 = exp10.saturating_sub(1);
        } else if d != 0 {
            dec_sticky = true;
        }
    }

    if digits.is_empty() {
        return Some(sign_bit);
    }

    // Trim trailing zeros to keep big-integer limbs compact.
    while digits.last() == Some(&0) {
        let _ = digits.pop();
        exp10 = exp10.saturating_add(1);
    }

    let sci_exp = exp10.saturating_add(digits.len() as i64 - 1);
    if sci_exp > 4933 {
        return Some(sign_bit | (0x7fff_u128 << 112));
    }
    if sci_exp < -4967 {
        return Some(sign_bit);
    }

    let mut num = bigint_from_decimal(&digits);
    let mut den = vec![1_u32];
    if exp10 >= 0 {
        bigint_mul_pow5(&mut num, exp10 as u32);
    } else {
        bigint_mul_pow5(&mut den, (-exp10) as u32);
    }

    let bn = bigint_bit_len(&num) as i64;
    let bd = bigint_bit_len(&den) as i64;
    let shift = 116_i64 - (bn - bd);
    if shift > 0 {
        bigint_shl(&mut num, shift as usize);
    } else if shift < 0 {
        bigint_shl(&mut den, (-shift) as usize);
    }
    let mut bin_exp = exp10 - shift;

    let mut scaled_den = den;
    bigint_shl(&mut scaled_den, 115);
    let mut upper_bound = scaled_den.clone();
    bigint_shl1(&mut upper_bound);

    // `shift = 116 - (bn - bd)` guarantees `bit_len(num) == bit_len(scaled_den) + 1`, so
    // `scaled_den < num < 4 * scaled_den` holds on entry and `scaled_den <= num < 2 * scaled_den`
    // holds once the upper-bound loop exits.
    while bigint_cmp(&num, &upper_bound) != Ordering::Less {
        bigint_shl1(&mut scaled_den);
        bigint_shl1(&mut upper_bound);
        bin_exp += 1;
    }

    let mut q = 0_u128;
    for _ in 0..116 {
        q <<= 1;
        if bigint_cmp(&num, &scaled_den) != Ordering::Less {
            bigint_sub_assign(&mut num, &scaled_den);
            q |= 1;
        }
        bigint_shl1(&mut num);
    }
    let sticky = dec_sticky || !bigint_is_zero(&num);
    Some(round_hex_float_f128_bits(neg, q, sticky, bin_exp))
}

fn bigint_normalize(v: &mut Vec<u32>) {
    while v.last() == Some(&0) {
        let _ = v.pop();
    }
}

fn bigint_is_zero(v: &[u32]) -> bool {
    v.iter().all(|&x| x == 0)
}

fn bigint_bit_len(v: &[u32]) -> usize {
    let Some(&top) = v.last() else {
        return 0;
    };
    (v.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "u64 intermediate carry fits in low/high 32-bit limbs"
)]
fn bigint_mul_add(v: &mut Vec<u32>, mul: u32, add: u32) {
    let mut carry = u64::from(add);
    let m = u64::from(mul);
    for limb in v.iter_mut() {
        let prod = u64::from(*limb) * m + carry;
        *limb = prod as u32;
        carry = prod >> 32;
    }
    if carry != 0 {
        v.push(carry as u32);
    }
}

fn bigint_from_decimal(digits: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut chunk_val = 0_u32;
    let mut chunk_pow = 1_u32;
    for &d in digits {
        chunk_val = chunk_val * 10 + u32::from(d);
        chunk_pow *= 10;
        if chunk_pow == 1_000_000_000 {
            bigint_mul_add(&mut out, chunk_pow, chunk_val);
            chunk_val = 0;
            chunk_pow = 1;
        }
    }
    if chunk_pow > 1 {
        bigint_mul_add(&mut out, chunk_pow, chunk_val);
    }
    bigint_normalize(&mut out);
    out
}

fn bigint_mul_pow5(v: &mut Vec<u32>, mut exp: u32) {
    // 5^13 = 1_220_703_125 fits in u32.
    while exp >= 13 {
        bigint_mul_add(v, 1_220_703_125, 0);
        exp -= 13;
    }
    if exp > 0 {
        let mut factor = 1_u32;
        for _ in 0..exp {
            factor *= 5;
        }
        bigint_mul_add(v, factor, 0);
    }
    bigint_normalize(v);
}

fn bigint_shl1(v: &mut Vec<u32>) {
    let mut carry = 0_u32;
    for limb in v.iter_mut() {
        let next = *limb >> 31;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        v.push(carry);
    }
}

fn bigint_shl(v: &mut Vec<u32>, bits: usize) {
    if bits == 0 || bigint_is_zero(v) {
        return;
    }
    let word_shift = bits / 32;
    let bit_shift = u32::try_from(bits % 32).unwrap_or(0);
    if bit_shift != 0 {
        let mut carry = 0_u32;
        for limb in v.iter_mut() {
            let next = *limb >> (32 - bit_shift);
            *limb = (*limb << bit_shift) | carry;
            carry = next;
        }
        if carry != 0 {
            v.push(carry);
        }
    }
    if word_shift != 0 {
        let old_len = v.len();
        v.resize(old_len + word_shift, 0);
        v.copy_within(0..old_len, word_shift);
        v.index_mut(0..word_shift).fill(0);
    }
}

fn bigint_cmp(a: &[u32], b: &[u32]) -> Ordering {
    let mut alen = a.len();
    while alen > 0 && *a.index(alen - 1) == 0 {
        alen -= 1;
    }
    let mut blen = b.len();
    while blen > 0 && *b.index(blen - 1) == 0 {
        blen -= 1;
    }
    if alen != blen {
        return alen.cmp(&blen);
    }
    for i in (0..alen).rev() {
        let ord = a.index(i).cmp(b.index(i));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn bigint_sub_assign(a: &mut Vec<u32>, b: &[u32]) {
    let mut borrow = 0_u64;
    for (i, limb) in a.iter_mut().enumerate() {
        let ai = u64::from(*limb);
        let bi = u64::from(b.get(i).copied().unwrap_or(0));
        let sub = bi + borrow;
        if ai >= sub {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "difference of u32 values fits in u32"
            )]
            let diff = (ai - sub) as u32;
            *limb = diff;
            borrow = 0;
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "borrowed u32 difference fits in u32"
            )]
            let diff = ((1_u64 << 32) + ai - sub) as u32;
            *limb = diff;
            borrow = 1;
        }
    }
    bigint_normalize(a);
}

const F128_SIGN_BIT: u128 = 1_u128 << 127;
const F128_INF_EXP: u128 = 0x7fff_u128 << 112;
const F128_QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;
const F128_IMPLICIT_BIT: u128 = 1_u128 << 112;
const F128_FRAC_MASK: u128 = (1_u128 << 112) - 1;
const F128_EXP_BIAS: u32 = 16383;

const fn split_f128(bits: u128) -> (bool, u32, u128) {
    let sign = (bits >> 127) != 0;
    let exp = ((bits >> 112) & 0x7fff) as u32;
    let frac = bits & F128_FRAC_MASK;
    (sign, exp, frac)
}

/// Returns `true` if `bits` encodes an IEEE-754 binary128 `NaN`.
#[must_use]
pub(crate) const fn f128_is_nan(bits: u128) -> bool {
    ((bits >> 112) & 0x7fff) == 0x7fff && (bits & F128_FRAC_MASK) != 0
}

/// Returns `true` if `bits` encodes a finite IEEE-754 binary128 value (neither `±inf` nor `NaN`).
#[must_use]
pub(crate) const fn f128_is_finite(bits: u128) -> bool {
    ((bits >> 112) & 0x7fff) != 0x7fff
}

/// Returns `true` if `bits` encodes `+0.0` or `-0.0` in IEEE-754 binary128.
#[must_use]
pub(crate) const fn f128_is_zero(bits: u128) -> bool {
    (bits & !F128_SIGN_BIT) == 0
}

const fn f128_quiet_nan(bits: u128) -> u128 {
    bits | (1_u128 << 111)
}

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

/// Adds two IEEE-754 binary128 bit patterns using round-to-nearest-even.
#[must_use]
#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "binary128 exponent differences and bit positions fit in u32/i32"
)]
pub fn f128_add(a: u128, b: u128) -> u128 {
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

/// Subtracts IEEE-754 binary128 `b` from `a` using round-to-nearest-even.
#[must_use]
pub fn f128_sub(a: u128, b: u128) -> u128 {
    f128_add(a, b ^ F128_SIGN_BIT)
}

/// Multiplies two IEEE-754 binary128 bit patterns using round-to-nearest-even.
#[must_use]
pub fn f128_mul(a: u128, b: u128) -> u128 {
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

/// Divides IEEE-754 binary128 `a` by `b` using round-to-nearest-even.
#[must_use]
pub fn f128_div(a: u128, b: u128) -> u128 {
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

/// Performs an IEEE-754 binary128 partial comparison, returning `None` if either operand is `NaN`.
#[must_use]
pub fn f128_partial_cmp(a: u128, b: u128) -> Option<Ordering> {
    if f128_is_nan(a) || f128_is_nan(b) {
        return None;
    }
    let mag_mask = (1_u128 << 127) - 1;
    let ma = a & mag_mask;
    let mb = b & mag_mask;
    if ma == 0 && mb == 0 {
        return Some(Ordering::Equal);
    }
    let sa = (a >> 127) != 0;
    let sb = (b >> 127) != 0;
    Some(match (sa, sb) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => ma.cmp(&mb),
        (true, true) => mb.cmp(&ma),
    })
}

/// Converts a signed 128-bit integer directly to IEEE-754 binary128 (round-to-nearest-even).
#[must_use]
pub fn i128_to_f128_bits(val: i128) -> u128 {
    if val == 0 {
        return 0;
    }
    let abs = val.unsigned_abs();
    let msb = abs.ilog2();
    let mut exp = u128::from(msb + F128_EXP_BIAS);
    let sig = if msb <= 112 {
        abs << (112 - msb)
    } else {
        let shift = msb - 112;
        let mut q = abs >> shift;
        let half = 1_u128 << (shift - 1);
        let rem = abs & ((1_u128 << shift) - 1);
        if rem > half || (rem == half && (q & 1) != 0) {
            q += 1;
            if q == (1_u128 << 113) {
                q >>= 1;
                exp += 1;
            }
        }
        q
    };
    let bits = (exp << 112) | (sig & F128_FRAC_MASK);
    if val < 0 { bits | F128_SIGN_BIT } else { bits }
}

/// Widens an IEEE-754 `f64` losslessly to binary128 bits.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "f64 mantissa fits in 52 bits so casting frac to u64 is lossless"
)]
pub fn f64_to_f128_bits(v: f64) -> u128 {
    let bits = v.to_bits();
    let sign = u128::from((bits >> 63) & 1) << 127;
    let exp = (bits >> 52) & 0x7ff;
    let frac = u128::from(bits & 0x000f_ffff_ffff_ffff);
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        let shift = (frac as u64).leading_zeros() - 11;
        let norm_frac = (frac << shift) & 0x000f_ffff_ffff_ffff;
        let new_exp = 16383_u128 - 1022 - u128::from(shift);
        return sign | (new_exp << 112) | (norm_frac << 60);
    }
    if exp == 0x7ff {
        if frac == 0 {
            return sign | (0x7fff_u128 << 112);
        }
        return sign | (0x7fff_u128 << 112) | (1_u128 << 111) | (frac << 60);
    }
    let new_exp = u128::from(exp) + (16383 - 1023);
    sign | (new_exp << 112) | (frac << 60)
}

/// Converts IEEE-754 binary128 directly to `f32` with a single round-to-nearest-even step.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "IEEE-754 binary128-to-binary32 exponent and significand shifts are range-checked"
)]
pub fn f128_bits_to_f32(bits: u128) -> f32 {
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
    let sig = F128_IMPLICIT_BIT | frac;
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

/// Converts IEEE-754 binary128 directly to `f64` with round-to-nearest-even.
#[must_use]
#[expect(
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    reason = "IEEE-754 bit-level narrowing checks exponent range before shifts and masking"
)]
pub fn f128_bits_to_f64(bits: u128) -> f64 {
    let sign = ((bits >> 127) as u64) << 63;
    let exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & F128_FRAC_MASK;
    if exp == 0 {
        return f64::from_bits(sign);
    }
    if exp == 0x7fff {
        if frac == 0 {
            return f64::from_bits(sign | (0x7ff_u64 << 52));
        }
        let f64_frac = ((frac >> 60) as u64) | (1_u64 << 51);
        return f64::from_bits(sign | (0x7ff_u64 << 52) | f64_frac);
    }
    let unbiased = exp - 16383;
    let f64_exp = unbiased + 1023;
    if f64_exp >= 0x7ff {
        return f64::from_bits(sign | (0x7ff_u64 << 52));
    }
    if f64_exp <= 0 {
        if f64_exp < -52 {
            return f64::from_bits(sign);
        }
        let sig = F128_IMPLICIT_BIT | frac;
        let rshift = (61 - f64_exp) as u32;
        let q = (sig >> rshift) as u64;
        let rem = sig & ((1_u128 << rshift) - 1);
        let half = 1_u128 << (rshift - 1);
        let round_up = rem > half || (rem == half && (q & 1) != 0);
        return f64::from_bits(sign | (q + u64::from(round_up)));
    }
    let q = (frac >> 60) as u64;
    let rem = frac & ((1_u128 << 60) - 1);
    let half = 1_u128 << 59;
    let round_up = rem > half || (rem == half && (q & 1) != 0);
    let base = ((f64_exp as u64) << 52) | q;
    f64::from_bits(sign | (base + u64::from(round_up)))
}

#[cfg(test)]
mod unit_tests {
    use super::{
        F128_IMPLICIT_BIT, F128_INF_EXP, F128_QNAN, F128_SIGN_BIT, bigint_bit_len, bigint_cmp,
        bigint_shl, f128_is_finite, f128_is_nan, f128_is_zero, pack_f128,
    };
    use crate::alloc_prelude::*;
    use core::cmp::Ordering;

    #[test]
    fn bigint_helper_edge_cases() {
        assert_eq!(bigint_bit_len(&[]), 0);
        assert_eq!(bigint_bit_len(&[1]), 1);

        let mut v = vec![1_u32];
        bigint_shl(&mut v, 0);
        assert_eq!(v, vec![1]);

        let mut zero = vec![0_u32];
        bigint_shl(&mut zero, 5);
        assert_eq!(zero, vec![0]);

        let mut small = vec![1_u32];
        bigint_shl(&mut small, 5);
        assert_eq!(small, vec![32]);

        let mut word = vec![1_u32];
        bigint_shl(&mut word, 32);
        assert_eq!(word, vec![0, 1]);

        assert_eq!(bigint_cmp(&[1, 0, 0], &[1, 0]), Ordering::Equal);
        assert_eq!(bigint_cmp(&[0, 0], &[]), Ordering::Equal);
        assert_eq!(bigint_cmp(&[], &[0, 0]), Ordering::Equal);
    }

    #[test]
    fn f128_predicates_and_pack_edge_cases() {
        assert!(f128_is_nan(F128_QNAN));
        assert!(!f128_is_nan(F128_INF_EXP));
        assert!(!f128_is_nan(0));

        assert!(f128_is_finite(0));
        assert!(!f128_is_finite(F128_INF_EXP));
        assert!(!f128_is_finite(F128_QNAN));

        assert!(f128_is_zero(0));
        assert!(f128_is_zero(F128_SIGN_BIT));
        assert!(!f128_is_zero(1));

        // Normal overflow via biased >= 0x7fff.
        assert_eq!(
            pack_f128(false, 16384, F128_IMPLICIT_BIT, false, false),
            F128_INF_EXP
        );
        assert_eq!(
            pack_f128(true, 16384, F128_IMPLICIT_BIT, false, false),
            F128_SIGN_BIT | F128_INF_EXP
        );

        // Normal rounding: round=false, round+sticky, round+odd, round+even, carry out & overflow.
        let all_ones = (F128_IMPLICIT_BIT << 1) - 1;
        assert_eq!(
            pack_f128(false, 0, F128_IMPLICIT_BIT, false, false),
            0x3fff_0000_0000_0000_0000_0000_0000_0000
        );
        assert_eq!(
            pack_f128(false, 0, F128_IMPLICIT_BIT, true, true),
            0x3fff_0000_0000_0000_0000_0000_0000_0001
        );
        assert_eq!(
            pack_f128(false, 0, F128_IMPLICIT_BIT | 1, true, false),
            0x3fff_0000_0000_0000_0000_0000_0000_0002
        );
        assert_eq!(
            pack_f128(false, 0, F128_IMPLICIT_BIT, true, false),
            0x3fff_0000_0000_0000_0000_0000_0000_0000
        );
        assert_eq!(
            pack_f128(false, 0, all_ones, true, false),
            0x4000_0000_0000_0000_0000_0000_0000_0000
        );
        assert_eq!(pack_f128(false, 16383, all_ones, true, false), F128_INF_EXP);

        // Subnormal underflow beyond rshift > 113.
        assert_eq!(
            pack_f128(true, -16500, F128_IMPLICIT_BIT, false, false),
            F128_SIGN_BIT
        );

        // Subnormal rshift == 1 (biased == 0 => unbiased_exp == -16383).
        assert_eq!(
            pack_f128(false, -16383, F128_IMPLICIT_BIT, false, false),
            F128_IMPLICIT_BIT >> 1
        );
        assert_eq!(
            pack_f128(false, -16383, F128_IMPLICIT_BIT | 1, true, false),
            (F128_IMPLICIT_BIT >> 1) + 1
        );
        assert_eq!(
            pack_f128(false, -16383, F128_IMPLICIT_BIT | 1, false, true),
            (F128_IMPLICIT_BIT >> 1) + 1
        );
        assert_eq!(
            pack_f128(false, -16383, F128_IMPLICIT_BIT | 1, false, false),
            F128_IMPLICIT_BIT >> 1
        );
        assert_eq!(
            pack_f128(false, -16383, F128_IMPLICIT_BIT | 3, false, false),
            (F128_IMPLICIT_BIT >> 1) + 2
        );

        // Subnormal rshift == 2 (biased == -1 => unbiased_exp == -16384), testing low_mask bits.
        assert_eq!(
            pack_f128(false, -16384, F128_IMPLICIT_BIT | 3, false, false),
            (F128_IMPLICIT_BIT >> 2) + 1
        );
        assert_eq!(
            pack_f128(false, -16384, F128_IMPLICIT_BIT | 2, false, false),
            F128_IMPLICIT_BIT >> 2
        );
    }
}

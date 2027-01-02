//! Full Thumb-16 and Thumb-32 (T32) GAS instruction encoder.
#![expect(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::unnecessary_wraps,
    reason = "Thumb bitfield extraction masks values to exact architectural widths before narrowing to u16"
)]

use crate::encode::{
    as_gpr, as_list, branch_addend, branch_constant, eval_const, expect_one, expect_three,
    expect_two, expect_zero, parse_cond_code, symbol_ref,
};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{MemMode, RichOperand, ShiftAmount, ShiftKind, parse_rich};
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::vec;
use alloc::vec::Vec;

fn t16(hw: u16) -> Result<Encoded> {
    Ok(Encoded {
        bytes: hw.to_le_bytes().to_vec(),
        relocations: Vec::new(),
    })
}

fn t32(hw1: u16, hw2: u16) -> Result<Encoded> {
    let mut bytes = hw1.to_le_bytes().to_vec();
    bytes.extend_from_slice(&hw2.to_le_bytes());
    Ok(Encoded {
        bytes,
        relocations: Vec::new(),
    })
}

/// Encodes a Thumb-2 12-bit modified immediate (`i:imm3:imm8`).
pub(crate) fn encode_t32_modimm(val: u32) -> Option<u32> {
    if val <= 0xff {
        return Some(val);
    }
    let b0 = val & 0xff;
    if val == (b0 | (b0 << 16)) {
        return Some((0b0001 << 8) | b0);
    }
    let b1 = (val >> 8) & 0xff;
    if val == ((b1 << 8) | (b1 << 24)) {
        return Some((0b0010 << 8) | b1);
    }
    if val == (b0 | (b0 << 8) | (b0 << 16) | (b0 << 24)) {
        return Some((0b0011 << 8) | b0);
    }
    for rot in 8u32..32 {
        let unrot = val.rotate_left(rot);
        if (0x80..=0xff).contains(&unrot) {
            return Some((rot << 7) | (unrot & 0x7f));
        }
    }
    None
}

fn split_t32_imm12(imm12: u32) -> (u16, u16) {
    let i = ((imm12 >> 11) & 1) as u16;
    let imm3 = ((imm12 >> 8) & 7) as u16;
    let imm8 = (imm12 & 0xff) as u16;
    (i, (imm3 << 12) | imm8)
}

#[expect(
    clippy::too_many_lines,
    reason = "flat Thumb-16/Thumb-32 mnemonic dispatch"
)]
pub(crate) fn encode_thumb(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let ops = parse_rich(operands)?;
    let lower = mnemonic.to_ascii_lowercase();
    let (base, force_wide, force_narrow) = if let Some(stripped) = lower.strip_suffix(".w") {
        (stripped, true, false)
    } else if let Some(stripped) = lower.strip_suffix(".n") {
        (stripped, false, true)
    } else {
        (lower.as_str(), false, false)
    };

    if base.starts_with("it")
        && (1..=4).contains(&(base.len() - 1))
        && base.bytes().skip(2).all(|b| b == b't' || b == b'e')
    {
        return encode_it(base, &ops);
    }

    match base {
        "nop" => {
            expect_zero(&ops)?;
            if force_wide {
                t32(0xf3af, 0x8000)
            } else {
                t16(0xbf00)
            }
        }
        "bx" => {
            let rm = as_gpr(expect_one(&ops)?)?;
            t16(0x4700 | (u16::from(rm) << 3))
        }
        "blx" => {
            let rm = as_gpr(expect_one(&ops)?)?;
            t16(0x4780 | (u16::from(rm) << 3))
        }
        "svc" | "swi" => {
            let RichOperand::Immediate(expr) = expect_one(&ops)? else {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            };
            let v = eval_const(expr)?;
            if !(0..=255).contains(&v) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            t16(0xdf00 | u16::try_from(v).unwrap_or(0))
        }
        "movw" => encode_t32_mov16(0xf240, &ops),
        "movt" => encode_t32_mov16(0xf2c0, &ops),
        "mov" => encode_thumb_mov(false, force_wide, &ops),
        "movs" => encode_thumb_mov(true, force_wide, &ops),
        "add" => encode_thumb_addsub(false, false, force_wide, &ops),
        "adds" => encode_thumb_addsub(false, true, force_wide, &ops),
        "sub" => encode_thumb_addsub(true, false, force_wide, &ops),
        "subs" => encode_thumb_addsub(true, true, force_wide, &ops),
        "and" => encode_thumb_logic(0b0000, 0x4000, false, force_wide, &ops),
        "ands" => encode_thumb_logic(0b0000, 0x4000, true, force_wide, &ops),
        "eor" => encode_thumb_logic(0b0100, 0x4040, false, force_wide, &ops),
        "eors" => encode_thumb_logic(0b0100, 0x4040, true, force_wide, &ops),
        "orr" => encode_thumb_logic(0b0010, 0x4300, false, force_wide, &ops),
        "orrs" => encode_thumb_logic(0b0010, 0x4300, true, force_wide, &ops),
        "bic" => encode_thumb_logic(0b0001, 0x4380, false, force_wide, &ops),
        "bics" => encode_thumb_logic(0b0001, 0x4380, true, force_wide, &ops),
        "adc" => encode_thumb_carry(0b1010, 0x4140, false, force_wide, &ops),
        "adcs" => encode_thumb_carry(0b1010, 0x4140, true, force_wide, &ops),
        "sbc" => encode_thumb_carry(0b1011, 0x4180, false, force_wide, &ops),
        "sbcs" => encode_thumb_carry(0b1011, 0x4180, true, force_wide, &ops),
        "mvn" => encode_thumb_mvn(false, force_wide, &ops),
        "mvns" => encode_thumb_mvn(true, force_wide, &ops),
        "neg" | "negs" => encode_thumb_neg(&ops),
        "cmp" => encode_thumb_cmp(&ops),
        "cmn" => encode_thumb_cmn_tst(0x42c0, &ops),
        "tst" => encode_thumb_cmn_tst(0x4200, &ops),
        "lsl" | "lsls" => encode_thumb_shift(0, 0x4080, base == "lsls", &ops),
        "lsr" | "lsrs" => encode_thumb_shift(1, 0x40c0, base == "lsrs", &ops),
        "asr" | "asrs" => encode_thumb_shift(2, 0x4100, base == "asrs", &ops),
        "ror" | "rors" => encode_thumb_ror(&ops),
        "mul" | "muls" => encode_thumb_mul(base == "muls", force_wide, &ops),
        "mla" => encode_t32_mla_mls(0x0, &ops),
        "mls" => encode_t32_mla_mls(0x1, &ops),
        "sdiv" => encode_t32_div(0xfb90, 0xf0f0, &ops),
        "udiv" => encode_t32_div(0xfbb0, 0xf0f0, &ops),
        "clz" => encode_t32_unary(0xfab0, 0xf080, &ops),
        "rbit" => encode_t32_unary(0xfa90, 0xf0a0, &ops),
        "rev" => encode_thumb_misc_unary(0xba00, 0xfa90, 0xf080, force_wide, &ops),
        "rev16" => encode_thumb_misc_unary(0xba40, 0xfa90, 0xf090, force_wide, &ops),
        "uxtb" => encode_thumb_misc_unary(0xb2c0, 0xfa5f, 0xf080, force_wide, &ops),
        "uxth" => encode_thumb_misc_unary(0xb280, 0xfa1f, 0xf080, force_wide, &ops),
        "sxtb" => encode_thumb_misc_unary(0xb240, 0xfa4f, 0xf080, force_wide, &ops),
        "sxth" => encode_thumb_misc_unary(0xb200, 0xfa0f, 0xf080, force_wide, &ops),
        "ldr" => encode_thumb_ldst(ThumbMemOp::Ldr, force_wide, &ops),
        "str" => encode_thumb_ldst(ThumbMemOp::Str, force_wide, &ops),
        "ldrb" => encode_thumb_ldst(ThumbMemOp::Ldrb, force_wide, &ops),
        "strb" => encode_thumb_ldst(ThumbMemOp::Strb, force_wide, &ops),
        "ldrh" => encode_thumb_ldst(ThumbMemOp::Ldrh, force_wide, &ops),
        "strh" => encode_thumb_ldst(ThumbMemOp::Strh, force_wide, &ops),
        "ldrsb" => encode_thumb_ldst(ThumbMemOp::Ldrsb, force_wide, &ops),
        "ldrsh" => encode_thumb_ldst(ThumbMemOp::Ldrsh, force_wide, &ops),
        "push" => encode_thumb_push_pop(false, force_wide, &ops),
        "pop" => encode_thumb_push_pop(true, force_wide, &ops),
        "ldm" | "ldmia" => encode_thumb_ldm_stm(true, &ops),
        "stm" | "stmia" => encode_thumb_ldm_stm(false, &ops),
        "b" => encode_thumb_b(None, force_wide, force_narrow, &ops),
        "bl" => encode_thumb_bl(&ops),
        "cbz" => encode_thumb_cbz(false, &ops),
        "cbnz" => encode_thumb_cbz(true, &ops),
        "dmb" => encode_t32_barrier(0x8f50, &ops),
        "dsb" => encode_t32_barrier(0x8f40, &ops),
        "isb" => encode_t32_barrier(0x8f60, &ops),
        _ => {
            if let Some(cond_str) = base.strip_prefix('b')
                && let Some(cond) = parse_cond_code(cond_str)
                && cond < 14
            {
                return encode_thumb_b(Some(cond), force_wide, force_narrow, &ops);
            }
            Err(Error::new(ErrorKind::UnknownMnemonic))
        }
    }
}

fn encode_it(base: &str, ops: &[RichOperand]) -> Result<Encoded> {
    let RichOperand::Target(stratum_gas_expr::Expr::Symbol { name, .. }) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let cond = parse_cond_code(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if cond >= 14 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let cond0 = cond & 1;
    let suffix = base.as_bytes().get(2..).unwrap_or(&[]);
    let mut mask = 0b1000u16;
    for (idx, &ch) in suffix.iter().enumerate() {
        let bit = if ch == b't' { cond0 } else { cond0 ^ 1 };
        let shift = 3 - idx;
        mask = (mask & !(1 << shift)) | (u16::from(bit) << shift);
        mask |= 1 << (shift - 1);
    }
    t16(0xbf00 | (u16::from(cond) << 4) | mask)
}

fn encode_t32_mov16(base_hw1: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, imm_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    let RichOperand::Immediate(expr) = imm_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let v = eval_const(expr)?;
    if !(0..=0xffff).contains(&v) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm = u32::try_from(v).unwrap_or(0);
    let imm4 = ((imm >> 12) & 0xf) as u16;
    let i = ((imm >> 11) & 1) as u16;
    let imm3 = ((imm >> 8) & 0x7) as u16;
    let imm8 = (imm & 0xff) as u16;
    t32(
        base_hw1 | (i << 10) | imm4,
        (imm3 << 12) | (u16::from(rd) << 8) | imm8,
    )
}

fn encode_thumb_mov(set_flags: bool, force_wide: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, src_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    match src_op {
        RichOperand::Register { reg, shift: None } if reg.is_gpr() => {
            let rm = reg.number();
            if !force_wide && !set_flags {
                let d_hi = u16::from(rd >> 3);
                let d_lo = u16::from(rd & 7);
                return t16(0x4600 | (d_hi << 7) | (u16::from(rm) << 3) | d_lo);
            }
            if !force_wide && rd < 8 && rm < 8 {
                return t16(u16::from(rm) << 3 | u16::from(rd));
            }
            let s = u16::from(set_flags);
            t32(0xea4f | (s << 4), (u16::from(rd) << 8) | u16::from(rm))
        }
        RichOperand::Immediate(expr) => {
            let v = eval_const(expr)?;
            if !(0..=i128::from(u32::MAX)).contains(&v) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let raw = u32::try_from(v).unwrap_or(0);
            if !force_wide && set_flags && rd < 8 && raw <= 0xff {
                return t16(0x2000 | (u16::from(rd) << 8) | raw as u16);
            }
            let imm12 = encode_t32_modimm(raw).ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
            let (i, hw2_imm) = split_t32_imm12(imm12);
            let s = u16::from(set_flags);
            t32(
                0xf04f | (i << 10) | (s << 4),
                hw2_imm | (u16::from(rd) << 8),
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_thumb_addsub(
    sub: bool,
    set_flags: bool,
    force_wide: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    let (rd, rn, rhs) = match ops {
        [a, b] => {
            let r = as_gpr(a)?;
            (r, r, b)
        }
        [a, b, c] => (as_gpr(a)?, as_gpr(b)?, c),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    match rhs {
        RichOperand::Immediate(expr) => {
            let v = eval_const(expr)?;
            if !(0..=i128::from(u32::MAX)).contains(&v) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let raw = u32::try_from(v).unwrap_or(0);
            if !force_wide {
                if !set_flags && rd == 13 && rn == 13 && raw % 4 == 0 && raw / 4 <= 0x7f {
                    let op = if sub { 0xb080 } else { 0xb000 };
                    return t16(op | (raw / 4) as u16);
                }
                if !sub && !set_flags && rd < 8 && rn == 13 && raw % 4 == 0 && raw / 4 <= 0xff {
                    return t16(0xa800 | (u16::from(rd) << 8) | (raw / 4) as u16);
                }
                if set_flags && rd < 8 && rn < 8 && raw <= 7 {
                    let op = if sub { 0x1e00 } else { 0x1c00 };
                    return t16(op | ((raw as u16) << 6) | (u16::from(rn) << 3) | u16::from(rd));
                }
                if set_flags && rd == rn && rd < 8 && raw <= 0xff {
                    let op = if sub { 0x3800 } else { 0x3000 };
                    return t16(op | (u16::from(rd) << 8) | raw as u16);
                }
            }
            if let Some(imm12) = encode_t32_modimm(raw) {
                let (i, hw2_imm) = split_t32_imm12(imm12);
                let op = if sub { 0xf1a0 } else { 0xf100 };
                return t32(
                    op | (i << 10) | (u16::from(set_flags) << 4) | u16::from(rn),
                    hw2_imm | (u16::from(rd) << 8),
                );
            }
            if !set_flags && raw <= 0xfff {
                let (i, hw2_imm) = split_t32_imm12(raw);
                let op = if sub { 0xf2a0 } else { 0xf200 };
                return t32(
                    op | (i << 10) | u16::from(rn),
                    hw2_imm | (u16::from(rd) << 8),
                );
            }
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        }
        RichOperand::Register { reg, shift } if reg.is_gpr() => {
            let rm = reg.number();
            if shift.is_none() && !force_wide {
                if set_flags && rd < 8 && rn < 8 && rm < 8 {
                    let op = if sub { 0x1a00 } else { 0x1800 };
                    return t16(op | (u16::from(rm) << 6) | (u16::from(rn) << 3) | u16::from(rd));
                }
                if !sub && !set_flags && rd == rn {
                    let d_hi = u16::from(rd >> 3);
                    let d_lo = u16::from(rd & 7);
                    return t16(0x4400 | (d_hi << 7) | (u16::from(rm) << 3) | d_lo);
                }
            }
            let (sh_type, imm5) = encode_t32_shift(shift.as_ref())?;
            let imm3 = (imm5 >> 2) as u16;
            let imm2 = (imm5 & 3) as u16;
            let op = if sub { 0xeba0 } else { 0xeb00 };
            t32(
                op | (u16::from(set_flags) << 4) | u16::from(rn),
                (imm3 << 12)
                    | (u16::from(rd) << 8)
                    | (imm2 << 6)
                    | ((sh_type as u16) << 4)
                    | u16::from(rm),
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_t32_shift(shift: Option<&crate::operand::Shift>) -> Result<(u32, u32)> {
    let Some(s) = shift else {
        return Ok((0, 0));
    };
    if s.kind == ShiftKind::Rrx {
        return Ok((3, 0));
    }
    let ShiftAmount::Immediate(expr) = &s.amount else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let val = eval_const(expr)?;
    let imm5 = match s.kind {
        ShiftKind::Lsl if (0..=31).contains(&val) => u32::try_from(val).unwrap_or(0),
        ShiftKind::Lsr | ShiftKind::Asr if (1..=32).contains(&val) => {
            u32::try_from(val & 31).unwrap_or(0)
        }
        ShiftKind::Ror if (1..=31).contains(&val) => u32::try_from(val).unwrap_or(0),
        _ => return Err(Error::new(ErrorKind::ImmediateOutOfRange)),
    };
    Ok((s.kind.bits(), imm5))
}

fn encode_thumb_logic(
    t32_op: u16,
    t16_op: u16,
    set_flags: bool,
    force_wide: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    let (rd, rn, rhs) = match ops {
        [a, b] => {
            let r = as_gpr(a)?;
            (r, r, b)
        }
        [a, b, c] => (as_gpr(a)?, as_gpr(b)?, c),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    match rhs {
        RichOperand::Register { reg, shift } if reg.is_gpr() => {
            let rm = reg.number();
            if !force_wide && set_flags && shift.is_none() && rd == rn && rd < 8 && rm < 8 {
                return t16(t16_op | (u16::from(rm) << 3) | u16::from(rd));
            }
            let (sh_type, imm5) = encode_t32_shift(shift.as_ref())?;
            let imm3 = (imm5 >> 2) as u16;
            let imm2 = (imm5 & 3) as u16;
            t32(
                0xea00 | (t32_op << 5) | (u16::from(set_flags) << 4) | u16::from(rn),
                (imm3 << 12)
                    | (u16::from(rd) << 8)
                    | (imm2 << 6)
                    | ((sh_type as u16) << 4)
                    | u16::from(rm),
            )
        }
        RichOperand::Immediate(expr) => {
            let v = eval_const(expr)?;
            if !(0..=i128::from(u32::MAX)).contains(&v) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let imm12 = encode_t32_modimm(u32::try_from(v).unwrap_or(0))
                .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
            let (i, hw2_imm) = split_t32_imm12(imm12);
            t32(
                0xf000 | (i << 10) | (t32_op << 5) | (u16::from(set_flags) << 4) | u16::from(rn),
                hw2_imm | (u16::from(rd) << 8),
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_thumb_carry(
    t32_op: u16,
    t16_op: u16,
    set_flags: bool,
    force_wide: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    encode_thumb_logic(t32_op, t16_op, set_flags, force_wide, ops)
}

fn encode_thumb_mvn(set_flags: bool, force_wide: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, src_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    match src_op {
        RichOperand::Register { reg, shift } if reg.is_gpr() => {
            let rm = reg.number();
            if !force_wide && set_flags && shift.is_none() && rd < 8 && rm < 8 {
                return t16(0x43c0 | (u16::from(rm) << 3) | u16::from(rd));
            }
            let (sh_type, imm5) = encode_t32_shift(shift.as_ref())?;
            let imm3 = (imm5 >> 2) as u16;
            let imm2 = (imm5 & 3) as u16;
            t32(
                0xea6f | (u16::from(set_flags) << 4),
                (imm3 << 12)
                    | (u16::from(rd) << 8)
                    | (imm2 << 6)
                    | ((sh_type as u16) << 4)
                    | u16::from(rm),
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_thumb_neg(ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, rn_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    let rn = as_gpr(rn_op)?;
    if rd < 8 && rn < 8 {
        return t16(0x4240 | (u16::from(rn) << 3) | u16::from(rd));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_thumb_cmp(ops: &[RichOperand]) -> Result<Encoded> {
    let (rn_op, second) = expect_two(ops)?;
    let rn = as_gpr(rn_op)?;
    match second {
        RichOperand::Immediate(expr) => {
            let v = eval_const(expr)?;
            if !(0..=i128::from(u32::MAX)).contains(&v) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let raw = u32::try_from(v).unwrap_or(0);
            if rn < 8 && raw <= 0xff {
                return t16(0x2800 | (u16::from(rn) << 8) | raw as u16);
            }
            let imm12 = encode_t32_modimm(raw).ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
            let (i, hw2_imm) = split_t32_imm12(imm12);
            t32(0xf1b0 | (i << 10) | u16::from(rn), hw2_imm | 0x0f00)
        }
        RichOperand::Register { reg, shift: None } if reg.is_gpr() => {
            let rm = reg.number();
            if rn < 8 && rm < 8 {
                t16(0x4280 | (u16::from(rm) << 3) | u16::from(rn))
            } else {
                let n_hi = u16::from(rn >> 3);
                let n_lo = u16::from(rn & 7);
                t16(0x4500 | (n_hi << 7) | (u16::from(rm) << 3) | n_lo)
            }
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_thumb_cmn_tst(t16_op: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let (rn_op, rm_op) = expect_two(ops)?;
    let rn = as_gpr(rn_op)?;
    let rm = as_gpr(rm_op)?;
    if rn < 8 && rm < 8 {
        t16(t16_op | (u16::from(rm) << 3) | u16::from(rn))
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn encode_thumb_shift(
    sh_type: u16,
    reg_op: u16,
    set_flags: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    let (rd, rm, amt) = match ops {
        [a, b] => {
            let r = as_gpr(a)?;
            (r, r, b)
        }
        [a, b, c] => (as_gpr(a)?, as_gpr(b)?, c),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    match amt {
        RichOperand::Immediate(expr) => {
            let v = eval_const(expr)?;
            let imm5 = if sh_type == 0 {
                if !(0..=31).contains(&v) {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                }
                u16::try_from(v).unwrap_or(0)
            } else {
                if !(1..=32).contains(&v) {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                }
                u16::try_from(v & 31).unwrap_or(0)
            };
            if set_flags && rd < 8 && rm < 8 {
                return t16((sh_type << 11) | (imm5 << 6) | (u16::from(rm) << 3) | u16::from(rd));
            }
            let imm3 = imm5 >> 2;
            let imm2 = imm5 & 3;
            t32(
                0xea4f | (u16::from(set_flags) << 4),
                (imm3 << 12) | (u16::from(rd) << 8) | (imm2 << 6) | (sh_type << 4) | u16::from(rm),
            )
        }
        RichOperand::Register { reg, shift: None } if reg.is_gpr() => {
            let rs = reg.number();
            if set_flags && rd == rm && rd < 8 && rs < 8 {
                return t16(reg_op | (u16::from(rs) << 3) | u16::from(rd));
            }
            let t32_op = match sh_type {
                0 => 0xfa00,
                1 => 0xfa20,
                _ => 0xfa40,
            };
            t32(
                t32_op | (u16::from(set_flags) << 4) | u16::from(rm),
                0xf000 | (u16::from(rd) << 8) | u16::from(rs),
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_thumb_ror(ops: &[RichOperand]) -> Result<Encoded> {
    let (rd, rm, rs_op) = match ops {
        [a, b] => {
            let r = as_gpr(a)?;
            (r, r, b)
        }
        [a, b, c] => (as_gpr(a)?, as_gpr(b)?, c),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let rs = as_gpr(rs_op)?;
    if rd == rm && rd < 8 && rs < 8 {
        t16(0x41c0 | (u16::from(rs) << 3) | u16::from(rd))
    } else {
        t32(
            0xfa60 | u16::from(rm),
            0xf000 | (u16::from(rd) << 8) | u16::from(rs),
        )
    }
}

fn encode_thumb_mul(set_flags: bool, force_wide: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd, rn, rm) = match ops {
        [a, b] => {
            let r = as_gpr(a)?;
            (r, as_gpr(b)?, r)
        }
        [a, b, c] => (as_gpr(a)?, as_gpr(b)?, as_gpr(c)?),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    if !force_wide && set_flags && rd == rm && rd < 8 && rn < 8 {
        return t16(0x4340 | (u16::from(rn) << 3) | u16::from(rd));
    }
    if set_flags {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    t32(
        0xfb00 | u16::from(rn),
        0xf000 | (u16::from(rd) << 8) | u16::from(rm),
    )
}

fn encode_t32_mla_mls(op2: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let [rd_op, rn_op, rm_op, ra_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_gpr(rd_op)?;
    let rn = as_gpr(rn_op)?;
    let rm = as_gpr(rm_op)?;
    let ra = as_gpr(ra_op)?;
    t32(
        0xfb00 | u16::from(rn),
        (u16::from(ra) << 12) | (u16::from(rd) << 8) | (op2 << 4) | u16::from(rm),
    )
}

fn encode_t32_div(hw1: u16, hw2: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, rn_op, rm_op) = expect_three(ops)?;
    let rd = as_gpr(rd_op)?;
    let rn = as_gpr(rn_op)?;
    let rm = as_gpr(rm_op)?;
    t32(
        hw1 | u16::from(rn),
        hw2 | (u16::from(rd) << 8) | u16::from(rm),
    )
}

fn encode_t32_unary(hw1: u16, hw2: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let (rd_op, rm_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    let rm = as_gpr(rm_op)?;
    t32(
        hw1 | u16::from(rm),
        hw2 | (u16::from(rd) << 8) | u16::from(rm),
    )
}

fn encode_thumb_misc_unary(
    t16_base: u16,
    t32_hw1: u16,
    t32_hw2: u16,
    force_wide: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    let (rd_op, rm_op) = expect_two(ops)?;
    let rd = as_gpr(rd_op)?;
    let rm = as_gpr(rm_op)?;
    if !force_wide && rd < 8 && rm < 8 {
        return t16(t16_base | (u16::from(rm) << 3) | u16::from(rd));
    }
    let hw1 = if (t32_hw1 & 0xf) == 0xf {
        t32_hw1
    } else {
        t32_hw1 | u16::from(rm)
    };
    t32(hw1, t32_hw2 | (u16::from(rd) << 8) | u16::from(rm))
}

#[derive(Clone, Copy)]
enum ThumbMemOp {
    Ldr,
    Str,
    Ldrb,
    Strb,
    Ldrh,
    Strh,
    Ldrsb,
    Ldrsh,
}

impl ThumbMemOp {
    const fn t32_hw1_base(self) -> u16 {
        match self {
            Self::Strb => 0xf800,
            Self::Ldrb => 0xf810,
            Self::Strh => 0xf820,
            Self::Ldrh => 0xf830,
            Self::Str => 0xf840,
            Self::Ldr => 0xf850,
            Self::Ldrsb => 0xf910,
            Self::Ldrsh => 0xf930,
        }
    }
}

fn encode_thumb_ldst(op: ThumbMemOp, force_wide: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (rt_op, mem_op) = expect_two(ops)?;
    let rt = as_gpr(rt_op)?;
    let RichOperand::Memory(mem) = mem_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !mem.base().is_gpr() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let rn = mem.base().number();
    let hw1_base = op.t32_hw1_base();

    if mem.mode() == MemMode::Offset {
        if let Some(idx) = mem.index() {
            if !idx.is_gpr() || !mem.index_add() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            let rm = idx.number();
            if !force_wide && mem.index_shift().is_none() && rt < 8 && rn < 8 && rm < 8 {
                let base16 = match op {
                    ThumbMemOp::Str => 0x5000,
                    ThumbMemOp::Strh => 0x5200,
                    ThumbMemOp::Strb => 0x5400,
                    ThumbMemOp::Ldrsb => 0x5600,
                    ThumbMemOp::Ldr => 0x5800,
                    ThumbMemOp::Ldrh => 0x5a00,
                    ThumbMemOp::Ldrb => 0x5c00,
                    ThumbMemOp::Ldrsh => 0x5e00,
                };
                return t16(base16 | (u16::from(rm) << 6) | (u16::from(rn) << 3) | u16::from(rt));
            }
            let imm2 = match mem.index_shift() {
                None => 0u16,
                Some(s) if s.kind == ShiftKind::Lsl => {
                    let ShiftAmount::Immediate(expr) = &s.amount else {
                        return Err(Error::new(ErrorKind::UnsupportedForm));
                    };
                    let v = eval_const(expr)?;
                    if !(0..=3).contains(&v) {
                        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                    }
                    u16::try_from(v).unwrap_or(0)
                }
                Some(_) => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            return t32(
                hw1_base | u16::from(rn),
                (u16::from(rt) << 12) | (imm2 << 4) | u16::from(rm),
            );
        }
        let off = match mem.offset() {
            Some(expr) => eval_const(expr)?,
            None => 0,
        };
        if !force_wide
            && off >= 0
            && let Some(hw) = try_t16_ldst_imm(op, rt, rn, off)
        {
            return t16(hw);
        }
        if (0..=4095).contains(&off) {
            return t32(
                hw1_base | 0x0080 | u16::from(rn),
                (u16::from(rt) << 12) | u16::try_from(off).unwrap_or(0),
            );
        }
        if (-255..=-1).contains(&off) {
            let mag = u16::try_from(-off).unwrap_or(0);
            return t32(
                hw1_base | u16::from(rn),
                (u16::from(rt) << 12) | 0x0c00 | mag,
            );
        }
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }

    if let Some(off_expr) = mem.offset() {
        let off = eval_const(off_expr)?;
        let (u, mag) = if off < 0 { (0u16, -off) } else { (1u16, off) };
        if mag > 255 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let p = u16::from(mem.mode() == MemMode::PreIndex);
        return t32(
            hw1_base | u16::from(rn),
            (u16::from(rt) << 12) | 0x0900 | (p << 10) | (u << 9) | u16::try_from(mag).unwrap_or(0),
        );
    }

    Err(Error::new(ErrorKind::InvalidMemory))
}

fn try_t16_ldst_imm(op: ThumbMemOp, rt: u8, rn: u8, off: i128) -> Option<u16> {
    if rt >= 8 {
        return None;
    }
    if rn == 13 && matches!(op, ThumbMemOp::Ldr | ThumbMemOp::Str) && off % 4 == 0 && off / 4 <= 255
    {
        let base = if matches!(op, ThumbMemOp::Ldr) {
            0x9800
        } else {
            0x9000
        };
        return Some(base | (u16::from(rt) << 8) | u16::try_from(off / 4).unwrap_or(0));
    }
    if rn >= 8 {
        return None;
    }
    let (base, scale) = match op {
        ThumbMemOp::Str => (0x6000u16, 4i128),
        ThumbMemOp::Ldr => (0x6800u16, 4i128),
        ThumbMemOp::Strb => (0x7000u16, 1i128),
        ThumbMemOp::Ldrb => (0x7800u16, 1i128),
        ThumbMemOp::Strh => (0x8000u16, 2i128),
        ThumbMemOp::Ldrh => (0x8800u16, 2i128),
        ThumbMemOp::Ldrsb | ThumbMemOp::Ldrsh => return None,
    };
    if off % scale == 0 && off / scale <= 31 {
        let imm5 = u16::try_from(off / scale).unwrap_or(0);
        Some(base | (imm5 << 6) | (u16::from(rn) << 3) | u16::from(rt))
    } else {
        None
    }
}

fn encode_thumb_push_pop(is_pop: bool, force_wide: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let list = as_list(expect_one(ops)?)?;
    if list.vfp().is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mask = list.mask();
    let extra_bit = if is_pop { 1u16 << 15 } else { 1u16 << 14 };
    if !force_wide && (mask & !(0x00ff | extra_bit)) == 0 {
        let extra = u16::from((mask & extra_bit) != 0);
        let base = if is_pop { 0xbc00 } else { 0xb400 };
        return t16(base | (extra << 8) | (mask & 0xff));
    }
    if list.len() == 1 {
        let rt = u16::from(list.lowest().unwrap_or(0));
        if is_pop {
            return t32(0xf85d, (rt << 12) | 0x0b04);
        }
        return t32(0xf84d, (rt << 12) | 0x0d04);
    }
    let hw1 = if is_pop { 0xe8bd } else { 0xe92d };
    t32(hw1, mask)
}

fn encode_thumb_ldm_stm(is_load: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (base_op, list_op) = expect_two(ops)?;
    let RichOperand::Register { reg, shift: None } = base_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let list = as_list(list_op)?;
    let rn = reg.number();
    let mask = list.mask();
    if rn < 8 && (mask & !0x00ff) == 0 && (reg.writeback() || (is_load && (mask & (1 << rn)) != 0))
    {
        let base = if is_load { 0xc800 } else { 0xc000 };
        return t16(base | (u16::from(rn) << 8) | mask);
    }
    let hw1 =
        (if is_load { 0xe890 } else { 0xe880 }) | (u16::from(reg.writeback()) << 5) | u16::from(rn);
    t32(hw1, mask)
}

fn encode_thumb_b(
    cond: Option<u8>,
    force_wide: bool,
    force_narrow: bool,
    ops: &[RichOperand],
) -> Result<Encoded> {
    let RichOperand::Target(expr) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let is_sym = branch_constant(expr)?.is_none();
    let addend = branch_addend(expr)?;
    let disp = addend.wrapping_sub(4);
    if disp % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let wide = force_wide || (cond.is_none() && !(-2048..=2046).contains(&disp));
    if force_narrow && wide {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let relocs = if is_sym {
        let (symbol, sym_addend) =
            symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let kind = match (cond, wide) {
            (None, true) => RelocKind::ThmJump24,
            (None, false) => RelocKind::ThmJump11,
            (Some(_), true) => RelocKind::ThmJump19,
            (Some(_), false) => RelocKind::ThmJump8,
        };
        vec![RelocReq {
            offset: 0,
            kind,
            symbol,
            addend: sym_addend,
        }]
    } else {
        Vec::new()
    };

    if let Some(c) = cond {
        if wide {
            if !(-1_048_576..=1_048_574).contains(&disp) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            // T3 B<cond> uses S:J2:J1:imm6:imm11:0, unlike T4 B's inverted J bits.
            let raw = i32::try_from(disp).unwrap_or(0).cast_unsigned();
            let first = 0xf000
                | (((raw >> 20) & 1) as u16) << 10
                | (u16::from(c) << 6)
                | ((raw >> 12) as u16 & 0x3f);
            let second = 0x8000
                | (((raw >> 18) & 1) as u16) << 13
                | (((raw >> 19) & 1) as u16) << 11
                | ((raw >> 1) as u16 & 0x7ff);
            let mut encoded = t32(first, second)?;
            encoded.relocations = relocs;
            return Ok(encoded);
        }
        let halfs = disp / 2;
        if !(-128..=127).contains(&halfs) {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let imm8 = i16::try_from(halfs).unwrap_or(0).cast_unsigned() & 0xff;
        let hw = 0xd000 | (u16::from(c) << 8) | imm8;
        return Ok(Encoded {
            bytes: hw.to_le_bytes().to_vec(),
            relocations: relocs,
        });
    }

    if !wide {
        let halfs = disp / 2;
        let imm11 = i16::try_from(halfs).unwrap_or(0).cast_unsigned() & 0x7ff;
        let hw = 0xe000 | imm11;
        return Ok(Encoded {
            bytes: hw.to_le_bytes().to_vec(),
            relocations: relocs,
        });
    }

    let (hw1, hw2) = encode_t32_branch_offset(disp, false)?;
    let mut bytes = hw1.to_le_bytes().to_vec();
    bytes.extend_from_slice(&hw2.to_le_bytes());
    Ok(Encoded {
        bytes,
        relocations: relocs,
    })
}

fn encode_thumb_bl(ops: &[RichOperand]) -> Result<Encoded> {
    let RichOperand::Target(expr) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let is_sym = branch_constant(expr)?.is_none();
    let addend = branch_addend(expr)?;
    let disp = addend.wrapping_sub(4);
    let (hw1, hw2) = encode_t32_branch_offset(disp, true)?;
    let mut bytes = hw1.to_le_bytes().to_vec();
    bytes.extend_from_slice(&hw2.to_le_bytes());
    let relocations = if is_sym {
        let (symbol, sym_addend) =
            symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        vec![RelocReq {
            offset: 0,
            kind: RelocKind::ThmCall,
            symbol,
            addend: sym_addend,
        }]
    } else {
        Vec::new()
    };
    Ok(Encoded { bytes, relocations })
}

fn encode_t32_branch_offset(disp: i128, link: bool) -> Result<(u16, u16)> {
    if disp % 2 != 0 || !(-16_777_216..=16_777_214).contains(&disp) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let raw = u32::from_ne_bytes((i32::try_from(disp).unwrap_or(0)).to_ne_bytes());
    let s = ((raw >> 24) & 1) as u16;
    let i1 = ((raw >> 23) & 1) as u16;
    let i2 = ((raw >> 22) & 1) as u16;
    let j1 = (!(i1 ^ s)) & 1;
    let j2 = (!(i2 ^ s)) & 1;
    let imm10 = ((raw >> 12) & 0x3ff) as u16;
    let imm11 = ((raw >> 1) & 0x7ff) as u16;
    let hw1 = 0xf000 | (s << 10) | imm10;
    let hw2 = (if link { 0xd000 } else { 0x9000 }) | (j1 << 13) | (j2 << 11) | imm11;
    Ok((hw1, hw2))
}

fn encode_thumb_cbz(non_zero: bool, ops: &[RichOperand]) -> Result<Encoded> {
    let (rn_op, target_op) = expect_two(ops)?;
    let rn = as_gpr(rn_op)?;
    if rn >= 8 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let RichOperand::Target(expr) = target_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let addend = branch_addend(expr)?;
    let disp = addend.wrapping_sub(4);
    if !(0..=126).contains(&disp) || disp % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let v = u16::try_from(disp >> 1).unwrap_or(0);
    let i = (v >> 5) & 1;
    let imm5 = v & 0x1f;
    t16(0xb100 | (u16::from(non_zero) << 11) | (i << 9) | (imm5 << 3) | u16::from(rn))
}

fn encode_t32_barrier(hw2_base: u16, ops: &[RichOperand]) -> Result<Encoded> {
    let opt = match ops {
        [] => 0xfu16,
        [RichOperand::Target(stratum_gas_expr::Expr::Symbol { name, .. })] => {
            parse_arm_barrier_opt(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?
        }
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    t32(0xf3bf, hw2_base | opt)
}

pub(crate) fn parse_arm_barrier_opt(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "sy" => Some(0xf),
        "st" => Some(0xe),
        "ish" => Some(0xb),
        "ishst" => Some(0xa),
        "nsh" => Some(0x7),
        "nshst" => Some(0x6),
        "osh" => Some(0x3),
        "oshst" => Some(0x2),
        _ => None,
    }
}

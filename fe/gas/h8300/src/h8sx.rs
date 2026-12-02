//! Clean-room Renesas H8/300, H8/300H, H8S, and H8SX instruction encoder.
//!
//! Derived from the Hitachi H8/300 Programming Manual (ADE-602-025), H8/300H & H8S/2600
//! Programming Manuals, and the Renesas H8SX Family Software Manual (REJ09B0102).

use alloc::vec;
use alloc::vec::Vec;

use crate::{Error, ErrorKind, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Size {
    Byte,
    Word,
    Long,
}

impl Size {
    const fn scale(self) -> i128 {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Long => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AluOp {
    Add,
    Cmp,
    Sub,
    Or,
    Xor,
    And,
}

impl AluOp {
    const fn code(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Cmp => 2,
            Self::Sub => 3,
            Self::Or => 4,
            Self::Xor => 5,
            Self::And => 6,
        }
    }

    const fn byte_imm_op(self) -> u8 {
        match self {
            Self::Add => 0x80,
            Self::Cmp => 0xa0,
            Self::Sub => 0xa1,
            Self::Or => 0xc0,
            Self::Xor => 0xd0,
            Self::And => 0xe0,
        }
    }

    const fn byte_rr_op(self) -> u8 {
        match self {
            Self::Add => 0x08,
            Self::Cmp => 0x1c,
            Self::Sub => 0x18,
            Self::Or => 0x14,
            Self::Xor => 0x15,
            Self::And => 0x16,
        }
    }

    const fn word_rr_op(self) -> u8 {
        match self {
            Self::Add => 0x09,
            Self::Cmp => 0x1d,
            Self::Sub => 0x19,
            Self::Or => 0x64,
            Self::Xor => 0x65,
            Self::And => 0x66,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CtrlReg {
    Ccr,
    Exr,
    Mach,
    Macl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ea {
    RegInd(u8),
    Disp {
        base: u8,
        disp: i128,
        width: Option<u8>,
    },
    Idx {
        idx: u8,
        idx_sz: Size,
        disp: i128,
        width: Option<u8>,
    },
    PostInc(u8),
    PreInc(u8),
    PostDec(u8),
    PreDec(u8),
    Abs {
        addr: i128,
        width: Option<u8>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Imm { val: i128, width: Option<u8> },
    Reg8(u8),
    Reg16(u8),
    Reg32(u8),
    SizedReg { num: u8, size: Size },
    RegList { first: u8, last: u8 },
    Ctrl(CtrlReg),
    Mem(Ea),
}

#[expect(
    clippy::too_many_lines,
    reason = "single flat mnemonic dispatch table for all H8/300/H/S/SX families"
)]
pub(crate) fn encode_instruction(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let lower = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();

    if let Some(width) = raw_directive_width(&lower) {
        return encode_raw_directive(operand_text, width);
    }

    let (base, size) = split_mnemonic_size(&lower)?;
    let raw_ops = split_operands(operand_text);
    let mut ops = Vec::with_capacity(raw_ops.len());
    for raw in &raw_ops {
        ops.push(parse_operand(raw)?);
    }

    match base {
        "nop" => expect_zero(&ops, &[0x00, 0x00]),
        "sleep" => expect_zero(&ops, &[0x01, 0x80]),
        "clrmac" => expect_zero(&ops, &[0x01, 0xa0]),
        "rts" => expect_zero(&ops, &[0x54, 0x70]),
        "rte" => expect_zero(&ops, &[0x56, 0x70]),
        "eepmov" => {
            expect0(&ops)?;
            match size {
                None | Some(Size::Byte) => Ok(vec![0x7b, 0x5c, 0x59, 0x8f]),
                Some(Size::Word) => Ok(vec![0x7b, 0xd4, 0x59, 0x8f]),
                Some(Size::Long) => Err(Error::new(ErrorKind::UnsupportedForm)),
            }
        }
        "movmd" => {
            expect0(&ops)?;
            match size {
                Some(Size::Byte) => Ok(vec![0x7b, 0x94]),
                Some(Size::Word) => Ok(vec![0x7b, 0xa4]),
                Some(Size::Long) => Ok(vec![0x7b, 0xb4]),
                None => Err(Error::new(ErrorKind::UnsupportedForm)),
            }
        }
        "rts/l" => encode_ret_l(0x54, &ops),
        "rte/l" => encode_ret_l(0x56, &ops),
        "add" => encode_alu(AluOp::Add, size, &ops),
        "cmp" => encode_alu(AluOp::Cmp, size, &ops),
        "sub" => encode_alu(AluOp::Sub, size, &ops),
        "or" => encode_alu(AluOp::Or, size, &ops),
        "xor" => encode_alu(AluOp::Xor, size, &ops),
        "and" => encode_alu(AluOp::And, size, &ops),
        "mov" => encode_mov(size, &ops),
        "addx" => encode_addx_subx(true, size, &ops),
        "subx" => encode_addx_subx(false, size, &ops),
        "adds" => encode_adds_subs(0x0b, size, &ops),
        "subs" => encode_adds_subs(0x1b, size, &ops),
        "inc" => encode_inc_dec(0x0a, 0x0b, size, &ops),
        "dec" => encode_inc_dec(0x1a, 0x1b, size, &ops),
        "daa" => encode_daa_das(0x0f, size, &ops),
        "das" => encode_daa_das(0x1f, size, &ops),
        "neg" => encode_unary_17(0x80, size, &ops),
        "not" => encode_unary_17(0x00, size, &ops),
        "extu" => encode_ext(false, size, &ops),
        "exts" => encode_ext(true, size, &ops),
        "shll" => encode_shift(0x10, false, true, size, &ops),
        "shlr" => encode_shift(0x11, false, true, size, &ops),
        "rotxl" => encode_shift(0x12, false, false, size, &ops),
        "rotxr" => encode_shift(0x13, false, false, size, &ops),
        "shal" => encode_shift(0x10, true, false, size, &ops),
        "shar" => encode_shift(0x11, true, false, size, &ops),
        "rotl" => encode_shift(0x12, true, false, size, &ops),
        "rotr" => encode_shift(0x13, true, false, size, &ops),
        "bset" => encode_bit_op(0x70, Some(0x60), true, 0, &ops),
        "bnot" => encode_bit_op(0x71, Some(0x61), true, 0, &ops),
        "bclr" => encode_bit_op(0x72, Some(0x62), true, 0, &ops),
        "btst" => encode_bit_op(0x73, Some(0x63), false, 0, &ops),
        "bset/eq" => encode_bit_op(0x70, Some(0x60), true, 7, &ops),
        "bset/ne" => encode_bit_op(0x70, Some(0x60), true, 6, &ops),
        "bclr/eq" => encode_bit_op(0x72, Some(0x62), true, 7, &ops),
        "bclr/ne" => encode_bit_op(0x72, Some(0x62), true, 6, &ops),
        "bor" => encode_bit_imm_only(0x74, 0x00, false, &ops),
        "bior" => encode_bit_imm_only(0x74, 0x80, false, &ops),
        "bxor" => encode_bit_imm_only(0x75, 0x00, false, &ops),
        "bixor" => encode_bit_imm_only(0x75, 0x80, false, &ops),
        "band" => encode_bit_imm_only(0x76, 0x00, false, &ops),
        "biand" => encode_bit_imm_only(0x76, 0x80, false, &ops),
        "bld" => encode_bit_imm_only(0x77, 0x00, false, &ops),
        "bild" => encode_bit_imm_only(0x77, 0x80, false, &ops),
        "bst" => encode_bit_imm_only(0x67, 0x00, true, &ops),
        "bist" => encode_bit_imm_only(0x67, 0x80, true, &ops),
        "bstz" => encode_bit_z(0x67, 0x07, &ops),
        "bistz" => encode_bit_z(0x67, 0x87, &ops),
        "bfld" => encode_bfld(&ops),
        "bfst" => encode_bfst(&ops),
        "mulxu" => encode_mul_div(false, false, true, false, size, &ops),
        "mulxs" => encode_mul_div(false, true, true, false, size, &ops),
        "mulu" => encode_mul_div(false, false, false, false, size, &ops),
        "muls" => encode_mul_div(false, true, false, false, size, &ops),
        "mulu/u" => encode_mul_div(false, false, false, true, size, &ops),
        "muls/u" => encode_mul_div(false, true, false, true, size, &ops),
        "divxu" => encode_mul_div(true, false, true, false, size, &ops),
        "divxs" => encode_mul_div(true, true, true, false, size, &ops),
        "divu" => encode_mul_div(true, false, false, false, size, &ops),
        "divs" => encode_mul_div(true, true, false, false, size, &ops),
        "mac" => encode_mac(&ops),
        "ldmac" => encode_ldmac(&ops),
        "stmac" => encode_stmac(&ops),
        "andc" => encode_ctrl_imm(0x06, &ops),
        "orc" => encode_ctrl_imm(0x04, &ops),
        "xorc" => encode_ctrl_imm(0x05, &ops),
        "ldc" => encode_ldc(size, &ops),
        "stc" => encode_stc(size, &ops),
        "push" => encode_push_pop(true, size, &ops),
        "pop" => encode_push_pop(false, size, &ops),
        "stm" => encode_stm_ldm(true, &ops),
        "ldm" => encode_stm_ldm(false, &ops),
        "jmp" => encode_jmp_jsr(0x59, &ops),
        "jsr" => encode_jmp_jsr(0x5d, &ops),
        "bra" => encode_bra_bsr(0x59, &ops),
        "bsr" => encode_bra_bsr(0x5d, &ops),
        "movfpe" => encode_movfpe(&ops),
        "movtpe" => encode_movtpe(&ops),
        "tas" => encode_tas(&ops),
        "trapa" => encode_trapa(&ops),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn raw_directive_width(mnemonic: &str) -> Option<usize> {
    match mnemonic {
        ".byte" => Some(1),
        ".short" | ".word" => Some(2),
        ".long" | ".int" => Some(4),
        _ => None,
    }
}

fn encode_raw_directive(operand_text: &str, width: usize) -> Result<Vec<u8>> {
    let parts = split_operands(operand_text);
    if parts.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    let mut out = Vec::with_capacity(parts.len() * width);
    for part in parts {
        let value = parse_int(part)?;
        append_be(&mut out, value, width);
    }
    Ok(out)
}

fn expect_zero(ops: &[Op], bytes: &[u8]) -> Result<Vec<u8>> {
    expect0(ops)?;
    Ok(bytes.to_vec())
}

fn split_mnemonic_size(mnemonic: &str) -> Result<(&str, Option<Size>)> {
    if let Some((base, suffix)) = mnemonic.rsplit_once('.') {
        let size = match suffix {
            "b" => Size::Byte,
            "w" => Size::Word,
            "l" => Size::Long,
            _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
        };
        Ok((base, Some(size)))
    } else {
        Ok((mnemonic, None))
    }
}

fn split_operands(text: &str) -> Vec<&str> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut start = 0_usize;
    let mut depth = 0_usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                result.push(trimmed.get(start..idx).unwrap_or("").trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    result.push(trimmed.get(start..).unwrap_or("").trim());
    result
}

fn parse_operand(text: &str) -> Result<Op> {
    let s = text.trim();
    if let Some(rest) = s.strip_prefix('#') {
        let (val, width) = parse_sized_int(rest)?;
        return Ok(Op::Imm { val, width });
    }
    if let Some(rest) = s.strip_prefix('@') {
        return Ok(Op::Mem(parse_ea(rest)?));
    }
    let lower = s.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        return parse_reg_list(inner.trim());
    }
    if lower.contains('-') && lower.starts_with("er") {
        return parse_reg_list(&lower);
    }
    match lower.as_str() {
        "ccr" => return Ok(Op::Ctrl(CtrlReg::Ccr)),
        "exr" => return Ok(Op::Ctrl(CtrlReg::Exr)),
        "mach" => return Ok(Op::Ctrl(CtrlReg::Mach)),
        "macl" => return Ok(Op::Ctrl(CtrlReg::Macl)),
        _ => {}
    }
    if let Some((reg_s, sz_s)) = lower.rsplit_once('.') {
        let size = match sz_s {
            "b" => Size::Byte,
            "w" => Size::Word,
            "l" => Size::Long,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let num = match size {
            Size::Byte => parse_reg8(reg_s)? & 7,
            Size::Word => parse_reg16(reg_s)? & 7,
            Size::Long => parse_reg32(reg_s)?,
        };
        return Ok(Op::SizedReg { num, size });
    }
    if let Ok(r) = parse_reg32(&lower) {
        return Ok(Op::Reg32(r));
    }
    if let Ok(r) = parse_reg8(&lower) {
        return Ok(Op::Reg8(r));
    }
    if let Ok(r) = parse_reg16(&lower) {
        return Ok(Op::Reg16(r));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn parse_reg_list(text: &str) -> Result<Op> {
    if let Some((a, b)) = text.split_once('-') {
        let first = parse_reg32(a.trim())?;
        let last = parse_reg32(b.trim())?;
        Ok(Op::RegList { first, last })
    } else {
        let r = parse_reg32(text)?;
        Ok(Op::RegList { first: r, last: r })
    }
}

fn parse_ea(text: &str) -> Result<Ea> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        let (disp_s, reg_s) = inner
            .split_once(',')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let (disp, width) = parse_sized_int(disp_s.trim())?;
        let reg_s = reg_s.trim();
        if let Some((r, sz_s)) = reg_s.rsplit_once('.') {
            let (idx, idx_sz) = match sz_s {
                "b" => (parse_reg8(r)? & 7, Size::Byte),
                "w" => (parse_reg16(r)? & 7, Size::Word),
                "l" => (parse_reg32(r)?, Size::Long),
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            return Ok(Ea::Idx {
                idx,
                idx_sz,
                disp,
                width,
            });
        }
        let base = if let Ok(r) = parse_reg32(reg_s) {
            r
        } else {
            parse_reg16(reg_s)? & 7
        };
        return Ok(Ea::Disp { base, disp, width });
    }
    if let Some(rest) = lower.strip_prefix('+')
        && let Ok(r) = parse_reg32(rest)
    {
        return Ok(Ea::PreInc(r));
    }
    if let Some(rest) = lower.strip_prefix('-')
        && let Ok(r) = parse_reg32(rest)
    {
        return Ok(Ea::PreDec(r));
    }
    if let Some(rest) = lower.strip_suffix('+') {
        return Ok(Ea::PostInc(parse_reg32(rest)?));
    }
    if let Some(rest) = lower.strip_suffix('-') {
        return Ok(Ea::PostDec(parse_reg32(rest)?));
    }
    if let Ok(r) = parse_reg32(&lower) {
        return Ok(Ea::RegInd(r));
    }
    let (addr, width) = parse_sized_int(&lower)?;
    Ok(Ea::Abs { addr, width })
}

fn parse_reg8(s: &str) -> Result<u8> {
    let bytes = s.as_bytes();
    if bytes.len() == 3 && bytes.first() == Some(&b'r') {
        let d = bytes.get(1).copied().unwrap_or(0);
        if (b'0'..=b'7').contains(&d) {
            let num = d - b'0';
            match bytes.get(2) {
                Some(b'h') => return Ok(num),
                Some(b'l') => return Ok(num + 8),
                _ => {}
            }
        }
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn parse_reg16(s: &str) -> Result<u8> {
    match s.as_bytes() {
        [b'r', d @ b'0'..=b'7'] => Ok(d - b'0'),
        [b'e', d @ b'0'..=b'7'] => Ok(d - b'0' + 8),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn parse_reg32(s: &str) -> Result<u8> {
    if s == "sp" {
        return Ok(7);
    }
    if let Some(rest) = s.strip_prefix("er")
        && rest.len() == 1
    {
        let d = rest.as_bytes().first().copied().unwrap_or(0);
        if (b'0'..=b'7').contains(&d) {
            return Ok(d - b'0');
        }
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn parse_sized_int(text: &str) -> Result<(i128, Option<u8>)> {
    let trimmed = text.trim();
    if let Some((val_s, width_s)) = trimmed.rsplit_once(':') {
        let val = parse_int(val_s)?;
        let width = width_s
            .trim()
            .parse::<u8>()
            .ok()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        Ok((val, Some(width)))
    } else {
        Ok((parse_int(trimmed)?, None))
    }
}

pub(crate) fn parse_int(text: &str) -> Result<i128> {
    let s = text
        .trim()
        .strip_prefix('#')
        .unwrap_or_else(|| text.trim())
        .trim();
    let (neg, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..).unwrap_or("")),
        Some(b'+') => (false, s.get(1..).unwrap_or("")),
        _ => (false, s),
    };
    let (radix, digits) = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))
        .map_or((10, rest), |hex| (16, hex));
    let val = i128::from_str_radix(digits, radix)
        .ok()
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(if neg { -val } else { val })
}

fn expect0(ops: &[Op]) -> Result<()> {
    if ops.is_empty() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn expect1(ops: &[Op]) -> Result<Op> {
    let [a] = *ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok(a)
}

fn expect2(ops: &[Op]) -> Result<(Op, Op)> {
    let [a, b] = *ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok((a, b))
}

fn append_be(out: &mut Vec<u8>, val: i128, width: usize) {
    let raw = val.cast_unsigned();
    for i in (0..width).rev() {
        let b = u8::try_from((raw >> (i * 8)) & 0xff).unwrap_or(0);
        out.push(b);
    }
}

enum DispWidth {
    W2(u8),
    W16,
    W32,
}

enum AbsWidth {
    W8,
    W16,
    W32,
}

enum IdxWidth {
    W16,
    W32,
}

fn resolve_disp_width(disp: i128, explicit: Option<u8>, sz: Size) -> Result<DispWidth> {
    let scale = sz.scale();
    let check_w2 = |d: i128| -> Result<DispWidth> {
        let step = u8::try_from(d / scale)
            .ok()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if d > 0 && d % scale == 0 && (1..=3).contains(&step) {
            Ok(DispWidth::W2(step))
        } else {
            Err(Error::new(ErrorKind::UnsupportedForm))
        }
    };
    match explicit {
        Some(2) => check_w2(disp),
        Some(16) => Ok(DispWidth::W16),
        Some(24 | 32) => Ok(DispWidth::W32),
        Some(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        None => {
            if disp > 0 && disp % scale == 0 && (1..=3).contains(&(disp / scale)) {
                check_w2(disp)
            } else if (-32768..=32767).contains(&disp) {
                Ok(DispWidth::W16)
            } else {
                Ok(DispWidth::W32)
            }
        }
    }
}

fn resolve_abs_width(addr: i128, explicit: Option<u8>) -> Result<AbsWidth> {
    match explicit {
        Some(8) => Ok(AbsWidth::W8),
        Some(16) => Ok(AbsWidth::W16),
        Some(24 | 32) => Ok(AbsWidth::W32),
        Some(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        None => {
            if (-32768..=65535).contains(&addr) {
                Ok(AbsWidth::W16)
            } else {
                Ok(AbsWidth::W32)
            }
        }
    }
}

fn resolve_idx_width(disp: i128, explicit: Option<u8>) -> Result<IdxWidth> {
    match explicit {
        Some(16) => Ok(IdxWidth::W16),
        Some(24 | 32) => Ok(IdxWidth::W32),
        Some(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        None => Ok(if (-32768..=32767).contains(&disp) {
            IdxWidth::W16
        } else {
            IdxWidth::W32
        }),
    }
}

const fn idx_code(idx_sz: Size) -> u8 {
    match idx_sz {
        Size::Byte => 1,
        Size::Word => 2,
        Size::Long => 3,
    }
}

/// Encodes the universal H8SX 1-byte EA descriptor + extension bytes (`0x0n`..`0xfn`).
fn encode_ea_byte(ea: Ea, sz: Size) -> Result<(u8, Vec<u8>)> {
    let mut ext = Vec::new();
    let code = match ea {
        Ea::RegInd(n) => n,
        Ea::Disp { base, disp, width } => match resolve_disp_width(disp, width, sz)? {
            DispWidth::W2(step) => (step << 4) | base,
            DispWidth::W16 => {
                append_be(&mut ext, disp, 2);
                0xc0 | base
            }
            DispWidth::W32 => {
                append_be(&mut ext, disp, 4);
                0xc8 | base
            }
        },
        Ea::Idx {
            idx,
            idx_sz,
            disp,
            width,
        } => {
            let hi = match idx_sz {
                Size::Byte => 0xd0,
                Size::Word => 0xe0,
                Size::Long => 0xf0,
            };
            match resolve_idx_width(disp, width)? {
                IdxWidth::W16 => {
                    append_be(&mut ext, disp, 2);
                    hi | idx
                }
                IdxWidth::W32 => {
                    append_be(&mut ext, disp, 4);
                    hi | 0x08 | idx
                }
            }
        }
        Ea::PostInc(n) => 0x80 | n,
        Ea::PreInc(n) => 0x90 | n,
        Ea::PostDec(n) => 0xa0 | n,
        Ea::PreDec(n) => 0xb0 | n,
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W16 => {
                append_be(&mut ext, addr, 2);
                0x40
            }
            AbsWidth::W32 => {
                append_be(&mut ext, addr, 4);
                0x48
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
    };
    Ok((code, ext))
}

/// Emits the H8SX single-EA RMW/destination prefix (used before unary ops, `#imm -> EA` byte,
/// `reg -> @er/@aa16/@aa32`, `addx`/`subx` `@ea`, etc.).
/// `ext_flag` is `0` for normal, `1` for `addx`/`subx` word/long RMW flag bit.
#[expect(
    clippy::too_many_lines,
    reason = "covers all H8SX effective-addressing modes for RMW prefixes"
)]
fn encode_rmw_prefix(ea: Ea, sz: Size, ext_flag: u8) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let sz_pfx: u8 = match sz {
        Size::Byte => 0x70,
        Size::Word => 0x50,
        Size::Long => 0x00,
    };
    let op_indirect = if sz == Size::Byte { 0x68 } else { 0x69 };
    let op_auto = if sz == Size::Byte { 0x6c } else { 0x6d };
    let op_d16 = if sz == Size::Byte { 0x6e } else { 0x6f };
    let op_abs = if sz == Size::Byte { 0x6a } else { 0x6b };

    match ea {
        Ea::RegInd(n) => match sz {
            Size::Byte => out.extend_from_slice(&[0x7d, (n << 4) | ext_flag]),
            Size::Word => out.extend_from_slice(&[0x7d, 0x80 | (n << 4) | ext_flag]),
            Size::Long => out.extend_from_slice(&[0x01, 0x04, 0x69, (n << 4) | 0x08 | ext_flag]),
        },
        Ea::Disp { base, disp, width } => match resolve_disp_width(disp, width, sz)? {
            DispWidth::W2(step) => {
                out.extend_from_slice(&[
                    0x01,
                    sz_pfx | (4 + step),
                    op_indirect,
                    (base << 4) | 0x08 | ext_flag,
                ]);
            }
            DispWidth::W16 => {
                out.extend_from_slice(&[
                    0x01,
                    sz_pfx | 0x04,
                    op_d16,
                    (base << 4) | 0x08 | ext_flag,
                ]);
                append_be(&mut out, disp, 2);
            }
            DispWidth::W32 => {
                let n_hi = if sz == Size::Long {
                    (base << 4) | 0x80
                } else {
                    base << 4
                };
                out.extend_from_slice(&[0x78, n_hi | 0x04, op_abs, 0x28 | ext_flag]);
                append_be(&mut out, disp, 4);
            }
        },
        Ea::Idx {
            idx,
            idx_sz,
            disp,
            width,
        } => {
            let ic = idx_code(idx_sz);
            match resolve_idx_width(disp, width)? {
                IdxWidth::W16 => {
                    out.extend_from_slice(&[
                        0x01,
                        sz_pfx | (4 + ic),
                        op_d16,
                        (idx << 4) | 0x08 | ext_flag,
                    ]);
                    append_be(&mut out, disp, 2);
                }
                IdxWidth::W32 => {
                    let n_hi = if sz == Size::Long {
                        (idx << 4) | 0x80
                    } else {
                        idx << 4
                    };
                    out.extend_from_slice(&[0x78, n_hi | (4 + ic), op_abs, 0x28 | ext_flag]);
                    append_be(&mut out, disp, 4);
                }
            }
        }
        Ea::PostInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_auto, (n << 4) | 0x08 | ext_flag]);
        }
        Ea::PreInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x05, op_auto, (n << 4) | 0x08 | ext_flag]);
        }
        Ea::PostDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x06, op_auto, (n << 4) | 0x08 | ext_flag]);
        }
        Ea::PreDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x07, op_auto, (n << 4) | 0x08 | ext_flag]);
        }
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W8 if sz == Size::Byte => {
                out.push(0x7f);
                append_be(&mut out, addr, 1);
            }
            AbsWidth::W16 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x04, 0x6b, 0x08 | ext_flag]);
                } else {
                    out.extend_from_slice(&[op_abs, 0x18 | ext_flag]);
                }
                append_be(&mut out, addr, 2);
            }
            AbsWidth::W32 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x04, 0x6b, 0x28 | ext_flag]);
                } else {
                    out.extend_from_slice(&[op_abs, 0x38 | ext_flag]);
                }
                append_be(&mut out, addr, 4);
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
    }
    Ok(out)
}

/// Emits the H8SX source-EA prefix for `EA1 -> EA2` binary ALU and `addx`/`subx` memory-to-memory.
/// `carry_bit` is `0` for `add`/`cmp`/`sub`/`or`/`xor`/`and` and `1` for `addx`/`subx`.
fn encode_ea1_prefix(ea: Ea, sz: Size, carry_bit: u8) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let sz_pfx: u8 = match sz {
        Size::Byte => 0x70,
        Size::Word => 0x50,
        Size::Long => 0x00,
    };
    let op_indirect = if sz == Size::Byte { 0x68 } else { 0x69 };
    let op_auto = if sz == Size::Byte { 0x6c } else { 0x6d };
    let op_d16 = if sz == Size::Byte { 0x6e } else { 0x6f };
    let op_abs = if sz == Size::Byte { 0x6a } else { 0x6b };
    let tag = 0x0c | carry_bit;

    match ea {
        Ea::RegInd(n) => {
            if carry_bit != 0 {
                out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_indirect, (n << 4) | tag]);
            } else {
                match sz {
                    Size::Byte => out.extend_from_slice(&[0x7c, (n << 4) | 0x05]),
                    Size::Word => out.extend_from_slice(&[0x7c, 0x80 | (n << 4) | 0x05]),
                    Size::Long => out.extend_from_slice(&[0x01, 0x04, 0x69, (n << 4) | 0x0c]),
                }
            }
        }
        Ea::Disp { base, disp, width } => match resolve_disp_width(disp, width, sz)? {
            DispWidth::W2(step) => {
                out.extend_from_slice(&[0x01, sz_pfx | (4 + step), op_indirect, (base << 4) | tag]);
            }
            DispWidth::W16 => {
                out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_d16, (base << 4) | tag]);
                append_be(&mut out, disp, 2);
            }
            DispWidth::W32 => {
                let n_hi = if sz == Size::Long {
                    (base << 4) | 0x80
                } else {
                    base << 4
                };
                out.extend_from_slice(&[0x78, n_hi | 0x04, op_abs, 0x2c | carry_bit]);
                append_be(&mut out, disp, 4);
            }
        },
        Ea::Idx {
            idx,
            idx_sz,
            disp,
            width,
        } => {
            let ic = idx_code(idx_sz);
            match resolve_idx_width(disp, width)? {
                IdxWidth::W16 => {
                    out.extend_from_slice(&[0x01, sz_pfx | (4 + ic), op_d16, (idx << 4) | tag]);
                    append_be(&mut out, disp, 2);
                }
                IdxWidth::W32 => {
                    let n_hi = if sz == Size::Long {
                        (idx << 4) | 0x80
                    } else {
                        idx << 4
                    };
                    out.extend_from_slice(&[0x78, n_hi | (4 + ic), op_abs, 0x2c | carry_bit]);
                    append_be(&mut out, disp, 4);
                }
            }
        }
        Ea::PostInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_auto, (n << 4) | tag]);
        }
        Ea::PreInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x05, op_auto, (n << 4) | tag]);
        }
        Ea::PostDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x06, op_auto, (n << 4) | tag]);
        }
        Ea::PreDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x07, op_auto, (n << 4) | tag]);
        }
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W16 => {
                if sz == Size::Long || carry_bit != 0 {
                    out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_abs, 0x0c | carry_bit]);
                } else {
                    out.extend_from_slice(&[op_abs, 0x15]);
                }
                append_be(&mut out, addr, 2);
            }
            AbsWidth::W32 => {
                if sz == Size::Long || carry_bit != 0 {
                    out.extend_from_slice(&[0x01, sz_pfx | 0x04, op_abs, 0x2c | carry_bit]);
                } else {
                    out.extend_from_slice(&[op_abs, 0x35]);
                }
                append_be(&mut out, addr, 4);
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
    }
    Ok(out)
}

/// Emits H8SX read-only memory prefix for `EA -> reg` (byte/word legacy-style `7c`, `7e`, `6a`/`6b`).
fn encode_read_prefix(ea: Ea, sz: Size, carry_bit: u8) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let sz_pfx: u8 = match sz {
        Size::Byte => 0x70,
        Size::Word => 0x50,
        Size::Long => 0x00,
    };
    let op_auto = if sz == Size::Byte { 0x6c } else { 0x6d };
    let op_abs = if sz == Size::Byte { 0x6a } else { 0x6b };
    match ea {
        Ea::RegInd(n) => match sz {
            Size::Byte => out.extend_from_slice(&[0x7c, (n << 4) | carry_bit]),
            Size::Word => out.extend_from_slice(&[0x7c, 0x80 | (n << 4) | carry_bit]),
            Size::Long => out.extend_from_slice(&[0x01, 0x04, 0x69, (n << 4) | carry_bit]),
        },
        Ea::PostDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x06, op_auto, (n << 4) | carry_bit]);
        }
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W8 if sz == Size::Byte => {
                out.push(0x7e);
                append_be(&mut out, addr, 1);
            }
            AbsWidth::W16 => {
                out.extend_from_slice(&[op_abs, 0x10 | carry_bit]);
                append_be(&mut out, addr, 2);
            }
            AbsWidth::W32 => {
                out.extend_from_slice(&[op_abs, 0x30 | carry_bit]);
                append_be(&mut out, addr, 4);
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn infer_alu_size(explicit: Option<Size>, ops: &[Op]) -> Result<Size> {
    if let Some(sz) = explicit {
        return Ok(sz);
    }
    for op in ops {
        match op {
            Op::Reg8(_) => return Ok(Size::Byte),
            Op::Reg16(_) => return Ok(Size::Word),
            Op::Reg32(_) => return Ok(Size::Long),
            _ => {}
        }
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_alu(op: AluOp, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let (src, dst) = expect2(ops)?;
    let sz = infer_alu_size(explicit_sz, ops)?;
    match sz {
        Size::Byte => encode_alu_byte(op, src, dst),
        Size::Word => encode_alu_word(op, src, dst),
        Size::Long => encode_alu_long(op, src, dst),
    }
}

fn encode_alu_byte(op: AluOp, src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, .. }, Op::Reg8(rd)) => {
            if op == AluOp::Sub {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            out.push(op.byte_imm_op() | rd);
            append_be(&mut out, val, 1);
        }
        (Op::Imm { val, .. }, Op::Mem(ea)) => {
            out.extend_from_slice(&encode_rmw_prefix(ea, Size::Byte, 0)?);
            out.push(op.byte_imm_op());
            append_be(&mut out, val, 1);
        }
        (Op::Reg8(rs), Op::Reg8(rd)) => {
            out.extend_from_slice(&[op.byte_rr_op(), (rs << 4) | rd]);
        }
        (Op::Reg8(rs), Op::Mem(ea)) => match ea {
            Ea::RegInd(_) | Ea::Abs { .. } => {
                out.extend_from_slice(&encode_rmw_prefix(ea, Size::Byte, 0)?);
                out.extend_from_slice(&[op.byte_rr_op(), rs << 4]);
            }
            _ => {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Byte)?;
                out.extend_from_slice(&[0x01, 0x79, ea_b, (op.code() << 4) | rs]);
                out.extend_from_slice(&ea_ext);
            }
        },
        (Op::Mem(ea), Op::Reg8(rd)) => match ea {
            Ea::RegInd(_) | Ea::Abs { .. } => {
                out.extend_from_slice(&encode_read_prefix(ea, Size::Byte, 0)?);
                out.extend_from_slice(&[op.byte_rr_op(), rd]);
            }
            _ => {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Byte)?;
                out.extend_from_slice(&[0x01, 0x7a, ea_b, (op.code() << 4) | rd]);
                out.extend_from_slice(&ea_ext);
            }
        },
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Byte, 0)?);
            let (ea2_b, ea2_ext) = encode_ea_byte(ea2, Size::Byte)?;
            out.extend_from_slice(&[ea2_b, op.code() << 4]);
            out.extend_from_slice(&ea2_ext);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn imm3_alu_opcode(op: AluOp, val: i128, width: Option<u8>) -> Option<(u8, u8)> {
    if width != Some(3) || !(1..=7).contains(&val) {
        return None;
    }
    let b0 = match op {
        AluOp::Add => 0x0a,
        AluOp::Sub => 0x1a,
        AluOp::Cmp => 0x1f,
        _ => return None,
    };
    Some((b0, u8::try_from(val).unwrap_or(0)))
}

fn encode_alu_word(op: AluOp, src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, width }, Op::Reg16(rd)) => {
            if let Some((b0, imm3)) = imm3_alu_opcode(op, val, width) {
                out.extend_from_slice(&[b0, (imm3 << 4) | rd]);
            } else {
                out.extend_from_slice(&[0x79, (op.code() << 4) | rd]);
                append_be(&mut out, val, 2);
            }
        }
        (Op::Imm { val, width }, Op::Mem(ea)) => {
            if let Some((b0, imm3)) = imm3_alu_opcode(op, val, width) {
                out.extend_from_slice(&encode_rmw_prefix(ea, Size::Word, 0)?);
                out.extend_from_slice(&[b0, imm3 << 4]);
            } else {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Word)?;
                out.extend_from_slice(&[0x01, 0x5e, ea_b, op.code() << 4]);
                out.extend_from_slice(&ea_ext);
                append_be(&mut out, val, 2);
            }
        }
        (Op::Reg16(rs), Op::Reg16(rd)) => {
            out.extend_from_slice(&[op.word_rr_op(), (rs << 4) | rd]);
        }
        (Op::Reg16(rs), Op::Mem(ea)) => match ea {
            Ea::RegInd(_) | Ea::Abs { .. } => {
                out.extend_from_slice(&encode_rmw_prefix(ea, Size::Word, 0)?);
                out.extend_from_slice(&[op.word_rr_op(), rs << 4]);
            }
            _ => {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Word)?;
                out.extend_from_slice(&[0x01, 0x59, ea_b, (op.code() << 4) | rs]);
                out.extend_from_slice(&ea_ext);
            }
        },
        (Op::Mem(ea), Op::Reg16(rd)) => match ea {
            Ea::RegInd(_) | Ea::Abs { .. } => {
                out.extend_from_slice(&encode_read_prefix(ea, Size::Word, 0)?);
                out.extend_from_slice(&[op.word_rr_op(), rd]);
            }
            _ => {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Word)?;
                out.extend_from_slice(&[0x01, 0x5a, ea_b, (op.code() << 4) | rd]);
                out.extend_from_slice(&ea_ext);
            }
        },
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Word, 0)?);
            let (ea2_b, ea2_ext) = encode_ea_byte(ea2, Size::Word)?;
            out.extend_from_slice(&[ea2_b, op.code() << 4]);
            out.extend_from_slice(&ea2_ext);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn use_long_imm16(val: i128, width: Option<u8>) -> bool {
    match width {
        Some(16) => true,
        Some(32) => false,
        _ => (0..=0xffff).contains(&val),
    }
}

fn encode_alu_long(op: AluOp, src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, width }, Op::Reg32(rd)) => {
            if let Some((b0, imm3)) = imm3_alu_opcode(op, val, width) {
                out.extend_from_slice(&[b0, 0x80 | (imm3 << 4) | 0x08 | rd]);
            } else if use_long_imm16(val, width) {
                out.extend_from_slice(&[0x7a, (op.code() << 4) | 0x08 | rd]);
                append_be(&mut out, val, 2);
            } else {
                out.extend_from_slice(&[0x7a, (op.code() << 4) | rd]);
                append_be(&mut out, val, 4);
            }
        }
        (Op::Imm { val, width }, Op::Mem(ea)) => {
            if let Some((b0, imm3)) = imm3_alu_opcode(op, val, width) {
                out.extend_from_slice(&encode_rmw_prefix(ea, Size::Long, 0)?);
                out.extend_from_slice(&[b0, 0x80 | (imm3 << 4) | 0x08]);
            } else {
                let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Long)?;
                if use_long_imm16(val, width) {
                    out.extend_from_slice(&[0x01, 0x0e, ea_b, op.code() << 4]);
                    out.extend_from_slice(&ea_ext);
                    append_be(&mut out, val, 2);
                } else {
                    out.extend_from_slice(&[0x01, 0x0e, ea_b, (op.code() << 4) | 0x08]);
                    out.extend_from_slice(&ea_ext);
                    append_be(&mut out, val, 4);
                }
            }
        }
        (Op::Reg32(rs), Op::Reg32(rd)) => match op {
            AluOp::Add => out.extend_from_slice(&[0x0a, 0x80 | (rs << 4) | rd]),
            AluOp::Sub => out.extend_from_slice(&[0x1a, 0x80 | (rs << 4) | rd]),
            AluOp::Cmp => out.extend_from_slice(&[0x1f, 0x80 | (rs << 4) | rd]),
            AluOp::Or => out.extend_from_slice(&[0x01, 0xf0, 0x64, (rs << 4) | rd]),
            AluOp::Xor => out.extend_from_slice(&[0x01, 0xf0, 0x65, (rs << 4) | rd]),
            AluOp::And => out.extend_from_slice(&[0x01, 0xf0, 0x66, (rs << 4) | rd]),
        },
        (Op::Reg32(rs), Op::Mem(ea)) => {
            let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Long)?;
            out.extend_from_slice(&[0x01, 0x09, ea_b, (op.code() << 4) | rs]);
            out.extend_from_slice(&ea_ext);
        }
        (Op::Mem(ea), Op::Reg32(rd)) => {
            let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Long)?;
            out.extend_from_slice(&[0x01, 0x0a, ea_b, (op.code() << 4) | rd]);
            out.extend_from_slice(&ea_ext);
        }
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Long, 0)?);
            let (ea2_b, ea2_ext) = encode_ea_byte(ea2, Size::Long)?;
            out.extend_from_slice(&[ea2_b, op.code() << 4]);
            out.extend_from_slice(&ea2_ext);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_mov(explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let (src, dst) = expect2(ops)?;
    let sz = infer_alu_size(explicit_sz, ops)?;
    match sz {
        Size::Byte => encode_mov_byte(src, dst),
        Size::Word => encode_mov_word(src, dst),
        Size::Long => encode_mov_long(src, dst),
    }
}

fn encode_mov_byte(src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, .. }, Op::Reg8(rd)) => {
            out.push(0xf0 | rd);
            append_be(&mut out, val, 1);
        }
        (Op::Imm { val, width }, Op::Mem(ea)) => {
            if width == Some(4)
                && (0..=15).contains(&val)
                && let Ea::Abs { addr, width: aw } = ea
            {
                let imm4 = u8::try_from(val).unwrap_or(0);
                match resolve_abs_width(addr, aw)? {
                    AbsWidth::W16 => {
                        out.extend_from_slice(&[0x6a, 0xd0 | imm4]);
                        append_be(&mut out, addr, 2);
                        return Ok(out);
                    }
                    AbsWidth::W32 => {
                        out.extend_from_slice(&[0x6a, 0xf0 | imm4]);
                        append_be(&mut out, addr, 4);
                        return Ok(out);
                    }
                    AbsWidth::W8 => {}
                }
            }
            let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Byte)?;
            out.extend_from_slice(&[0x01, 0x7d, ea_b]);
            append_be(&mut out, val, 1);
            out.extend_from_slice(&ea_ext);
        }
        (Op::Reg8(rs), Op::Reg8(rd)) => {
            out.extend_from_slice(&[0x0c, (rs << 4) | rd]);
        }
        (Op::Mem(ea), Op::Reg8(rd)) => encode_mov_load(ea, rd, Size::Byte, &mut out)?,
        (Op::Reg8(rs), Op::Mem(ea)) => encode_mov_store(rs, ea, Size::Byte, &mut out)?,
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            let (b1, ext1) = encode_ea_byte(ea1, Size::Byte)?;
            let (b2, ext2) = encode_ea_byte(ea2, Size::Byte)?;
            out.extend_from_slice(&[0x01, 0x78, b1, b2]);
            out.extend_from_slice(&ext1);
            out.extend_from_slice(&ext2);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_mov_word(src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, width }, Op::Reg16(rd)) => {
            let use_short = matches!(width, None | Some(3)) && (1..=7).contains(&val);
            if use_short {
                let imm3 = u8::try_from(val).unwrap_or(0);
                out.extend_from_slice(&[0x0f, (imm3 << 4) | rd]);
            } else {
                out.extend_from_slice(&[0x79, rd]);
                append_be(&mut out, val, 2);
            }
        }
        (Op::Imm { val, width }, Op::Mem(ea)) => {
            if width == Some(4)
                && (0..=15).contains(&val)
                && let Ea::Abs { addr, width: aw } = ea
            {
                let imm4 = u8::try_from(val).unwrap_or(0);
                match resolve_abs_width(addr, aw)? {
                    AbsWidth::W16 => {
                        out.extend_from_slice(&[0x6b, 0xd0 | imm4]);
                        append_be(&mut out, addr, 2);
                        return Ok(out);
                    }
                    AbsWidth::W32 => {
                        out.extend_from_slice(&[0x6b, 0xf0 | imm4]);
                        append_be(&mut out, addr, 4);
                        return Ok(out);
                    }
                    AbsWidth::W8 => {}
                }
            }
            let use_imm8 = match width {
                Some(8) => true,
                Some(16) => false,
                _ => (0..=0xff).contains(&val),
            };
            let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Word)?;
            if use_imm8 {
                out.extend_from_slice(&[0x01, 0x5d, ea_b]);
                append_be(&mut out, val, 1);
            } else {
                out.extend_from_slice(&[0x79, 0x74]);
                append_be(&mut out, val, 2);
                out.extend_from_slice(&[ea_b, 0x00]);
            }
            out.extend_from_slice(&ea_ext);
        }
        (Op::Reg16(rs), Op::Reg16(rd)) => {
            out.extend_from_slice(&[0x0d, (rs << 4) | rd]);
        }
        (Op::Mem(ea), Op::Reg16(rd)) => encode_mov_load(ea, rd, Size::Word, &mut out)?,
        (Op::Reg16(rs), Op::Mem(ea)) => encode_mov_store(rs, ea, Size::Word, &mut out)?,
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            let (b1, ext1) = encode_ea_byte(ea1, Size::Word)?;
            let (b2, ext2) = encode_ea_byte(ea2, Size::Word)?;
            out.extend_from_slice(&[0x01, 0x58, b1, b2]);
            out.extend_from_slice(&ext1);
            out.extend_from_slice(&ext2);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_mov_long(src: Op, dst: Op) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (Op::Imm { val, width }, Op::Reg32(rd)) => {
            if width == Some(3) && (1..=7).contains(&val) {
                let imm3 = u8::try_from(val).unwrap_or(0);
                out.extend_from_slice(&[0x0f, 0x80 | (imm3 << 4) | 0x08 | rd]);
            } else if use_long_imm16(val, width) {
                out.extend_from_slice(&[0x7a, 0x08 | rd]);
                append_be(&mut out, val, 2);
            } else {
                out.extend_from_slice(&[0x7a, rd]);
                append_be(&mut out, val, 4);
            }
        }
        (Op::Imm { val, width }, Op::Mem(ea)) => {
            let (ea_b, ea_ext) = encode_ea_byte(ea, Size::Long)?;
            let use_imm8 = match width {
                Some(8) => true,
                Some(16 | 32) => false,
                _ => (0..=0xff).contains(&val),
            };
            if use_imm8 {
                out.extend_from_slice(&[0x01, 0x0d, ea_b]);
                append_be(&mut out, val, 1);
            } else if use_long_imm16(val, width) {
                out.extend_from_slice(&[0x7a, 0x7c]);
                append_be(&mut out, val, 2);
                out.extend_from_slice(&[ea_b, 0x00]);
            } else {
                out.extend_from_slice(&[0x7a, 0x74]);
                append_be(&mut out, val, 4);
                out.extend_from_slice(&[ea_b, 0x00]);
            }
            out.extend_from_slice(&ea_ext);
        }
        (Op::Reg32(rs), Op::Reg32(rd)) => {
            out.extend_from_slice(&[0x0f, 0x80 | (rs << 4) | rd]);
        }
        (Op::Mem(ea), Op::Reg32(rd)) => encode_mov_load(ea, rd, Size::Long, &mut out)?,
        (Op::Reg32(rs), Op::Mem(ea)) => encode_mov_store(rs, ea, Size::Long, &mut out)?,
        (Op::Mem(ea1), Op::Mem(ea2)) => {
            let (b1, ext1) = encode_ea_byte(ea1, Size::Long)?;
            let (b2, ext2) = encode_ea_byte(ea2, Size::Long)?;
            out.extend_from_slice(&[0x01, 0x08, b1, b2]);
            out.extend_from_slice(&ext1);
            out.extend_from_slice(&ext2);
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_mov_load(ea: Ea, rd: u8, sz: Size, out: &mut Vec<u8>) -> Result<()> {
    let sz_pfx: u8 = match sz {
        Size::Byte => 0x70,
        Size::Word => 0x50,
        Size::Long => 0x00,
    };
    let op_indirect = if sz == Size::Byte { 0x68 } else { 0x69 };
    let op_auto = if sz == Size::Byte { 0x6c } else { 0x6d };
    let op_d16 = if sz == Size::Byte { 0x6e } else { 0x6f };
    let op_abs = if sz == Size::Byte { 0x6a } else { 0x6b };

    match ea {
        Ea::RegInd(n) => {
            if sz == Size::Long {
                out.extend_from_slice(&[0x01, 0x00]);
            }
            out.extend_from_slice(&[op_indirect, (n << 4) | rd]);
        }
        Ea::Disp { base, disp, width } => match resolve_disp_width(disp, width, sz)? {
            DispWidth::W2(step) => {
                out.extend_from_slice(&[0x01, sz_pfx | step, op_indirect, (base << 4) | rd]);
            }
            DispWidth::W16 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_d16, (base << 4) | rd]);
                append_be(out, disp, 2);
            }
            DispWidth::W32 => {
                let n_hi = if sz == Size::Long {
                    (base << 4) | 0x80
                } else {
                    base << 4
                };
                out.extend_from_slice(&[0x78, n_hi, op_abs, 0x20 | rd]);
                append_be(out, disp, 4);
            }
        },
        Ea::Idx {
            idx,
            idx_sz,
            disp,
            width,
        } => {
            let ic = idx_code(idx_sz);
            match resolve_idx_width(disp, width)? {
                IdxWidth::W16 => {
                    out.extend_from_slice(&[0x01, sz_pfx | ic, op_d16, (idx << 4) | rd]);
                    append_be(out, disp, 2);
                }
                IdxWidth::W32 => {
                    let n_hi = if sz == Size::Long {
                        (idx << 4) | 0x80
                    } else {
                        idx << 4
                    };
                    out.extend_from_slice(&[0x78, n_hi | ic, op_abs, 0x20 | rd]);
                    append_be(out, disp, 4);
                }
            }
        }
        Ea::PostInc(n) => {
            if sz == Size::Long {
                out.extend_from_slice(&[0x01, 0x00]);
            }
            out.extend_from_slice(&[op_auto, (n << 4) | rd]);
        }
        Ea::PreInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x01, op_auto, (n << 4) | rd]);
        }
        Ea::PostDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x02, op_auto, (n << 4) | rd]);
        }
        Ea::PreDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x03, op_auto, (n << 4) | rd]);
        }
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W8 if sz == Size::Byte => {
                out.push(0x20 | rd);
                append_be(out, addr, 1);
            }
            AbsWidth::W16 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_abs, rd]);
                append_be(out, addr, 2);
            }
            AbsWidth::W32 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_abs, 0x20 | rd]);
                append_be(out, addr, 4);
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
    }
    Ok(())
}

fn encode_mov_store(rs: u8, ea: Ea, sz: Size, out: &mut Vec<u8>) -> Result<()> {
    let sz_pfx: u8 = match sz {
        Size::Byte => 0x70,
        Size::Word => 0x50,
        Size::Long => 0x00,
    };
    let op_indirect = if sz == Size::Byte { 0x68 } else { 0x69 };
    let op_auto = if sz == Size::Byte { 0x6c } else { 0x6d };
    let op_d16 = if sz == Size::Byte { 0x6e } else { 0x6f };
    let op_abs = if sz == Size::Byte { 0x6a } else { 0x6b };

    match ea {
        Ea::RegInd(n) => {
            if sz == Size::Long {
                out.extend_from_slice(&[0x01, 0x00]);
            }
            out.extend_from_slice(&[op_indirect, 0x80 | (n << 4) | rs]);
        }
        Ea::Disp { base, disp, width } => match resolve_disp_width(disp, width, sz)? {
            DispWidth::W2(step) => {
                out.extend_from_slice(&[0x01, sz_pfx | step, op_indirect, 0x80 | (base << 4) | rs]);
            }
            DispWidth::W16 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_d16, 0x80 | (base << 4) | rs]);
                append_be(out, disp, 2);
            }
            DispWidth::W32 => {
                let n_hi = if sz == Size::Long {
                    (base << 4) | 0x80
                } else {
                    base << 4
                };
                out.extend_from_slice(&[0x78, n_hi, op_abs, 0xa0 | rs]);
                append_be(out, disp, 4);
            }
        },
        Ea::Idx {
            idx,
            idx_sz,
            disp,
            width,
        } => {
            let ic = idx_code(idx_sz);
            match resolve_idx_width(disp, width)? {
                IdxWidth::W16 => {
                    out.extend_from_slice(&[0x01, sz_pfx | ic, op_d16, 0x80 | (idx << 4) | rs]);
                    append_be(out, disp, 2);
                }
                IdxWidth::W32 => {
                    let n_hi = if sz == Size::Long {
                        (idx << 4) | 0x80
                    } else {
                        idx << 4
                    };
                    out.extend_from_slice(&[0x78, n_hi | ic, op_abs, 0xa0 | rs]);
                    append_be(out, disp, 4);
                }
            }
        }
        Ea::PreDec(n) => {
            if sz == Size::Long {
                out.extend_from_slice(&[0x01, 0x00]);
            }
            out.extend_from_slice(&[op_auto, 0x80 | (n << 4) | rs]);
        }
        Ea::PostDec(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x01, op_auto, 0x80 | (n << 4) | rs]);
        }
        Ea::PreInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x02, op_auto, 0x80 | (n << 4) | rs]);
        }
        Ea::PostInc(n) => {
            out.extend_from_slice(&[0x01, sz_pfx | 0x03, op_auto, 0x80 | (n << 4) | rs]);
        }
        Ea::Abs { addr, width } => match resolve_abs_width(addr, width)? {
            AbsWidth::W8 if sz == Size::Byte => {
                out.push(0x30 | rs);
                append_be(out, addr, 1);
            }
            AbsWidth::W16 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_abs, 0x80 | rs]);
                append_be(out, addr, 2);
            }
            AbsWidth::W32 => {
                if sz == Size::Long {
                    out.extend_from_slice(&[0x01, 0x00]);
                }
                out.extend_from_slice(&[op_abs, 0xa0 | rs]);
                append_be(out, addr, 4);
            }
            AbsWidth::W8 => return Err(Error::new(ErrorKind::UnsupportedForm)),
        },
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "covers byte, word, and long H8SX ADDX/SUBX register and memory combinations"
)]
fn encode_addx_subx(is_add: bool, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let (src, dst) = expect2(ops)?;
    let sz = infer_alu_size(explicit_sz, ops)?;
    let alu_code = if is_add { 1_u8 } else { 3_u8 };
    let mut out = Vec::new();
    match sz {
        Size::Byte => {
            let imm_op = if is_add { 0x90 } else { 0xb0 };
            let rr_op = if is_add { 0x0e } else { 0x1e };
            match (src, dst) {
                (Op::Imm { val, .. }, Op::Reg8(rd)) => {
                    out.push(imm_op | rd);
                    append_be(&mut out, val, 1);
                }
                (Op::Imm { val, .. }, Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Byte, 0)?);
                    out.push(imm_op);
                    append_be(&mut out, val, 1);
                }
                (Op::Reg8(rs), Op::Reg8(rd)) => {
                    out.extend_from_slice(&[rr_op, (rs << 4) | rd]);
                }
                (Op::Reg8(rs), Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Byte, 0)?);
                    out.extend_from_slice(&[rr_op, rs << 4]);
                }
                (Op::Mem(ea), Op::Reg8(rd)) => {
                    out.extend_from_slice(&encode_read_prefix(ea, Size::Byte, 0)?);
                    out.extend_from_slice(&[rr_op, rd]);
                }
                (Op::Mem(ea1), Op::Mem(ea2)) => {
                    out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Byte, 1)?);
                    let (b2, ext2) = encode_ea_byte(ea2, Size::Byte)?;
                    out.extend_from_slice(&[b2, alu_code << 4]);
                    out.extend_from_slice(&ext2);
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            }
        }
        Size::Word => {
            let rr_op = if is_add { 0x09 } else { 0x19 };
            match (src, dst) {
                (Op::Imm { val, .. }, Op::Reg16(rd)) => {
                    out.extend_from_slice(&[0x01, 0x51, 0x79, (alu_code << 4) | rd]);
                    append_be(&mut out, val, 2);
                }
                (Op::Imm { val, .. }, Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Word, 1)?);
                    out.extend_from_slice(&[0x79, alu_code << 4]);
                    append_be(&mut out, val, 2);
                }
                (Op::Reg16(rs), Op::Reg16(rd)) => {
                    out.extend_from_slice(&[0x01, 0x51, rr_op, (rs << 4) | rd]);
                }
                (Op::Reg16(rs), Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Word, 1)?);
                    out.extend_from_slice(&[rr_op, rs << 4]);
                }
                (Op::Mem(ea), Op::Reg16(rd)) => {
                    out.extend_from_slice(&encode_read_prefix(ea, Size::Word, 1)?);
                    out.extend_from_slice(&[rr_op, rd]);
                }
                (Op::Mem(ea1), Op::Mem(ea2)) => {
                    out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Word, 1)?);
                    let (b2, ext2) = encode_ea_byte(ea2, Size::Word)?;
                    out.extend_from_slice(&[b2, alu_code << 4]);
                    out.extend_from_slice(&ext2);
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            }
        }
        Size::Long => {
            let rr_op = if is_add { 0x0a } else { 0x1a };
            match (src, dst) {
                (Op::Imm { val, .. }, Op::Reg32(rd)) => {
                    out.extend_from_slice(&[0x01, 0x01, 0x7a, (alu_code << 4) | rd]);
                    append_be(&mut out, val, 4);
                }
                (Op::Imm { val, .. }, Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Long, 1)?);
                    out.extend_from_slice(&[0x7a, alu_code << 4]);
                    append_be(&mut out, val, 4);
                }
                (Op::Reg32(rs), Op::Reg32(rd)) => {
                    out.extend_from_slice(&[0x01, 0x01, rr_op, 0x80 | (rs << 4) | rd]);
                }
                (Op::Reg32(rs), Op::Mem(ea)) => {
                    out.extend_from_slice(&encode_rmw_prefix(ea, Size::Long, 1)?);
                    out.extend_from_slice(&[rr_op, 0x80 | (rs << 4)]);
                }
                (Op::Mem(ea), Op::Reg32(rd)) => {
                    out.extend_from_slice(&encode_read_prefix(ea, Size::Long, 1)?);
                    out.extend_from_slice(&[rr_op, 0x80 | rd]);
                }
                (Op::Mem(ea1), Op::Mem(ea2)) => {
                    out.extend_from_slice(&encode_ea1_prefix(ea1, Size::Long, 1)?);
                    let (b2, ext2) = encode_ea_byte(ea2, Size::Long)?;
                    out.extend_from_slice(&[b2, alu_code << 4]);
                    out.extend_from_slice(&ext2);
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            }
        }
    }
    Ok(out)
}

fn encode_adds_subs(op_byte: u8, _sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }, Op::Reg32(rd)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let hi = match val {
        1 => 0x00_u8,
        2 => 0x80_u8,
        4 => 0x90_u8,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(vec![op_byte, hi | rd])
}

fn encode_inc_dec(b_op: u8, wl_op: u8, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    match *ops {
        [Op::Reg8(rd)] if matches!(explicit_sz, None | Some(Size::Byte)) => Ok(vec![b_op, rd]),
        [Op::Imm { val, .. }, Op::Reg16(rd)] if matches!(explicit_sz, None | Some(Size::Word)) => {
            let hi = match val {
                1 => 0x50,
                2 => 0xd0,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            Ok(vec![wl_op, hi | rd])
        }
        [Op::Imm { val, .. }, Op::Reg32(rd)] if matches!(explicit_sz, None | Some(Size::Long)) => {
            let hi = match val {
                1 => 0x70,
                2 => 0xf0,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            Ok(vec![wl_op, hi | rd])
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_daa_das(op_byte: u8, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    if !matches!(explicit_sz, None | Some(Size::Byte)) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let [Op::Reg8(rd)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    Ok(vec![op_byte, rd])
}

fn encode_unary_17(base_lo: u8, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let dst = expect1(ops)?;
    let sz = infer_alu_size(explicit_sz, ops)?;
    let sz_bits = match sz {
        Size::Byte => 0x00,
        Size::Word => 0x10,
        Size::Long => 0x30,
    };
    match dst {
        Op::Reg8(rd) if sz == Size::Byte => Ok(vec![0x17, base_lo | sz_bits | rd]),
        Op::Reg16(rd) if sz == Size::Word => Ok(vec![0x17, base_lo | sz_bits | rd]),
        Op::Reg32(rd) if sz == Size::Long => Ok(vec![0x17, base_lo | sz_bits | rd]),
        Op::Mem(ea) => {
            let mut out = encode_rmw_prefix(ea, sz, 0)?;
            out.extend_from_slice(&[0x17, base_lo | sz_bits]);
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_ext(signed: bool, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let (count, dst) = match *ops {
        [dst] => (1_i128, dst),
        [Op::Imm { val, .. }, dst] => (val, dst),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let sz = infer_alu_size(explicit_sz, &[dst])?;
    let base = if signed { 0xd0_u8 } else { 0x50_u8 };
    let b1 = match (sz, count) {
        (Size::Word, 1) => base,
        (Size::Long, 1) => base + 0x20,
        (Size::Long, 2) => base + 0x10,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    match dst {
        Op::Reg16(rd) if sz == Size::Word => Ok(vec![0x17, b1 | rd]),
        Op::Reg32(rd) if sz == Size::Long => Ok(vec![0x17, b1 | rd]),
        Op::Mem(ea) => {
            let mut out = encode_rmw_prefix(ea, sz, 0)?;
            out.extend_from_slice(&[0x17, b1]);
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_shift(
    op_byte: u8,
    high_bit: bool,
    allow_4_8_16: bool,
    explicit_sz: Option<Size>,
    ops: &[Op],
) -> Result<Vec<u8>> {
    let (count_op, dst) = match *ops {
        [dst] => (None, dst),
        [cnt, dst] => (Some(cnt), dst),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let sz = infer_alu_size(explicit_sz, &[dst])?;
    let hi = if high_bit { 0x80_u8 } else { 0x00_u8 };
    let base_sz_bits = match sz {
        Size::Byte => 0x00_u8,
        Size::Word => 0x10_u8,
        Size::Long => 0x30_u8,
    };

    match count_op {
        None
        | Some(Op::Imm {
            val: 1,
            width: None,
        }) => emit_shift_target(op_byte, hi | base_sz_bits, sz, dst),
        Some(Op::Imm {
            val: 2,
            width: None,
        }) => emit_shift_target(op_byte, hi | base_sz_bits | 0x40, sz, dst),
        Some(Op::Imm {
            val: 4,
            width: None,
        }) if allow_4_8_16 => {
            let b1 = match sz {
                Size::Byte => 0xa0,
                Size::Word => 0x20,
                Size::Long => 0x38,
            };
            emit_shift_target(op_byte, b1, sz, dst)
        }
        Some(Op::Imm {
            val: 8,
            width: None,
        }) if allow_4_8_16 && sz != Size::Byte => {
            let b1 = if sz == Size::Word { 0x60 } else { 0x78 };
            emit_shift_target(op_byte, b1, sz, dst)
        }
        Some(Op::Imm {
            val: 16,
            width: None,
        }) if allow_4_8_16 && sz == Size::Long => emit_shift_target(op_byte, 0xf8, sz, dst),
        Some(Op::Imm { val, .. }) => {
            let imm5 = u8::try_from(val)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            if imm5 > 31 {
                return Err(Error::new(ErrorKind::Backend));
            }
            let rd = extract_reg_num(dst, sz)?;
            Ok(vec![0x03, 0x80 | imm5, op_byte, hi | base_sz_bits | rd])
        }
        Some(Op::Reg8(rs)) => {
            let rd = extract_reg_num(dst, sz)?;
            Ok(vec![
                0x78,
                (rs << 4) | 0x08,
                op_byte,
                hi | base_sz_bits | rd,
            ])
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn extract_reg_num(op: Op, sz: Size) -> Result<u8> {
    match (sz, op) {
        (Size::Byte, Op::Reg8(r)) | (Size::Word, Op::Reg16(r)) | (Size::Long, Op::Reg32(r)) => {
            Ok(r)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn emit_shift_target(op_byte: u8, b1: u8, sz: Size, dst: Op) -> Result<Vec<u8>> {
    match dst {
        Op::Reg8(r) if sz == Size::Byte => Ok(vec![op_byte, b1 | r]),
        Op::Reg16(r) if sz == Size::Word => Ok(vec![op_byte, b1 | r]),
        Op::Reg32(r) if sz == Size::Long => Ok(vec![op_byte, b1 | r]),
        Op::Mem(ea) => {
            let mut out = encode_rmw_prefix(ea, sz, 0)?;
            out.extend_from_slice(&[op_byte, b1]);
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bit_op(
    imm_op: u8,
    reg_op: Option<u8>,
    is_rmw: bool,
    cond_lo: u8,
    ops: &[Op],
) -> Result<Vec<u8>> {
    let (bit_op, dst) = expect2(ops)?;
    let (op_b, hi_nibble) = match bit_op {
        Op::Imm { val, .. } => {
            let b = u8::try_from(val)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            if b > 7 {
                return Err(Error::new(ErrorKind::Backend));
            }
            (imm_op, b << 4)
        }
        Op::Reg8(rn) => {
            let rop = reg_op.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            (rop, rn << 4)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    match dst {
        Op::Reg8(rd) if cond_lo == 0 => Ok(vec![op_b, hi_nibble | rd]),
        Op::Mem(ea) => {
            let mut out = if is_rmw {
                encode_rmw_prefix(ea, Size::Byte, 0)?
            } else {
                encode_read_prefix(ea, Size::Byte, 0)?
            };
            out.extend_from_slice(&[op_b, hi_nibble | cond_lo]);
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bit_imm_only(op_b: u8, inv_bit: u8, is_rmw: bool, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }, dst] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let b = u8::try_from(val)
        .ok()
        .ok_or(Error::new(ErrorKind::Backend))?;
    if b > 7 {
        return Err(Error::new(ErrorKind::Backend));
    }
    let hi = inv_bit | (b << 4);
    match dst {
        Op::Reg8(rd) => Ok(vec![op_b, hi | rd]),
        Op::Mem(ea) => {
            let mut out = if is_rmw {
                encode_rmw_prefix(ea, Size::Byte, 0)?
            } else {
                encode_read_prefix(ea, Size::Byte, 0)?
            };
            out.extend_from_slice(&[op_b, hi]);
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bit_z(op_b: u8, flags: u8, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }, Op::Mem(ea)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let b = u8::try_from(val)
        .ok()
        .ok_or(Error::new(ErrorKind::Backend))?;
    if b > 7 {
        return Err(Error::new(ErrorKind::Backend));
    }
    let mut out = encode_rmw_prefix(ea, Size::Byte, 0)?;
    out.extend_from_slice(&[op_b, (b << 4) | flags]);
    Ok(out)
}

fn encode_bfld(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }, Op::Mem(ea), Op::Reg8(rd)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let mut out = encode_read_prefix(ea, Size::Byte, 0)?;
    out.push(0xf0 | rd);
    append_be(&mut out, val, 1);
    Ok(out)
}

fn encode_bfst(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Reg8(rs), Op::Imm { val, .. }, Op::Mem(ea)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let mut out = encode_rmw_prefix(ea, Size::Byte, 0)?;
    out.push(0xf0 | rs);
    append_be(&mut out, val, 1);
    Ok(out)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "models the four orthogonal H8SX mul/div opcode bits (div, signed, extended, upper)"
)]
fn encode_mul_div(
    is_div: bool,
    is_signed: bool,
    is_extended: bool,
    is_upper: bool,
    explicit_sz: Option<Size>,
    ops: &[Op],
) -> Result<Vec<u8>> {
    let (src, dst) = expect2(ops)?;
    let pfx_base = if is_div { 0xd0_u8 } else { 0xc0_u8 };
    let op_base = if is_div { 0x51_u8 } else { 0x50_u8 };

    if is_extended {
        // mulxu/mulxs/divxu/divxs: .b (src8/imm4 -> r16) or .w (src16/imm4 -> er32)
        let (is_word, rd) = match dst {
            Op::Reg16(r) if matches!(explicit_sz, None | Some(Size::Byte)) => (false, r),
            Op::Reg32(r) if matches!(explicit_sz, None | Some(Size::Word)) => (true, r),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let op_b = op_base + if is_word { 2 } else { 0 };
        match src {
            Op::Imm { val, .. } => {
                let imm4 = u8::try_from(val).unwrap_or(0);
                let pfx_lo = if is_signed { 0x04 } else { 0x0c };
                Ok(vec![0x01, pfx_base | pfx_lo, op_b, (imm4 << 4) | rd])
            }
            Op::Reg8(rs) if !is_word => {
                if is_signed {
                    Ok(vec![0x01, pfx_base, op_b, (rs << 4) | rd])
                } else {
                    Ok(vec![op_b, (rs << 4) | rd])
                }
            }
            Op::Reg16(rs) if is_word => {
                if is_signed {
                    Ok(vec![0x01, pfx_base, op_b, (rs << 4) | rd])
                } else {
                    Ok(vec![op_b, (rs << 4) | rd])
                }
            }
            _ => Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    } else {
        // mulu/muls/mulu/u/muls/u/divu/divs: .w (src16/imm4 -> r16) or .l (src32/imm4 -> er32)
        let (is_long, rd) = match dst {
            Op::Reg16(r) if matches!(explicit_sz, None | Some(Size::Word)) && !is_upper => {
                (false, r)
            }
            Op::Reg32(r) if matches!(explicit_sz, None | Some(Size::Long)) => (true, r),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let op_b = op_base + if is_long { 2 } else { 0 };
        let u_bit = u8::from(is_upper);
        let sign_bit = if is_signed { 0x00 } else { 0x08 };
        match src {
            Op::Imm { val, .. } => {
                let imm4 = u8::try_from(val).unwrap_or(0);
                Ok(vec![
                    0x01,
                    pfx_base | sign_bit | 0x06 | u_bit,
                    op_b,
                    (imm4 << 4) | rd,
                ])
            }
            Op::Reg16(rs) if !is_long => Ok(vec![
                0x01,
                pfx_base | sign_bit | 0x02 | u_bit,
                op_b,
                (rs << 4) | rd,
            ]),
            Op::Reg32(rs) if is_long => Ok(vec![
                0x01,
                pfx_base | sign_bit | 0x02 | u_bit,
                op_b,
                (rs << 4) | rd,
            ]),
            _ => Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
}

fn encode_mac(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Mem(Ea::PostInc(r1)), Op::Mem(Ea::PostInc(r2))] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    Ok(vec![0x01, 0x60, 0x6d, (r1 << 4) | r2])
}

fn encode_ldmac(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Reg32(rs), Op::Ctrl(c)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let hi = match c {
        CtrlReg::Mach => 0x20,
        CtrlReg::Macl => 0x30,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(vec![0x03, hi | rs])
}

fn encode_stmac(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Ctrl(c), Op::Reg32(rd)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let hi = match c {
        CtrlReg::Mach => 0x20,
        CtrlReg::Macl => 0x30,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(vec![0x02, hi | rd])
}

fn encode_ctrl_imm(op_b: u8, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }, Op::Ctrl(c)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let mut out = Vec::new();
    match c {
        CtrlReg::Ccr => {}
        CtrlReg::Exr => out.extend_from_slice(&[0x01, 0x41]),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    out.push(op_b);
    append_be(&mut out, val, 1);
    Ok(out)
}

fn encode_ldc(_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let [src, Op::Ctrl(c)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let ctrl_idx = match c {
        CtrlReg::Ccr => 0x00_u8,
        CtrlReg::Exr => 0x01_u8,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let mut out = Vec::new();
    match src {
        Op::Imm { val, .. } => {
            if ctrl_idx != 0 {
                out.extend_from_slice(&[0x01, 0x40 | ctrl_idx]);
            }
            out.push(0x07);
            append_be(&mut out, val, 1);
        }
        Op::Reg8(rs) => {
            out.extend_from_slice(&[0x03, (ctrl_idx << 4) | rs]);
        }
        Op::Mem(ea) => {
            out.extend_from_slice(&[0x01, 0x40 | ctrl_idx]);
            encode_mov_load(ea, 0, Size::Word, &mut out)?;
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_stc(_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Ctrl(c), dst] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let ctrl_idx = match c {
        CtrlReg::Ccr => 0x00_u8,
        CtrlReg::Exr => 0x01_u8,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let mut out = Vec::new();
    match dst {
        Op::Reg8(rd) => {
            out.extend_from_slice(&[0x02, (ctrl_idx << 4) | rd]);
        }
        Op::Mem(ea) => {
            out.extend_from_slice(&[0x01, 0x40 | ctrl_idx]);
            encode_mov_store(0, ea, Size::Word, &mut out)?;
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn encode_push_pop(is_push: bool, explicit_sz: Option<Size>, ops: &[Op]) -> Result<Vec<u8>> {
    let op = expect1(ops)?;
    let b1_hi = if is_push { 0xf0 } else { 0x70 };
    match (explicit_sz, op) {
        (None | Some(Size::Word), Op::Reg16(r)) => Ok(vec![0x6d, b1_hi | r]),
        (None | Some(Size::Long), Op::Reg32(r)) => Ok(vec![0x01, 0x00, 0x6d, b1_hi | r]),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_stm_ldm(is_stm: bool, ops: &[Op]) -> Result<Vec<u8>> {
    let (first, last) = if is_stm {
        match *ops {
            [Op::RegList { first, last }, Op::Mem(Ea::PreDec(7))] => (first, last),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    } else {
        match *ops {
            [Op::Mem(Ea::PostInc(7)), Op::RegList { first, last }] => (first, last),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    };
    if last <= first || last - first > 3 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let count_m1 = last - first;
    let reg = if is_stm { first } else { last };
    let b3 = (if is_stm { 0xf0 } else { 0x70 }) | reg;
    Ok(vec![0x01, count_m1 << 4, 0x6d, b3])
}

fn encode_ret_l(op_b: u8, ops: &[Op]) -> Result<Vec<u8>> {
    let (first, last) = match *ops {
        [Op::Reg32(r)] => (r, r),
        [Op::RegList { first, last }] => (first, last),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    if last < first || last - first > 3 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let count_m1 = last - first;
    Ok(vec![op_b, (count_m1 << 4) | last])
}

fn encode_jmp_jsr(op_b: u8, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Mem(Ea::RegInd(n))] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    Ok(vec![op_b, n << 4])
}

fn encode_bra_bsr(op_b: u8, ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::SizedReg { num, size }] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let lo = match size {
        Size::Byte => 0x05,
        Size::Word => 0x06,
        Size::Long => 0x07,
    };
    Ok(vec![op_b, (num << 4) | lo])
}

fn encode_movfpe(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Mem(Ea::Abs { addr, .. }), Op::Reg8(rd)] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let mut out = vec![0x6a, 0x40 | rd];
    append_be(&mut out, addr, 2);
    Ok(out)
}

fn encode_movtpe(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Reg8(rs), Op::Mem(Ea::Abs { addr, .. })] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let mut out = vec![0x6a, 0xc0 | rs];
    append_be(&mut out, addr, 2);
    Ok(out)
}

fn encode_tas(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Mem(Ea::RegInd(n))] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    Ok(vec![0x01, 0xe0, 0x7b, (n << 4) | 0x0c])
}

fn encode_trapa(ops: &[Op]) -> Result<Vec<u8>> {
    let [Op::Imm { val, .. }] = *ops else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let v = u8::try_from(val)
        .ok()
        .ok_or(Error::new(ErrorKind::Backend))?;
    if v > 3 {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(vec![0x57, v << 4])
}

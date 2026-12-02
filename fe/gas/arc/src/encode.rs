use alloc::vec;
use alloc::vec::Vec;

use crate::{Error, ErrorKind, Result};

const COMPACT_GPRS: [u8; 8] = [0, 1, 2, 3, 12, 13, 14, 15];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Reg(u8),
    Imm(i128),
    Mem { base: u8, offset: i128 },
    MemReg { base: u8, index: u8 },
}

const SUF_FLAGS: u8 = 1 << 0;
const SUF_DELAY: u8 = 1 << 1;
const SUF_SIGN_EXTEND: u8 = 1 << 2;
const SUF_DIRECT: u8 = 1 << 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Suffixes {
    bits: u8,
    writeback: u8,
    cond: Option<u8>,
}

impl Suffixes {
    const fn has(self, flag: u8) -> bool {
        self.bits & flag != 0
    }
}

pub(crate) fn encode_arcv2(mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    let (base, suf) = parse_mnemonic(mnemonic)?;
    if base.ends_with("_s") {
        if suf.has(SUF_FLAGS | SUF_DELAY | SUF_DIRECT) || suf.writeback != 0 || suf.cond.is_some() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return encode_compact(base, suf.has(SUF_SIGN_EXTEND), operands);
    }
    if let Some(bytes) = encode_branch32(base, suf, operands)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_mem32(base, suf, operands)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_alu32(base, suf, operands)? {
        return Ok(bytes);
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn parse_mnemonic(mnemonic: &str) -> Result<(&str, Suffixes)> {
    let mut parts = mnemonic.split('.');
    let base = parts.next().unwrap_or("");
    let mut suf = Suffixes::default();
    for part in parts {
        match part {
            "f" => suf.bits |= SUF_FLAGS,
            "d" => suf.bits |= SUF_DELAY,
            "x" => suf.bits |= SUF_SIGN_EXTEND,
            "di" => suf.bits |= SUF_DIRECT,
            "aw" => suf.writeback = 1,
            "ab" => suf.writeback = 2,
            "as" => suf.writeback = 3,
            other => {
                let cc = parse_cond(other).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
                suf.cond = Some(cc);
            }
        }
    }
    Ok((base, suf))
}

fn parse_cond(text: &str) -> Option<u8> {
    Some(match text {
        "al" | "ra" => 0x00,
        "eq" | "z" => 0x01,
        "ne" | "nz" => 0x02,
        "pl" | "p" => 0x03,
        "mi" | "n" => 0x04,
        "cs" | "c" | "lo" => 0x05,
        "cc" | "nc" | "hs" => 0x06,
        "vs" | "v" => 0x07,
        "vc" | "nv" => 0x08,
        "gt" => 0x09,
        "ge" => 0x0a,
        "lt" => 0x0b,
        "le" => 0x0c,
        "hi" => 0x0d,
        "ls" => 0x0e,
        "pnz" => 0x0f,
        _ => return None,
    })
}

fn emit16(hw: u16) -> Vec<u8> {
    hw.to_le_bytes().to_vec()
}

fn emit32(word: u32) -> Vec<u8> {
    let bytes = word.to_le_bytes();
    vec![bytes[2], bytes[3], bytes[0], bytes[1]]
}

fn emit32_limm(word: u32, limm: u32) -> Vec<u8> {
    let mut out = emit32(word);
    out.extend_from_slice(&emit32(limm));
    out
}

fn compact_reg(reg: u8) -> Result<u16> {
    COMPACT_GPRS
        .iter()
        .position(|&candidate| candidate == reg)
        .and_then(|pos| u16::try_from(pos).ok())
        .ok_or(Error::new(ErrorKind::UnsupportedForm))
}

fn as_u32_limm(val: i128) -> Result<u32> {
    if let Ok(v) = u32::try_from(val) {
        Ok(v)
    } else if let Ok(v) = i32::try_from(val) {
        Ok(v.cast_unsigned())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn fits_u6(val: i128) -> Option<u32> {
    u32::try_from(val).ok().filter(|&v| v <= 63)
}

fn fits_s12(val: i128) -> Option<u32> {
    if (-2048..=2047).contains(&val) {
        u32::try_from(val & 0xfff).ok()
    } else {
        None
    }
}

fn encode_branch32(base: &str, suf: Suffixes, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    let (is_link, cond) = if base == "b" {
        (false, suf.cond)
    } else if base == "bl" {
        (true, suf.cond)
    } else if let Some(cc_str) = base.strip_prefix("bl")
        && let Some(cc) = parse_cond(cc_str)
    {
        (true, Some(cc))
    } else if let Some(cc_str) = base.strip_prefix('b')
        && let Some(cc) = parse_cond(cc_str)
    {
        (false, Some(cc))
    } else {
        return Ok(None);
    };

    let [Operand::Imm(disp)] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let delay = u32::from(suf.has(SUF_DELAY)) << 5;
    if is_link {
        if disp % 4 != 0 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let word = match cond {
            None => {
                if !(-(1 << 24)..(1 << 24)).contains(disp) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let raw = u32::try_from((*disp >> 2) & 0x007f_ffff).unwrap_or(0);
                let s10_2 = (raw & 0x1ff) << 18;
                let s20_11 = ((raw >> 9) & 0x3ff) << 6;
                let s24_21 = (raw >> 19) & 0xf;
                (0x01_u32 << 27) | s10_2 | (1 << 17) | s20_11 | delay | s24_21
            }
            Some(cc) => {
                if !(-(1 << 20)..(1 << 20)).contains(disp) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let raw = u32::try_from((*disp >> 2) & 0x0007_ffff).unwrap_or(0);
                let s10_2 = (raw & 0x1ff) << 18;
                let s20_11 = ((raw >> 9) & 0x3ff) << 6;
                (0x01_u32 << 27) | s10_2 | s20_11 | delay | u32::from(cc)
            }
        };
        return Ok(Some(emit32(word)));
    }

    if disp % 2 != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let word = match cond {
        None => {
            if !(-(1 << 24)..(1 << 24)).contains(disp) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let raw = u32::try_from((*disp >> 1) & 0x00ff_ffff).unwrap_or(0);
            let s10_1 = (raw & 0x3ff) << 17;
            let s20_11 = ((raw >> 10) & 0x3ff) << 6;
            let s24_21 = (raw >> 20) & 0xf;
            s10_1 | (1 << 16) | s20_11 | delay | s24_21
        }
        Some(cc) => {
            if !(-(1 << 20)..(1 << 20)).contains(disp) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let raw = u32::try_from((*disp >> 1) & 0x000f_ffff).unwrap_or(0);
            let s10_1 = (raw & 0x3ff) << 17;
            let s20_11 = ((raw >> 10) & 0x3ff) << 6;
            s10_1 | s20_11 | delay | u32::from(cc)
        }
    };
    Ok(Some(emit32(word)))
}

fn encode_mem32(base: &str, suf: Suffixes, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    let (is_store, zz) = match base {
        "ld" => (false, 0_u32),
        "ldb" => (false, 1_u32),
        "ldh" | "ldw" => (false, 2_u32),
        "st" => (true, 0_u32),
        "stb" => (true, 1_u32),
        "sth" | "stw" => (true, 2_u32),
        _ => return Ok(None),
    };
    let [Operand::Reg(reg), Operand::Mem { base: breg, offset }] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !(-256..=255).contains(offset) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let s9 = u32::try_from(*offset & 0x1ff).unwrap_or(0);
    let b = u32::from(*breg);
    let b_lo = (b & 0x7) << 24;
    let b_hi = ((b >> 3) & 0x7) << 12;
    let s9_lo = (s9 & 0xff) << 16;
    let s9_hi = ((s9 >> 8) & 1) << 15;
    let di = u32::from(suf.has(SUF_DIRECT));
    let aa = u32::from(suf.writeback);
    let word = if is_store {
        (0x03_u32 << 27)
            | b_lo
            | s9_lo
            | s9_hi
            | b_hi
            | (u32::from(*reg) << 6)
            | (di << 5)
            | (aa << 3)
            | (zz << 1)
    } else {
        (0x02_u32 << 27)
            | b_lo
            | s9_lo
            | s9_hi
            | b_hi
            | (di << 11)
            | (aa << 9)
            | (zz << 7)
            | (u32::from(suf.has(SUF_SIGN_EXTEND)) << 6)
            | u32::from(*reg)
    };
    Ok(Some(emit32(word)))
}

fn alu3_subop(base: &str) -> Option<(u32, u32)> {
    Some(match base {
        "add" => (0x04, 0x00),
        "adc" => (0x04, 0x01),
        "sub" => (0x04, 0x02),
        "sbc" => (0x04, 0x03),
        "and" => (0x04, 0x04),
        "or" => (0x04, 0x05),
        "bic" => (0x04, 0x06),
        "xor" => (0x04, 0x07),
        "max" => (0x04, 0x08),
        "min" => (0x04, 0x09),
        "rsub" => (0x04, 0x0e),
        "bset" => (0x04, 0x0f),
        "bclr" => (0x04, 0x10),
        "bxor" => (0x04, 0x12),
        "bmsk" => (0x04, 0x13),
        "add1" => (0x04, 0x14),
        "add2" => (0x04, 0x15),
        "add3" => (0x04, 0x16),
        "sub1" => (0x04, 0x17),
        "sub2" => (0x04, 0x18),
        "sub3" => (0x04, 0x19),
        "mpy" => (0x04, 0x1a),
        "mpym" | "mpyh" => (0x04, 0x1b),
        "mpymu" | "mpyhu" => (0x04, 0x1c),
        "mpyu" => (0x04, 0x1d),
        "asl" => (0x05, 0x00),
        "lsr" => (0x05, 0x01),
        "asr" => (0x05, 0x02),
        "ror" => (0x05, 0x03),
        "div" => (0x05, 0x04),
        "divu" => (0x05, 0x05),
        "rem" => (0x05, 0x08),
        "remu" => (0x05, 0x09),
        _ => return None,
    })
}

fn sop_subop(base: &str) -> Option<u32> {
    Some(match base {
        "asl" => 0x00,
        "asr" => 0x01,
        "lsr" => 0x02,
        "ror" => 0x03,
        "rrc" => 0x04,
        "sexb" => 0x05,
        "sexh" | "sexw" => 0x06,
        "extb" => 0x07,
        "exth" | "extw" => 0x08,
        "abs" => 0x09,
        "not" => 0x0a,
        "rlc" => 0x0b,
        "rol" => 0x0d,
        _ => return None,
    })
}

fn encode_alu32(base: &str, suf: Suffixes, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    let f_bit = u32::from(suf.has(SUF_FLAGS)) << 15;
    if base == "mov" {
        return encode_mov32(f_bit, suf.cond, operands).map(Some);
    }
    if base == "neg" {
        let [Operand::Reg(dst), Operand::Reg(src)] = operands else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        return encode_alu_three(0x04, 0x0e, f_bit, suf.cond, *dst, *src, Operand::Imm(0))
            .map(Some);
    }
    if matches!(base, "tst" | "cmp" | "rcmp" | "btst") {
        let subop = match base {
            "tst" => 0x0b,
            "cmp" => 0x0c,
            "rcmp" => 0x0d,
            _ => 0x11,
        };
        let [Operand::Reg(b), src] = operands else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        return encode_cmp_like(subop, suf.cond, *b, *src).map(Some);
    }
    if base == "flag" {
        return encode_flag32(suf.cond, operands).map(Some);
    }
    if base == "lp" {
        return encode_lp32(suf.cond, operands).map(Some);
    }
    if matches!(base, "j" | "jl") {
        return encode_jump32(base == "jl", suf.has(SUF_DELAY), suf.cond, operands).map(Some);
    }
    if operands.len() == 2
        && let Some(sub) = sop_subop(base)
    {
        return encode_sop32(sub, f_bit, operands).map(Some);
    }
    if let Some((major, subop)) = alu3_subop(base) {
        let [Operand::Reg(a), Operand::Reg(b), c_op] = operands else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        return encode_alu_three(major, subop, f_bit, suf.cond, *a, *b, *c_op).map(Some);
    }
    Ok(None)
}

fn pack_b(b: u8) -> u32 {
    let b = u32::from(b);
    ((b & 0x7) << 24) | (((b >> 3) & 0x7) << 12)
}

fn encode_alu_three(
    major: u32,
    subop: u32,
    f_bit: u32,
    cond: Option<u8>,
    a: u8,
    b: u8,
    c_op: Operand,
) -> Result<Vec<u8>> {
    let header = (major << 27) | pack_b(b) | (subop << 16) | f_bit;
    if let Some(cc) = cond {
        if a != b {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return match c_op {
            Operand::Reg(c) => Ok(emit32(
                header | (3 << 22) | (u32::from(c) << 6) | u32::from(cc),
            )),
            Operand::Imm(v) => {
                if let Some(u6) = fits_u6(v) {
                    Ok(emit32(
                        header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
                    ))
                } else {
                    Ok(emit32_limm(
                        header | (3 << 22) | (62 << 6) | u32::from(cc),
                        as_u32_limm(v)?,
                    ))
                }
            }
            Operand::Mem { .. } | Operand::MemReg { .. } => {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        };
    }
    match c_op {
        Operand::Reg(c) => Ok(emit32(header | (u32::from(c) << 6) | u32::from(a))),
        Operand::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6) | u32::from(a)))
            } else if a == b
                && let Some(s12) = fits_s12(v)
            {
                let s_lo = (s12 & 0x3f) << 6;
                let s_hi = (s12 >> 6) & 0x3f;
                Ok(emit32(header | (2 << 22) | s_lo | s_hi))
            } else {
                Ok(emit32_limm(
                    header | (62 << 6) | u32::from(a),
                    as_u32_limm(v)?,
                ))
            }
        }
        Operand::Mem { .. } | Operand::MemReg { .. } => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_mov32(f_bit: u32, cond: Option<u8>, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Reg(dst), src] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let header = (0x04_u32 << 27) | pack_b(*dst) | (0x0a << 16) | f_bit;
    if let Some(cc) = cond {
        return match *src {
            Operand::Reg(c) => Ok(emit32(
                header | (3 << 22) | (u32::from(c) << 6) | u32::from(cc),
            )),
            Operand::Imm(v) => {
                if let Some(u6) = fits_u6(v) {
                    Ok(emit32(
                        header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
                    ))
                } else {
                    Ok(emit32_limm(
                        header | (3 << 22) | (62 << 6) | u32::from(cc),
                        as_u32_limm(v)?,
                    ))
                }
            }
            Operand::Mem { .. } | Operand::MemReg { .. } => {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        };
    }
    match *src {
        Operand::Reg(c) => Ok(emit32(header | (u32::from(c) << 6))),
        Operand::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6)))
            } else if let Some(s12) = fits_s12(v) {
                let s_lo = (s12 & 0x3f) << 6;
                let s_hi = (s12 >> 6) & 0x3f;
                Ok(emit32(header | (2 << 22) | s_lo | s_hi))
            } else {
                Ok(emit32_limm(header | (62 << 6), as_u32_limm(v)?))
            }
        }
        Operand::Mem { .. } | Operand::MemReg { .. } => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_cmp_like(subop: u32, cond: Option<u8>, b: u8, src: Operand) -> Result<Vec<u8>> {
    let header = (0x04_u32 << 27) | pack_b(b) | (subop << 16) | (1 << 15);
    if let Some(cc) = cond {
        return match src {
            Operand::Reg(c) => Ok(emit32(
                header | (3 << 22) | (u32::from(c) << 6) | u32::from(cc),
            )),
            Operand::Imm(v) => {
                if let Some(u6) = fits_u6(v) {
                    Ok(emit32(
                        header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
                    ))
                } else {
                    Ok(emit32_limm(
                        header | (3 << 22) | (62 << 6) | u32::from(cc),
                        as_u32_limm(v)?,
                    ))
                }
            }
            Operand::Mem { .. } | Operand::MemReg { .. } => {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        };
    }
    match src {
        Operand::Reg(c) => Ok(emit32(header | (u32::from(c) << 6))),
        Operand::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6)))
            } else if let Some(s12) = fits_s12(v) {
                let s_lo = (s12 & 0x3f) << 6;
                let s_hi = (s12 >> 6) & 0x3f;
                Ok(emit32(header | (2 << 22) | s_lo | s_hi))
            } else {
                Ok(emit32_limm(header | (62 << 6), as_u32_limm(v)?))
            }
        }
        Operand::Mem { .. } | Operand::MemReg { .. } => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_sop32(sub: u32, f_bit: u32, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Reg(dst), src] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let header = (0x04_u32 << 27) | pack_b(*dst) | (0x2f << 16) | f_bit | sub;
    match *src {
        Operand::Reg(c) => Ok(emit32(header | (u32::from(c) << 6))),
        Operand::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6)))
            } else {
                Ok(emit32_limm(header | (62 << 6), as_u32_limm(v)?))
            }
        }
        Operand::Mem { .. } | Operand::MemReg { .. } => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_flag32(cond: Option<u8>, operands: &[Operand]) -> Result<Vec<u8>> {
    let [src] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let header = (0x04_u32 << 27) | (0x29 << 16);
    if let Some(cc) = cond {
        return match *src {
            Operand::Reg(c) => Ok(emit32(
                header | (3 << 22) | (u32::from(c) << 6) | u32::from(cc),
            )),
            Operand::Imm(v) => {
                let u6 = fits_u6(v).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                Ok(emit32(
                    header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
                ))
            }
            Operand::Mem { .. } | Operand::MemReg { .. } => {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        };
    }
    match *src {
        Operand::Reg(c) => Ok(emit32(header | (u32::from(c) << 6))),
        Operand::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6)))
            } else if let Some(s12) = fits_s12(v) {
                let s_lo = (s12 & 0x3f) << 6;
                let s_hi = (s12 >> 6) & 0x3f;
                Ok(emit32(header | (2 << 22) | s_lo | s_hi))
            } else {
                Ok(emit32_limm(header | (62 << 6), as_u32_limm(v)?))
            }
        }
        Operand::Mem { .. } | Operand::MemReg { .. } => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_lp32(cond: Option<u8>, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Imm(disp)] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if disp % 2 != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let header = (0x04_u32 << 27) | (0x28 << 16);
    if let Some(cc) = cond {
        let u6 = fits_u6(*disp >> 1).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        Ok(emit32(
            header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
        ))
    } else {
        let s12 = fits_s12(*disp >> 1).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s_lo = (s12 & 0x3f) << 6;
        let s_hi = (s12 >> 6) & 0x3f;
        Ok(emit32(header | (2 << 22) | s_lo | s_hi))
    }
}

fn encode_jump32(
    link: bool,
    delay: bool,
    cond: Option<u8>,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    enum JumpTarget {
        Reg(u8),
        Imm(i128),
    }
    let [target] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let subop = (if link { 0x22_u32 } else { 0x20_u32 }) + u32::from(delay);
    let header = (0x04_u32 << 27) | (subop << 16);
    let parsed = match *target {
        Operand::Mem { base, offset: 0 } | Operand::Reg(base) => JumpTarget::Reg(base),
        Operand::Imm(v) => JumpTarget::Imm(v),
        Operand::Mem { .. } | Operand::MemReg { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
    };
    if let Some(cc) = cond {
        return match parsed {
            JumpTarget::Reg(c) => Ok(emit32(
                header | (3 << 22) | (u32::from(c) << 6) | u32::from(cc),
            )),
            JumpTarget::Imm(v) => {
                if let Some(u6) = fits_u6(v) {
                    Ok(emit32(
                        header | (3 << 22) | (u6 << 6) | (1 << 5) | u32::from(cc),
                    ))
                } else {
                    Ok(emit32_limm(
                        header | (3 << 22) | (62 << 6) | u32::from(cc),
                        as_u32_limm(v)?,
                    ))
                }
            }
        };
    }
    match parsed {
        JumpTarget::Reg(c) => Ok(emit32(header | (u32::from(c) << 6))),
        JumpTarget::Imm(v) => {
            if let Some(u6) = fits_u6(v) {
                Ok(emit32(header | (1 << 22) | (u6 << 6)))
            } else {
                Ok(emit32_limm(header | (62 << 6), as_u32_limm(v)?))
            }
        }
    }
}

fn encode_compact(base: &str, sign_extend: bool, operands: &[Operand]) -> Result<Vec<u8>> {
    match base {
        "add_s" => encode_add_s(operands),
        "sub_s" => encode_sub_s(operands),
        "mov_s" => encode_mov_s(operands),
        "cmp_s" => encode_cmp_s(operands),
        "ld_s" | "ldb_s" | "ldh_s" | "ldw_s" => encode_ld_s(base, sign_extend, operands),
        "st_s" | "stb_s" | "sth_s" | "stw_s" => encode_st_s(base, operands),
        "push_s" => encode_push_pop_s(true, operands),
        "pop_s" => encode_push_pop_s(false, operands),
        "b_s" | "beq_s" | "bne_s" | "bl_s" => encode_branch_s(base, operands),
        "and_s" | "or_s" | "bic_s" | "xor_s" | "tst_s" | "abs_s" | "not_s" | "neg_s" | "sexb_s"
        | "sexh_s" | "extb_s" | "exth_s" | "asl_s" | "lsr_s" | "asr_s" => {
            encode_alu_s(base, operands)
        }
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn encode_add_s(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(a), Operand::Reg(b), Operand::Reg(c)] => {
            if let (Ok(ca), Ok(cb), Ok(cc)) = (compact_reg(*a), compact_reg(*b), compact_reg(*c)) {
                Ok(emit16(0x6018 | (cb << 8) | (cc << 5) | ca))
            } else if a == b {
                let cb = compact_reg(*b)?;
                let h = u16::from(*c);
                Ok(emit16(0x7000 | (cb << 8) | ((h & 7) << 5) | ((h >> 3) & 7)))
            } else {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        }
        [Operand::Reg(c), Operand::Reg(b), Operand::Imm(v)] => {
            if *b == 28 && (0..=124).contains(v) && v % 4 == 0 {
                let u5 = u16::try_from(*v >> 2).unwrap_or(0);
                if *c == 28 {
                    return Ok(emit16(0xc0a0 | u5));
                }
                let cc = compact_reg(*c)?;
                return Ok(emit16(0xc080 | (cc << 8) | u5));
            }
            if c == b && (0..=127).contains(v) {
                let cb = compact_reg(*b)?;
                let u7 = u16::try_from(*v).unwrap_or(0);
                return Ok(emit16(0xe000 | (cb << 8) | u7));
            }
            if (0..=7).contains(v) {
                let cb = compact_reg(*b)?;
                let cc = compact_reg(*c)?;
                let u3 = u16::try_from(*v).unwrap_or(0);
                return Ok(emit16(0x6800 | (cb << 8) | (cc << 5) | u3));
            }
            Err(Error::new(ErrorKind::UnsupportedForm))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_sub_s(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(a), Operand::Reg(b), Operand::Reg(c)] => {
            let ca = compact_reg(*a)?;
            let cb = compact_reg(*b)?;
            let cc = compact_reg(*c)?;
            if a == b {
                Ok(emit16(0x7802 | (cb << 8) | (cc << 5)))
            } else {
                Ok(emit16(0x4810 | (cb << 8) | (cc << 5) | ca))
            }
        }
        [Operand::Reg(c), Operand::Reg(b), Operand::Imm(v)] => {
            if *c == 28 && *b == 28 && (0..=124).contains(v) && v % 4 == 0 {
                let u5 = u16::try_from(*v >> 2).unwrap_or(0);
                return Ok(emit16(0xc1a0 | u5));
            }
            if c == b && (0..=31).contains(v) {
                let cb = compact_reg(*b)?;
                let u5 = u16::try_from(*v).unwrap_or(0);
                return Ok(emit16(0xb860 | (cb << 8) | u5));
            }
            if (0..=7).contains(v) {
                let cb = compact_reg(*b)?;
                let cc = compact_reg(*c)?;
                let u3 = u16::try_from(*v).unwrap_or(0);
                return Ok(emit16(0x6808 | (cb << 8) | (cc << 5) | u3));
            }
            Err(Error::new(ErrorKind::UnsupportedForm))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_mov_s(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(dst), Operand::Reg(src)] => {
            if *dst <= 31 && *src <= 31 {
                let g = u16::from(*dst);
                let h = u16::from(*src);
                Ok(emit16(
                    0x4000
                        | ((g & 7) << 8)
                        | ((h & 7) << 5)
                        | (((g >> 3) & 3) << 3)
                        | ((h >> 3) & 3),
                ))
            } else if let Ok(cb) = compact_reg(*dst) {
                let h = u16::from(*src);
                Ok(emit16(0x7008 | (cb << 8) | ((h & 7) << 5) | ((h >> 3) & 7)))
            } else {
                let cb = compact_reg(*src)?;
                let h = u16::from(*dst);
                Ok(emit16(0x7018 | (cb << 8) | ((h & 7) << 5) | ((h >> 3) & 7)))
            }
        }
        [Operand::Reg(dst), Operand::Imm(v)] => {
            let cb = compact_reg(*dst)?;
            let u8_val = u16::try_from(*v)
                .ok()
                .filter(|&x| x <= 255)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(emit16(0xd800 | (cb << 8) | u8_val))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_cmp_s(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(b), Operand::Reg(h)] => {
            let cb = compact_reg(*b)?;
            let h = u16::from(*h);
            Ok(emit16(0x7010 | (cb << 8) | ((h & 7) << 5) | ((h >> 3) & 7)))
        }
        [Operand::Reg(b), Operand::Imm(v)] => {
            let cb = compact_reg(*b)?;
            let u7 = u16::try_from(*v)
                .ok()
                .filter(|&x| x <= 127)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(emit16(0xe080 | (cb << 8) | u7))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_ld_s(base: &str, sign_extend: bool, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(dst), Operand::MemReg { base: breg, index }] => {
            let ca = compact_reg(*dst)?;
            let cb = compact_reg(*breg)?;
            let cc = compact_reg(*index)?;
            let sub = match base {
                "ld_s" => 0x00,
                "ldb_s" => 0x08,
                _ => 0x10,
            };
            Ok(emit16(0x6000 | (cb << 8) | (cc << 5) | sub | ca))
        }
        [Operand::Reg(dst), Operand::Mem { base: breg, offset }] => {
            if base == "ld_s"
                && !sign_extend
                && *dst == 0
                && *breg <= 31
                && (0..=28).contains(offset)
                && offset % 4 == 0
            {
                let u = u16::try_from(*offset >> 2).unwrap_or(0);
                let h = u16::from(*breg);
                return Ok(emit16(
                    0x4004
                        | (((u >> 2) & 1) << 10)
                        | ((h & 7) << 5)
                        | ((u & 3) << 3)
                        | ((h >> 3) & 3),
                ));
            }
            if *breg == 28 && !sign_extend {
                let cb = compact_reg(*dst)?;
                let u5 = u16::try_from(*offset >> 2)
                    .ok()
                    .filter(|&u| *offset % 4 == 0 && u <= 31)
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                let sub = match base {
                    "ld_s" => 0x00,
                    "ldb_s" => 0x20,
                    _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
                };
                return Ok(emit16(0xc000 | (cb << 8) | sub | u5));
            }
            let cb = compact_reg(*breg)?;
            let cc = compact_reg(*dst)?;
            let (major, shift) = match (base, sign_extend) {
                ("ld_s", false) => (0x10_u16, 2_u32),
                ("ldb_s", false) => (0x11_u16, 0_u32),
                ("ldh_s" | "ldw_s", false) => (0x12_u16, 1_u32),
                ("ldh_s" | "ldw_s", true) => (0x13_u16, 1_u32),
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            if *offset < 0 || (*offset & ((1_i128 << shift) - 1)) != 0 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let u5 = u16::try_from(*offset >> shift)
                .ok()
                .filter(|&x| x <= 31)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(emit16((major << 11) | (cb << 8) | (cc << 5) | u5))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_st_s(base: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Reg(src), Operand::Mem { base: breg, offset }] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if *breg == 28 {
        let cb = compact_reg(*src)?;
        let u5 = u16::try_from(*offset >> 2)
            .ok()
            .filter(|&u| *offset % 4 == 0 && u <= 31)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let sub = match base {
            "st_s" => 0x40,
            "stb_s" => 0x60,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        return Ok(emit16(0xc000 | (cb << 8) | sub | u5));
    }
    let cb = compact_reg(*breg)?;
    let cc = compact_reg(*src)?;
    let (major, shift) = match base {
        "st_s" => (0x14_u16, 2_u32),
        "stb_s" => (0x15_u16, 0_u32),
        _ => (0x16_u16, 1_u32),
    };
    if *offset < 0 || (*offset & ((1_i128 << shift) - 1)) != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let u5 = u16::try_from(*offset >> shift)
        .ok()
        .filter(|&x| x <= 31)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(emit16((major << 11) | (cb << 8) | (cc << 5) | u5))
}

fn encode_push_pop_s(push: bool, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Reg(reg)] = operands else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if *reg == 31 {
        return Ok(emit16(if push { 0xc0f1 } else { 0xc0d1 }));
    }
    let cb = compact_reg(*reg)?;
    let base = if push { 0xc0e1 } else { 0xc0c1 };
    Ok(emit16(base | (cb << 8)))
}

fn encode_branch_s(base: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::Imm(disp)] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    if base == "bl_s" {
        if disp % 4 != 0 || !(-4096..=4092).contains(disp) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let s11 = u16::try_from((*disp >> 2) & 0x7ff).unwrap_or(0);
        return Ok(emit16(0xf800 | s11));
    }
    if disp % 2 != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let word = match base {
        "b_s" => {
            if !(-512..=510).contains(disp) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let s9 = u16::try_from((*disp >> 1) & 0x1ff).unwrap_or(0);
            0xf000 | s9
        }
        "beq_s" => {
            if !(-512..=510).contains(disp) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let s9 = u16::try_from((*disp >> 1) & 0x1ff).unwrap_or(0);
            0xf200 | s9
        }
        _ => {
            if !(-512..=510).contains(disp) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let s9 = u16::try_from((*disp >> 1) & 0x1ff).unwrap_or(0);
            0xf400 | s9
        }
    };
    Ok(emit16(word))
}

fn encode_alu_s(base: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [Operand::Reg(b), Operand::Reg(c)] => {
            let cb = compact_reg(*b)?;
            let cc = compact_reg(*c)?;
            let sub = match base {
                "tst_s" => 0x0b,
                "sexb_s" => 0x0d,
                "sexh_s" => 0x0e,
                "extb_s" => 0x0f,
                "exth_s" => 0x10,
                "abs_s" => 0x11,
                "not_s" => 0x12,
                "neg_s" => 0x13,
                "asl_s" => 0x1b,
                "asr_s" => 0x1c,
                "lsr_s" => 0x1d,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            Ok(emit16(0x7800 | (cb << 8) | (cc << 5) | sub))
        }
        [Operand::Reg(a), Operand::Reg(b), Operand::Reg(c)] if a == b => {
            let cb = compact_reg(*b)?;
            let cc = compact_reg(*c)?;
            let sub = match base {
                "and_s" => 0x04,
                "or_s" => 0x05,
                "bic_s" => 0x06,
                "xor_s" => 0x07,
                "asl_s" => 0x18,
                "lsr_s" => 0x19,
                "asr_s" => 0x1a,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            Ok(emit16(0x7800 | (cb << 8) | (cc << 5) | sub))
        }
        [Operand::Reg(a), Operand::Reg(b), Operand::Imm(v)] if a == b => {
            let cb = compact_reg(*b)?;
            let u5 = u16::try_from(*v)
                .ok()
                .filter(|&x| x <= 31)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let sub = match base {
                "asl_s" => 0x00,
                "lsr_s" => 0x20,
                "asr_s" => 0x40,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            Ok(emit16(0xb800 | (cb << 8) | sub | u5))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

//! LoongArch pseudo-instruction expansion (`nop`, `ret`, `jr`, `move`, `li.w`, `li.d`, `la.*`).

use alloc::vec;
use alloc::vec::Vec;

use crate::parse::{RegClass, parse_imm_expr, parse_register};
use crate::{Error, ErrorKind, Result};

/// An operand in an expanded canonical LoongArch instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpandedOperand {
    Gpr(u16),
    Imm(i128),
}

/// One canonical LoongArch instruction produced by pseudo expansion.
#[derive(Debug, Clone)]
pub(crate) struct ExpandedInsn {
    pub(crate) mnemonic: &'static str,
    pub(crate) operands: Vec<ExpandedOperand>,
}

impl ExpandedInsn {
    fn new(mnemonic: &'static str, operands: Vec<ExpandedOperand>) -> Self {
        Self { mnemonic, operands }
    }
}

/// Attempts to expand a LoongArch pseudo-instruction into canonical instructions.
///
/// Returns `None` if `mnemonic` is not a pseudo-instruction.
pub(crate) fn try_expand_pseudo(mnemonic: &str, ops: &[&str]) -> Option<Result<Vec<ExpandedInsn>>> {
    match mnemonic {
        "nop" => Some(expand_nop(ops)),
        "ret" => Some(expand_ret(ops)),
        "jr" => Some(expand_jr(ops)),
        "move" => Some(expand_move(ops)),
        "li.w" => Some(expand_li_w(ops)),
        "li.d" => Some(expand_li_d(ops)),
        "la" | "la.local" | "la.pcrel" | "la.abs" | "la.got" | "la.global" => Some(expand_la(ops)),
        _ => None,
    }
}

fn require_gpr(token: &str) -> Result<u16> {
    match parse_register(token) {
        Some((RegClass::Gpr, idx)) => Ok(idx),
        _ => Err(Error::new(
            ErrorKind::InvalidRegister,
            alloc::format!("expected LoongArch GPR, got `{token}`"),
        )),
    }
}

fn expand_nop(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    if !ops.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "nop takes 0 operands",
        ));
    }
    Ok(vec![ExpandedInsn::new(
        "andi",
        vec![
            ExpandedOperand::Gpr(0),
            ExpandedOperand::Gpr(0),
            ExpandedOperand::Imm(0),
        ],
    )])
}

fn expand_ret(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    if !ops.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "ret takes 0 operands",
        ));
    }
    Ok(vec![ExpandedInsn::new(
        "jirl",
        vec![
            ExpandedOperand::Gpr(0),
            ExpandedOperand::Gpr(1),
            ExpandedOperand::Imm(0),
        ],
    )])
}

fn expand_jr(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    let [rj_tok] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "jr expects 1 operand",
        ));
    };
    let rj = require_gpr(rj_tok)?;
    Ok(vec![ExpandedInsn::new(
        "jirl",
        vec![
            ExpandedOperand::Gpr(0),
            ExpandedOperand::Gpr(rj),
            ExpandedOperand::Imm(0),
        ],
    )])
}

fn expand_move(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    let [dst_tok, src_tok] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "move expects 2 operands",
        ));
    };
    let rd = require_gpr(dst_tok)?;
    let rj = require_gpr(src_tok)?;
    Ok(vec![ExpandedInsn::new(
        "or",
        vec![
            ExpandedOperand::Gpr(rd),
            ExpandedOperand::Gpr(rj),
            ExpandedOperand::Gpr(0),
        ],
    )])
}

fn expand_la(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    let [rd_tok, _sym] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "la.* expects 2 operands",
        ));
    };
    let _ = require_gpr(rd_tok)?;
    Err(Error::new(
        ErrorKind::Unsupported,
        "la.* requires a symbolic relocation",
    ))
}

fn expand_li_w(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    let [rd_tok, imm_tok] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "li.w expects 2 operands",
        ));
    };
    let rd = require_gpr(rd_tok)?;
    let imm = parse_imm_expr(imm_tok)?;
    if !(-0x8000_0000_i128..=0xffff_ffff_i128).contains(&imm) {
        return Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "li.w immediate outside 32-bit range",
        ));
    }
    let u32_val = (imm.cast_unsigned() & 0xffff_ffff) as u32;
    let v = u32_val.cast_signed();
    let mut seq = Vec::new();
    emit_low32(rd, v, &mut seq);
    Ok(seq)
}

fn expand_li_d(ops: &[&str]) -> Result<Vec<ExpandedInsn>> {
    let [rd_tok, imm_tok] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            "li.d expects 2 operands",
        ));
    };
    let rd = require_gpr(rd_tok)?;
    let imm = parse_imm_expr(imm_tok)?;
    if !(-0x8000_0000_0000_0000_i128..=0xffff_ffff_ffff_ffff_i128).contains(&imm) {
        return Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "li.d immediate outside 64-bit range",
        ));
    }
    let u = (imm.cast_unsigned() & 0xffff_ffff_ffff_ffff) as u64;
    let mut seq = Vec::new();

    if u.trailing_zeros() >= 52 && u != 0 {
        let hi12 = sign_extend_12((u >> 52) & 0xfff);
        seq.push(ExpandedInsn::new(
            "lu52i.d",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(0),
                ExpandedOperand::Imm(i128::from(hi12)),
            ],
        ));
        return Ok(seq);
    }

    let lo32 = ((u & 0xffff_ffff) as u32).cast_signed();
    let mut cur = emit_low32(rd, lo32, &mut seq);

    let b32_51 = (u >> 32) & 0xf_ffff;
    let cur_b32_51 = (cur.cast_unsigned() >> 32) & 0xf_ffff;
    if b32_51 != cur_b32_51 {
        let s20 = sign_extend_20(b32_51);
        seq.push(ExpandedInsn::new(
            "lu32i.d",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Imm(i128::from(s20)),
            ],
        ));
        cur = ((cur.cast_unsigned() & 0xffff_ffff) | (s20.cast_unsigned() << 32)).cast_signed();
    }

    let b52_63 = (u >> 52) & 0xfff;
    let cur_b52_63 = (cur.cast_unsigned() >> 52) & 0xfff;
    if b52_63 != cur_b52_63 {
        let s12 = sign_extend_12(b52_63);
        seq.push(ExpandedInsn::new(
            "lu52i.d",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Imm(i128::from(s12)),
            ],
        ));
    }

    Ok(seq)
}

fn emit_low32(rd: u16, lo32: i32, seq: &mut Vec<ExpandedInsn>) -> i64 {
    if lo32 == 0 {
        seq.push(ExpandedInsn::new(
            "or",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(0),
                ExpandedOperand::Gpr(0),
            ],
        ));
        return 0;
    }
    if (-2048..0).contains(&lo32) {
        seq.push(ExpandedInsn::new(
            "addi.w",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(0),
                ExpandedOperand::Imm(i128::from(lo32)),
            ],
        ));
        return i64::from(lo32);
    }
    if (1..=4095).contains(&lo32) {
        seq.push(ExpandedInsn::new(
            "ori",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(0),
                ExpandedOperand::Imm(i128::from(lo32)),
            ],
        ));
        return i64::from(lo32);
    }
    let hi20 = lo32 >> 12;
    let low12 = lo32 & 0xfff;
    seq.push(ExpandedInsn::new(
        "lu12i.w",
        vec![
            ExpandedOperand::Gpr(rd),
            ExpandedOperand::Imm(i128::from(hi20)),
        ],
    ));
    if low12 != 0 {
        seq.push(ExpandedInsn::new(
            "ori",
            vec![
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Gpr(rd),
                ExpandedOperand::Imm(i128::from(low12)),
            ],
        ));
    }
    i64::from(lo32)
}

const fn sign_extend_12(raw: u64) -> i64 {
    let val = (raw & 0xfff).cast_signed();
    (val << 52) >> 52
}

const fn sign_extend_20(raw: u64) -> i64 {
    let val = (raw & 0xf_ffff).cast_signed();
    (val << 44) >> 44
}

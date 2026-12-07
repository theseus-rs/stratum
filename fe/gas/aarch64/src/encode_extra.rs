//! Helper encoders for `AArch64` bitmask immediates, system instructions, atomics,
//! floating-point, and Advanced SIMD/NEON instructions.
#![expect(
    clippy::similar_names,
    clippy::unreadable_literal,
    clippy::unusual_byte_groupings,
    reason = "AArch64 field names and bitfield literals follow architectural notation"
)]

use crate::encode::{
    as_imm, as_mem, as_plain_reg, eval_const, field_gpr_sp, field_gpr_zr, out_of_range, same_width,
    sf_bit,
};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{IndexMode, Operand};
use crate::reg::{Arrangement, RegKind, Register};
use stratum_gas_expr::Expr;

/// Encodes an A64 bitmask immediate into `(N, immr, imms)`.
pub(crate) fn encode_bitmask_imm(value: i128, is64: bool) -> Option<(u32, u32, u32)> {
    let raw: u64 = if is64 {
        if value < -(1i128 << 63) || value > i128::from(u64::MAX) {
            return None;
        }
        u64::try_from(value & ((1i128 << 64) - 1)).ok()?
    } else {
        if value < -(1i128 << 31) || value > i128::from(u32::MAX) {
            return None;
        }
        let low = u64::try_from(value & 0xffff_ffff).ok()?;
        low | (low << 32)
    };
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let max_size: u32 = if is64 { 64 } else { 32 };
    let mut size: u32 = 2;
    while size <= max_size {
        if size < 64 && raw.rotate_right(size) != raw {
            size *= 2;
            continue;
        }
        let elem_mask = if size == 64 {
            u64::MAX
        } else {
            (1u64 << size) - 1
        };
        let elem = raw & elem_mask;
        let ones = elem.count_ones();
        let target = (1u64 << ones) - 1;
        for rot in 0..size {
            let rotated = if size == 64 {
                elem.rotate_left(rot)
            } else {
                ((elem << rot) | (elem >> (size - rot))) & elem_mask
            };
            if rotated == target {
                let n = u32::from(size == 64);
                let imms = ((!(size * 2 - 1)) & 0x3f) | (ones - 1);
                return Some((n, rot, imms));
            }
        }
        size *= 2;
    }
    None
}

/// Parses an A64 condition code (including `hs`/`lo` aliases).
pub(crate) fn parse_cond(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("eq") {
        Some(0b0000)
    } else if name.eq_ignore_ascii_case("ne") {
        Some(0b0001)
    } else if name.eq_ignore_ascii_case("cs") || name.eq_ignore_ascii_case("hs") {
        Some(0b0010)
    } else if name.eq_ignore_ascii_case("cc") || name.eq_ignore_ascii_case("lo") {
        Some(0b0011)
    } else if name.eq_ignore_ascii_case("mi") {
        Some(0b0100)
    } else if name.eq_ignore_ascii_case("pl") {
        Some(0b0101)
    } else if name.eq_ignore_ascii_case("vs") {
        Some(0b0110)
    } else if name.eq_ignore_ascii_case("vc") {
        Some(0b0111)
    } else if name.eq_ignore_ascii_case("hi") {
        Some(0b1000)
    } else if name.eq_ignore_ascii_case("ls") {
        Some(0b1001)
    } else if name.eq_ignore_ascii_case("ge") {
        Some(0b1010)
    } else if name.eq_ignore_ascii_case("lt") {
        Some(0b1011)
    } else if name.eq_ignore_ascii_case("gt") {
        Some(0b1100)
    } else if name.eq_ignore_ascii_case("le") {
        Some(0b1101)
    } else if name.eq_ignore_ascii_case("al") {
        Some(0b1110)
    } else if name.eq_ignore_ascii_case("nv") {
        Some(0b1111)
    } else {
        None
    }
}

pub(crate) fn expr_symbol_name(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Symbol { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

/// Encodes `dmb`, `dsb`, and `isb` barrier instructions.
pub(crate) fn encode_barrier(ops: &[Operand], op2: u32) -> Result<u32> {
    let crm = match ops {
        [] if op2 == 0b110 => 0b1111, // `isb` defaults to `sy`
        [single] => {
            let (expr, shift) = as_imm(single)?;
            if shift.is_some() {
                return Err(Error::new(ErrorKind::InvalidShift));
            }
            if let Some(name) = expr_symbol_name(expr) {
                parse_barrier_option(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?
            } else {
                let val = eval_const(expr)?;
                if !(0..=15).contains(&val) {
                    return Err(out_of_range());
                }
                u32::try_from(val).unwrap_or(0)
            }
        }
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok(0xd503_309f | (crm << 8) | (op2 << 5))
}

fn parse_barrier_option(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "oshld" => Some(0b0001),
        "oshst" => Some(0b0010),
        "osh" => Some(0b0011),
        "nshld" => Some(0b0101),
        "nshst" => Some(0b0110),
        "nsh" => Some(0b0111),
        "ishld" => Some(0b1001),
        "ishst" => Some(0b1010),
        "ish" => Some(0b1011),
        "ld" => Some(0b1101),
        "st" => Some(0b1110),
        "sy" => Some(0b1111),
        _ => None,
    }
}

/// Encodes an architectural system register into `(op0, op1, CRn, CRm, op2)` packed into bits 20..5.
fn parse_sysreg(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let tuple = match lower.as_str() {
        "midr_el1" => (3, 0, 0, 0, 0),
        "mpidr_el1" => (3, 0, 0, 0, 5),
        "sctlr_el1" => (3, 0, 1, 0, 0),
        "vbar_el1" => (3, 0, 12, 0, 0),
        "elr_el1" => (3, 0, 4, 0, 1),
        "spsr_el1" => (3, 0, 4, 0, 0),
        "sp_el0" => (3, 0, 4, 1, 0),
        "ctr_el0" => (3, 3, 0, 0, 1),
        "dczid_el0" => (3, 3, 0, 0, 7),
        "nzcv" => (3, 3, 4, 2, 0),
        "daif" => (3, 3, 4, 2, 1),
        "fpcr" => (3, 3, 4, 4, 0),
        "fpsr" => (3, 3, 4, 4, 1),
        "tpidr_el0" => (3, 3, 13, 0, 2),
        "tpidrro_el0" => (3, 3, 13, 0, 3),
        "cntfrq_el0" => (3, 3, 14, 0, 0),
        "cntvct_el0" => (3, 3, 14, 0, 2),
        _ => parse_generic_sysreg(&lower)?,
    };
    let (op0, op1, crn, crm, op2) = tuple;
    Some(((op0 - 2) << 19) | (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5))
}

fn parse_generic_sysreg(lower: &str) -> Option<(u32, u32, u32, u32, u32)> {
    let rest = lower.strip_prefix('s')?;
    let mut parts = rest.split('_');
    let op0: u32 = parts.next()?.parse().ok()?;
    let op1: u32 = parts.next()?.parse().ok()?;
    let crn: u32 = parts.next()?.strip_prefix('c')?.parse().ok()?;
    let crm: u32 = parts.next()?.strip_prefix('c')?.parse().ok()?;
    let op2: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some()
        || !(2..=3).contains(&op0)
        || op1 > 7
        || crn > 15
        || crm > 15
        || op2 > 7
    {
        return None;
    }
    Some((op0, op1, crn, crm, op2))
}

pub(crate) fn encode_mrs(ops: &[Operand]) -> Result<u32> {
    let [dst_op, sys_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let dst = as_plain_reg(dst_op)?;
    if !dst.is_int_reg() || !dst.is64() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rt = field_gpr_zr(dst)?;
    let (expr, shift) = as_imm(sys_op)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let name = expr_symbol_name(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let sys = parse_sysreg(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(0xd530_0000 | sys | rt)
}

pub(crate) fn encode_msr(ops: &[Operand]) -> Result<u32> {
    let [sys_op, src_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (expr, shift) = as_imm(sys_op)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let name = expr_symbol_name(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let sys = parse_sysreg(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let src = as_plain_reg(src_op)?;
    if !src.is_int_reg() || !src.is64() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rt = field_gpr_zr(src)?;
    Ok(0xd510_0000 | sys | rt)
}

/// Encodes exclusive / acquire / release loads and stores.
pub(crate) fn encode_exclusive_load(
    ops: &[Operand],
    size_fixed: Option<u32>,
    o0: u32,
    o2: u32,
) -> Result<u32> {
    let [rt_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    if !rt_reg.is_int_reg() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let size = match size_fixed {
        Some(s) => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            s
        }
        None => {
            if rt_reg.is64() {
                0b11
            } else {
                0b10
            }
        }
    };
    let rt = field_gpr_zr(rt_reg)?;
    let rn = zero_offset_base(mem_op)?;
    Ok((size << 30)
        | (0b00_1000 << 24)
        | (o2 << 23)
        | (1 << 22)
        | (0x1f << 16)
        | (o0 << 15)
        | (0x1f << 10)
        | (rn << 5)
        | rt)
}

pub(crate) fn encode_stlr(ops: &[Operand], size_fixed: Option<u32>) -> Result<u32> {
    let [rt_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    if !rt_reg.is_int_reg() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let size = match size_fixed {
        Some(s) => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            s
        }
        None => {
            if rt_reg.is64() {
                0b11
            } else {
                0b10
            }
        }
    };
    let rt = field_gpr_zr(rt_reg)?;
    let rn = zero_offset_base(mem_op)?;
    Ok((size << 30)
        | (0b00_1000 << 24)
        | (1 << 23)
        | (0x1f << 16)
        | (1 << 15)
        | (0x1f << 10)
        | (rn << 5)
        | rt)
}

pub(crate) fn encode_stxr(ops: &[Operand], size_fixed: Option<u32>, o0: u32) -> Result<u32> {
    let [ws_op, rt_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let ws_reg = as_plain_reg(ws_op)?;
    if !ws_reg.is_int_reg() || ws_reg.is64() {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let rs = field_gpr_zr(ws_reg)?;
    let rt_reg = as_plain_reg(rt_op)?;
    if !rt_reg.is_int_reg() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let size = match size_fixed {
        Some(s) => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            s
        }
        None => {
            if rt_reg.is64() {
                0b11
            } else {
                0b10
            }
        }
    };
    let rt = field_gpr_zr(rt_reg)?;
    let rn = zero_offset_base(mem_op)?;
    Ok((size << 30) | (0b00_1000 << 24) | (rs << 16) | (o0 << 15) | (0x1f << 10) | (rn << 5) | rt)
}

/// Encodes LSE `cas*`, `ldadd*`, `swp*`.
pub(crate) fn encode_lse_atomic(
    ops: &[Operand],
    kind: LseKind,
    size_fixed: Option<u32>,
    a: u32,
    r: u32,
) -> Result<u32> {
    let [rs_op, rt_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs_reg = as_plain_reg(rs_op)?;
    let rt_reg = as_plain_reg(rt_op)?;
    let is64 = same_width(rs_reg, rt_reg)?;
    let size = match size_fixed {
        Some(s) => {
            if is64 {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            s
        }
        None => {
            if is64 {
                0b11
            } else {
                0b10
            }
        }
    };
    let rs = field_gpr_zr(rs_reg)?;
    let rt = field_gpr_zr(rt_reg)?;
    let rn = zero_offset_base(mem_op)?;
    let word = match kind {
        LseKind::Cas => {
            (size << 30)
                | (0b00_1000_1 << 23)
                | (a << 22)
                | (1 << 21)
                | (rs << 16)
                | (r << 15)
                | (0x1f << 10)
                | (rn << 5)
                | rt
        }
        LseKind::Ldadd => {
            (size << 30)
                | (0b11_1000 << 24)
                | (a << 23)
                | (r << 22)
                | (1 << 21)
                | (rs << 16)
                | (rn << 5)
                | rt
        }
        LseKind::Swp => {
            (size << 30)
                | (0b11_1000 << 24)
                | (a << 23)
                | (r << 22)
                | (1 << 21)
                | (rs << 16)
                | (0b1000_00 << 10)
                | (rn << 5)
                | rt
        }
    };
    Ok(word)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LseKind {
    Cas,
    Ldadd,
    Swp,
}

fn zero_offset_base(mem_op: &Operand) -> Result<u32> {
    let mem = as_mem(mem_op)?;
    if mem.mode() != IndexMode::Offset || mem.index().is_some() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if let Some(off) = mem.offset()
        && eval_const(off)? != 0
    {
        return Err(out_of_range());
    }
    let base = mem.base();
    if !base.is_int_reg() || !base.is64() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    field_gpr_sp(base)
}

// ---- FP / Advanced SIMD (NEON) encoders ------------------------------------

fn fp_ftype(reg: Register) -> Result<u32> {
    match reg.kind() {
        RegKind::FpS => Ok(0b00),
        RegKind::FpD => Ok(0b01),
        RegKind::FpH => Ok(0b11),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn encode_fp_binop(
    ops: &[Operand],
    opcode: u32,
    vec_op: (u32, u32, u32),
) -> Result<u32> {
    let [rd_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_plain_reg(rd_op)?;
    let rn = as_plain_reg(rn_op)?;
    let rm = as_plain_reg(rm_op)?;
    if rd.kind() == RegKind::Vec {
        if rn.kind() != RegKind::Vec || rm.kind() != RegKind::Vec {
            return Err(Error::new(ErrorKind::SizeMismatch));
        }
        let arr = rd
            .arrangement()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if rn.arrangement() != Some(arr) || rm.arrangement() != Some(arr) {
            return Err(Error::new(ErrorKind::SizeMismatch));
        }
        let (q, sz) = match arr {
            Arrangement::S2 => (0, 0),
            Arrangement::S4 => (1, 0),
            Arrangement::D2 => (1, 1),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let (u_bit, sz_hi, op_bits) = vec_op;
        return Ok((q << 30)
            | (u_bit << 29)
            | (0b0_1110 << 24)
            | (sz_hi << 23)
            | (sz << 22)
            | (1 << 21)
            | (u32::from(rm.enc()) << 16)
            | (op_bits << 10)
            | (u32::from(rn.enc()) << 5)
            | u32::from(rd.enc()));
    }
    if rd.kind() != rn.kind() || rn.kind() != rm.kind() {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let ftype = fp_ftype(rd)?;
    Ok((0b000_11110 << 24)
        | (ftype << 22)
        | (1 << 21)
        | (u32::from(rm.enc()) << 16)
        | (opcode << 12)
        | (0b10 << 10)
        | (u32::from(rn.enc()) << 5)
        | u32::from(rd.enc()))
}

pub(crate) fn encode_fp_madd(ops: &[Operand], o0: u32) -> Result<u32> {
    let [rd_op, rn_op, rm_op, ra_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_plain_reg(rd_op)?;
    let rn = as_plain_reg(rn_op)?;
    let rm = as_plain_reg(rm_op)?;
    let ra = as_plain_reg(ra_op)?;
    if rd.kind() != rn.kind() || rn.kind() != rm.kind() || rm.kind() != ra.kind() {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let ftype = fp_ftype(rd)?;
    Ok((0b000_11111 << 24)
        | (ftype << 22)
        | (u32::from(rm.enc()) << 16)
        | (o0 << 15)
        | (u32::from(ra.enc()) << 10)
        | (u32::from(rn.enc()) << 5)
        | u32::from(rd.enc()))
}

pub(crate) fn encode_fcmp(ops: &[Operand]) -> Result<u32> {
    let [rn_op, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rn = as_plain_reg(rn_op)?;
    let ftype = fp_ftype(rn)?;
    match second {
        Operand::Register { .. } => {
            let rm = as_plain_reg(second)?;
            if rm.kind() != rn.kind() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            Ok((0b000_11110 << 24)
                | (ftype << 22)
                | (1 << 21)
                | (u32::from(rm.enc()) << 16)
                | (0b0010_00 << 10)
                | (u32::from(rn.enc()) << 5))
        }
        Operand::Immediate { expr, shift: None } => {
            if eval_const(expr)? != 0 {
                return Err(out_of_range());
            }
            Ok((0b000_11110 << 24)
                | (ftype << 22)
                | (1 << 21)
                | (0b0010_00 << 10)
                | (u32::from(rn.enc()) << 5)
                | 0b01000)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn encode_fmov(ops: &[Operand]) -> Result<u32> {
    let [rd_op, rn_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_plain_reg(rd_op)?;
    let rn = as_plain_reg(rn_op)?;
    match (rd.kind(), rn.kind()) {
        (RegKind::FpS, RegKind::FpS) | (RegKind::FpD, RegKind::FpD) => {
            let ftype = fp_ftype(rd)?;
            Ok((0b000_11110 << 24)
                | (ftype << 22)
                | (1 << 21)
                | (0b010000 << 10)
                | (u32::from(rn.enc()) << 5)
                | u32::from(rd.enc()))
        }
        (RegKind::FpS, _) if rn.is_int_reg() && !rn.is64() => {
            let rn_enc = field_gpr_zr(rn)?;
            Ok(0x1e27_0000 | (rn_enc << 5) | u32::from(rd.enc()))
        }
        (_, RegKind::FpS) if rd.is_int_reg() && !rd.is64() => {
            let rd_enc = field_gpr_zr(rd)?;
            Ok(0x1e26_0000 | (u32::from(rn.enc()) << 5) | rd_enc)
        }
        (RegKind::FpD, _) if rn.is_int_reg() && rn.is64() => {
            let rn_enc = field_gpr_zr(rn)?;
            Ok(0x9e67_0000 | (rn_enc << 5) | u32::from(rd.enc()))
        }
        (_, RegKind::FpD) if rd.is_int_reg() && rd.is64() => {
            let rd_enc = field_gpr_zr(rd)?;
            Ok(0x9e66_0000 | (u32::from(rn.enc()) << 5) | rd_enc)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn encode_fcvt(ops: &[Operand]) -> Result<u32> {
    let [rd_op, rn_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_plain_reg(rd_op)?;
    let rn = as_plain_reg(rn_op)?;
    if rd.kind() == rn.kind() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let dst_type = fp_ftype(rd)?;
    let src_type = fp_ftype(rn)?;
    Ok((0b000_11110 << 24)
        | (src_type << 22)
        | (1 << 21)
        | (0b0001 << 17)
        | (dst_type << 15)
        | (0b10000 << 10)
        | (u32::from(rn.enc()) << 5)
        | u32::from(rd.enc()))
}

pub(crate) fn encode_fcvt_int(ops: &[Operand], to_int: bool, unsigned: bool) -> Result<u32> {
    let [rd_op, rn_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = as_plain_reg(rd_op)?;
    let rn = as_plain_reg(rn_op)?;
    if to_int {
        if !rd.is_int_reg() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let rd_enc = field_gpr_zr(rd)?;
        let ftype = fp_ftype(rn)?;
        let opcode = u32::from(unsigned);
        Ok((sf_bit(rd.is64()) << 31)
            | (0b00_11110 << 24)
            | (ftype << 22)
            | (1 << 21)
            | (0b11 << 19)
            | (opcode << 16)
            | (u32::from(rn.enc()) << 5)
            | rd_enc)
    } else {
        if !rn.is_int_reg() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let rn_enc = field_gpr_zr(rn)?;
        let ftype = fp_ftype(rd)?;
        let opcode = if unsigned { 0b011 } else { 0b010 };
        Ok((sf_bit(rn.is64()) << 31)
            | (0b00_11110 << 24)
            | (ftype << 22)
            | (1 << 21)
            | (opcode << 16)
            | (rn_enc << 5)
            | u32::from(rd.enc()))
    }
}

pub(crate) fn encode_vec_addsub(
    rd: Register,
    rn_op: &Operand,
    rm_op: &Operand,
    sub: bool,
) -> Result<u32> {
    let rn = as_plain_reg(rn_op)?;
    let rm = as_plain_reg(rm_op)?;
    if rn.kind() != RegKind::Vec || rm.kind() != RegKind::Vec {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let arr = rd
        .arrangement()
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if rn.arrangement() != Some(arr) || rm.arrangement() != Some(arr) {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let (q, size) = arr.q_size().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if size == 3 && q == 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok((q << 30)
        | (u32::from(sub) << 29)
        | (0b0_1110 << 24)
        | (size << 22)
        | (1 << 21)
        | (u32::from(rm.enc()) << 16)
        | (0b10000_1 << 10)
        | (u32::from(rn.enc()) << 5)
        | u32::from(rd.enc()))
}

pub(crate) fn encode_vec_logic(
    rd: Register,
    rn_op: &Operand,
    rm_op: &Operand,
    u_bit: u32,
    size: u32,
) -> Result<u32> {
    let rn = as_plain_reg(rn_op)?;
    let rm = as_plain_reg(rm_op)?;
    if rn.kind() != RegKind::Vec || rm.kind() != RegKind::Vec {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let arr = rd
        .arrangement()
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if rn.arrangement() != Some(arr) || rm.arrangement() != Some(arr) {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let q = match arr {
        Arrangement::B8 => 0,
        Arrangement::B16 => 1,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok((q << 30)
        | (u_bit << 29)
        | (0b0_1110 << 24)
        | (size << 22)
        | (1 << 21)
        | (u32::from(rm.enc()) << 16)
        | (0b00011_1 << 10)
        | (u32::from(rn.enc()) << 5)
        | u32::from(rd.enc()))
}

pub(crate) fn encode_ldst1(ops: &[Operand], is_load: bool) -> Result<u32> {
    let [vlist_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let vreg = as_plain_reg(vlist_op)?;
    if vreg.kind() != RegKind::Vec || vreg.list_len() == 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let arr = vreg
        .arrangement()
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (q, size) = arr.q_size().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let opcode = match vreg.list_len() {
        1 => 0b0111,
        2 => 0b1010,
        3 => 0b0110,
        _ => 0b0010,
    };
    let mem = as_mem(mem_op)?;
    let base = mem.base();
    if !base.is_int_reg() || !base.is64() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let rn = field_gpr_sp(base)?;
    let l = u32::from(is_load);
    match mem.mode() {
        IndexMode::Offset => {
            if mem.offset().is_some() || mem.index().is_some() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            Ok((q << 30)
                | (0b00_1100_0 << 23)
                | (l << 22)
                | (opcode << 12)
                | (size << 10)
                | (rn << 5)
                | u32::from(vreg.enc()))
        }
        IndexMode::PostIndex => {
            let rm = if let Some(idx) = mem.index() {
                if !idx.is_int_reg() || !idx.is64() || idx.is_sp() {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
                u32::from(idx.enc())
            } else {
                let off = mem.offset().ok_or(Error::new(ErrorKind::InvalidMemory))?;
                let bytes = eval_const(off)?;
                let expected = i128::from(vreg.list_len()) * if q == 1 { 16 } else { 8 };
                if bytes != expected {
                    return Err(out_of_range());
                }
                31
            };
            Ok((q << 30)
                | (0b00_1100_1 << 23)
                | (l << 22)
                | (rm << 16)
                | (opcode << 12)
                | (size << 10)
                | (rn << 5)
                | u32::from(vreg.enc()))
        }
        IndexMode::PreIndex => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

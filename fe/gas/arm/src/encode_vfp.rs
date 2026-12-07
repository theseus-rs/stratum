//! Core VFP and Advanced SIMD (NEON) instruction encoders for ARM (A32).
#![expect(
    clippy::many_single_char_names,
    reason = "ARM VFP/NEON bitfield names (d, n, m, p, q, r, s) mirror architectural notation"
)]

use crate::encode::{as_plain_reg, eval_const, expect_one, expect_three, expect_two};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{MemMode, RichOperand};
use crate::reg::{RegBank, Register};

/// Splits an `s0..s31` register number into `(hi4, lo1)` where `reg = (hi4 << 1) | lo1`.
const fn split_s(reg: Register) -> (u32, u32) {
    let n = reg.number() as u32;
    (n >> 1, n & 1)
}

/// Splits a `d0..d31` register number into `(hi1, lo4)` where `reg = (hi1 << 4) | lo4`.
const fn split_d(reg: Register) -> (u32, u32) {
    let n = reg.number() as u32;
    (n >> 4, n & 0xf)
}

/// Splits a `q0..q15` register number (as `2*q`) into `(hi1, lo4)`.
const fn split_q(reg: Register) -> (u32, u32) {
    let n = (reg.number() as u32) * 2;
    (n >> 4, n & 0xf)
}

pub(crate) fn encode_vfp(lower: &str, cond: u32, ops: &[RichOperand]) -> Option<Result<u32>> {
    match lower {
        "vadd.f32" => Some(encode_vfp_arith(cond, false, 0b0110, 0, ops)),
        "vadd.f64" => Some(encode_vfp_arith(cond, true, 0b0110, 0, ops)),
        "vsub.f32" => Some(encode_vfp_arith(cond, false, 0b0110, 1, ops)),
        "vsub.f64" => Some(encode_vfp_arith(cond, true, 0b0110, 1, ops)),
        "vmul.f32" => Some(encode_vfp_arith(cond, false, 0b0100, 0, ops)),
        "vmul.f64" => Some(encode_vfp_arith(cond, true, 0b0100, 0, ops)),
        "vdiv.f32" => Some(encode_vfp_arith(cond, false, 0b1000, 0, ops)),
        "vdiv.f64" => Some(encode_vfp_arith(cond, true, 0b1000, 0, ops)),
        "vmov" => Some(encode_vmov(cond, false, ops)),
        "vmov.f32" | "vmov.f64" => Some(encode_vmov(cond, true, ops)),
        "vcmp.f32" => Some(encode_vcmp(cond, false, ops)),
        "vcmp.f64" => Some(encode_vcmp(cond, true, ops)),
        "vmrs" => Some(encode_vmrs(cond, ops)),
        "vcvt.f64.f32" => Some(encode_vcvt_fp(cond, true, ops)),
        "vcvt.f32.f64" => Some(encode_vcvt_fp(cond, false, ops)),
        "vcvt.s32.f32" => Some(encode_vcvt_to_int(cond, false, true, ops)),
        "vcvt.u32.f32" => Some(encode_vcvt_to_int(cond, false, false, ops)),
        "vcvt.s32.f64" => Some(encode_vcvt_to_int(cond, true, true, ops)),
        "vcvt.u32.f64" => Some(encode_vcvt_to_int(cond, true, false, ops)),
        "vcvt.f32.s32" => Some(encode_vcvt_from_int(cond, false, true, ops)),
        "vcvt.f32.u32" => Some(encode_vcvt_from_int(cond, false, false, ops)),
        "vcvt.f64.s32" => Some(encode_vcvt_from_int(cond, true, true, ops)),
        "vcvt.f64.u32" => Some(encode_vcvt_from_int(cond, true, false, ops)),
        "vldr" | "vldr.32" | "vldr.64" => Some(encode_vldst(cond, true, ops)),
        "vstr" | "vstr.32" | "vstr.64" => Some(encode_vldst(cond, false, ops)),
        "vpush" => Some(encode_vpush_vpop(cond, false, ops)),
        "vpop" => Some(encode_vpush_vpop(cond, true, ops)),
        "vadd.i8" => Some(encode_neon_addsub(0, false, ops)),
        "vadd.i16" => Some(encode_neon_addsub(1, false, ops)),
        "vadd.i32" => Some(encode_neon_addsub(2, false, ops)),
        "vsub.i8" => Some(encode_neon_addsub(0, true, ops)),
        "vsub.i16" => Some(encode_neon_addsub(1, true, ops)),
        "vsub.i32" => Some(encode_neon_addsub(2, true, ops)),
        _ => None,
    }
}

fn encode_vfp_arith(
    cond: u32,
    double: bool,
    opc1: u32,
    op_bit: u32,
    ops: &[RichOperand],
) -> Result<u32> {
    let (d_op, n_op, m_op) = expect_three(ops)?;
    let rd = as_plain_reg(d_op)?;
    let rn = as_plain_reg(n_op)?;
    let rm = as_plain_reg(m_op)?;
    let bank = if double { RegBank::FpD } else { RegBank::FpS };
    if rd.bank() != bank || rn.bank() != bank || rm.bank() != bank {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let ((d, vd), (n, vn), (m, vm), sz) = if double {
        (split_d(rd), split_d(rn), split_d(rm), 1u32)
    } else {
        let (vd, d) = split_s(rd);
        let (vn, n) = split_s(rn);
        let (vm, m) = split_s(rm);
        ((d, vd), (n, vn), (m, vm), 0u32)
    };
    let p = (opc1 >> 3) & 1;
    let q = (opc1 >> 2) & 1;
    let r = (opc1 >> 1) & 1;
    let s = opc1 & 1;
    Ok(cond
        | (0b1110 << 24)
        | (p << 23)
        | (d << 22)
        | (q << 21)
        | (r << 20)
        | (vn << 16)
        | (vd << 12)
        | (0b101 << 9)
        | (sz << 8)
        | (n << 7)
        | (op_bit << 6)
        | (m << 5)
        | (s << 4)
        | vm)
}

fn encode_vmov(cond: u32, force_vfp: bool, ops: &[RichOperand]) -> Result<u32> {
    let (dst_op, src_op) = expect_two(ops)?;
    let dst = as_plain_reg(dst_op)?;
    let src = as_plain_reg(src_op)?;
    match (dst.bank(), src.bank()) {
        (RegBank::FpS, RegBank::FpS) => {
            let (vd, d) = split_s(dst);
            let (vm, m) = split_s(src);
            Ok(cond | 0x0eb0_0a40 | (d << 22) | (vd << 12) | (m << 5) | vm)
        }
        (RegBank::FpD, RegBank::FpD) => {
            let (d, vd) = split_d(dst);
            let (m, vm) = split_d(src);
            if !force_vfp && cond == 0xe000_0000 {
                Ok(0xf220_0110 | (d << 22) | (vm << 16) | (vd << 12) | (m << 7) | (m << 5) | vm)
            } else {
                Ok(cond | 0x0eb0_0b40 | (d << 22) | (vd << 12) | (m << 5) | vm)
            }
        }
        (RegBank::FpS, RegBank::Gpr) => {
            let (vn, n) = split_s(dst);
            Ok(cond | 0x0e00_0a10 | (vn << 16) | (u32::from(src.number()) << 12) | (n << 7))
        }
        (RegBank::Gpr, RegBank::FpS) => {
            let (vn, n) = split_s(src);
            Ok(cond | 0x0e10_0a10 | (vn << 16) | (u32::from(dst.number()) << 12) | (n << 7))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_vcmp(cond: u32, double: bool, ops: &[RichOperand]) -> Result<u32> {
    let (dst_op, second) = expect_two(ops)?;
    let dst = as_plain_reg(dst_op)?;
    let bank = if double { RegBank::FpD } else { RegBank::FpS };
    if dst.bank() != bank {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let ((d, vd), sz) = if double {
        (split_d(dst), 1u32)
    } else {
        let (vd, d) = split_s(dst);
        ((d, vd), 0u32)
    };
    match second {
        RichOperand::Register { reg, shift: None } if reg.bank() == bank => {
            let (m, vm) = if double {
                split_d(*reg)
            } else {
                let (vm, m) = split_s(*reg);
                (m, vm)
            };
            Ok(cond | 0x0eb4_0a40 | (d << 22) | (vd << 12) | (sz << 8) | (m << 5) | vm)
        }
        RichOperand::Immediate(expr) => {
            if eval_const(expr)? != 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            Ok(cond | 0x0eb5_0a40 | (d << 22) | (vd << 12) | (sz << 8))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_vmrs(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let (dst_op, src_op) = expect_two(ops)?;
    let RichOperand::Target(src_expr) = src_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let stratum_gas_expr::Expr::Symbol { name: src_name, .. } = src_expr else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !src_name.eq_ignore_ascii_case("fpscr") {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rt = match dst_op {
        RichOperand::Target(stratum_gas_expr::Expr::Symbol { name, .. })
            if name.eq_ignore_ascii_case("apsr_nzcv") =>
        {
            15u32
        }
        RichOperand::Register { reg, shift: None } if reg.is_gpr() => u32::from(reg.number()),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(cond | 0x0ef1_0a10 | (rt << 12))
}

fn encode_vcvt_fp(cond: u32, s_to_d: bool, ops: &[RichOperand]) -> Result<u32> {
    let (dst_op, src_op) = expect_two(ops)?;
    let dst = as_plain_reg(dst_op)?;
    let src = as_plain_reg(src_op)?;
    if s_to_d {
        if dst.bank() != RegBank::FpD || src.bank() != RegBank::FpS {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let (d, vd) = split_d(dst);
        let (vm, m) = split_s(src);
        Ok(cond | 0x0eb7_0ac0 | (d << 22) | (vd << 12) | (m << 5) | vm)
    } else {
        if dst.bank() != RegBank::FpS || src.bank() != RegBank::FpD {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let (vd, d) = split_s(dst);
        let (m, vm) = split_d(src);
        Ok(cond | 0x0eb7_0bc0 | (d << 22) | (vd << 12) | (m << 5) | vm)
    }
}

fn encode_vcvt_to_int(
    cond: u32,
    from_double: bool,
    signed: bool,
    ops: &[RichOperand],
) -> Result<u32> {
    let (dst_op, src_op) = expect_two(ops)?;
    let dst = as_plain_reg(dst_op)?;
    let src = as_plain_reg(src_op)?;
    let src_bank = if from_double {
        RegBank::FpD
    } else {
        RegBank::FpS
    };
    if dst.bank() != RegBank::FpS || src.bank() != src_bank {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let (vd, d) = split_s(dst);
    let (m, vm) = if from_double {
        split_d(src)
    } else {
        let (vm, m) = split_s(src);
        (m, vm)
    };
    let opc2 = if signed { 0b101 } else { 0b100 };
    let sz = u32::from(from_double);
    Ok(cond | 0x0eb8_0ac0 | (d << 22) | (opc2 << 16) | (vd << 12) | (sz << 8) | (m << 5) | vm)
}

fn encode_vcvt_from_int(
    cond: u32,
    to_double: bool,
    signed: bool,
    ops: &[RichOperand],
) -> Result<u32> {
    let (dst_op, src_op) = expect_two(ops)?;
    let dst = as_plain_reg(dst_op)?;
    let src = as_plain_reg(src_op)?;
    let dst_bank = if to_double {
        RegBank::FpD
    } else {
        RegBank::FpS
    };
    if dst.bank() != dst_bank || src.bank() != RegBank::FpS {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let (d, vd) = if to_double {
        split_d(dst)
    } else {
        let (vd, d) = split_s(dst);
        (d, vd)
    };
    let (vm, m) = split_s(src);
    let sz = u32::from(to_double);
    let op = u32::from(signed);
    Ok(cond | 0x0eb8_0a40 | (d << 22) | (vd << 12) | (sz << 8) | (op << 7) | (m << 5) | vm)
}

fn encode_vldst(cond: u32, is_load: bool, ops: &[RichOperand]) -> Result<u32> {
    let (reg_op, mem_op) = expect_two(ops)?;
    let reg = as_plain_reg(reg_op)?;
    let RichOperand::Memory(mem) = mem_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if mem.mode() != MemMode::Offset || mem.index().is_some() || !mem.base().is_gpr() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let ((d, vd), sz) = match reg.bank() {
        RegBank::FpS => {
            let (vd, d) = split_s(reg);
            ((d, vd), 0u32)
        }
        RegBank::FpD => (split_d(reg), 1u32),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let offset = match mem.offset() {
        Some(expr) => eval_const(expr)?,
        None => 0,
    };
    let (u_bit, mag) = if offset < 0 {
        (0u32, -offset)
    } else {
        (1u32, offset)
    };
    if mag % 4 != 0 || mag / 4 > 255 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm8 = u32::try_from(mag / 4).unwrap_or(0);
    let l = u32::from(is_load);
    Ok(cond
        | 0x0d00_0a00
        | (u_bit << 23)
        | (d << 22)
        | (l << 20)
        | (u32::from(mem.base().number()) << 16)
        | (vd << 12)
        | (sz << 8)
        | imm8)
}

fn encode_vpush_vpop(cond: u32, is_pop: bool, ops: &[RichOperand]) -> Result<u32> {
    let RichOperand::List(list) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let Some((bank, start, count)) = list.vfp() else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let (d, vd, sz, imm8) = if bank == RegBank::FpS {
        let vd = u32::from(start >> 1);
        let d = u32::from(start & 1);
        (d, vd, 0u32, u32::from(count))
    } else {
        if count > 16 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let d = u32::from(start >> 4);
        let vd = u32::from(start & 0xf);
        (d, vd, 1u32, u32::from(count) * 2)
    };
    let base = if is_pop { 0x0cbd_0a00 } else { 0x0d2d_0a00 };
    Ok(cond | base | (d << 22) | (vd << 12) | (sz << 8) | imm8)
}

fn encode_neon_addsub(size: u32, sub: bool, ops: &[RichOperand]) -> Result<u32> {
    let (d_op, n_op, m_op) = expect_three(ops)?;
    let rd = as_plain_reg(d_op)?;
    let rn = as_plain_reg(n_op)?;
    let rm = as_plain_reg(m_op)?;
    if rd.bank() != rn.bank() || rn.bank() != rm.bank() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let ((d, vd), (n, vn), (m, vm), q) = match rd.bank() {
        RegBank::FpD => (split_d(rd), split_d(rn), split_d(rm), 0u32),
        RegBank::FpQ => (split_q(rd), split_q(rn), split_q(rm), 1u32),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let u = u32::from(sub);
    Ok(0xf200_0800
        | (u << 24)
        | (d << 22)
        | (size << 20)
        | (vn << 16)
        | (vd << 12)
        | (n << 7)
        | (q << 6)
        | (m << 5)
        | vm)
}

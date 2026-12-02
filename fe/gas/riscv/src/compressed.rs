//! Compressed 16-bit RISC-V (C + Zcb) instruction encoding for GAS.

use crate::encode::{branch_sym_or_imm, gpr_at, imm_at, mem_at, reg_at};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::Operand;
use crate::reg::RegClass;
use crate::reloc::{ElfRelocKind, ElfRelocReq};
use alloc::vec::Vec;
use stratum_gas_expr::eval;

fn prime(num: u8) -> Result<u16> {
    if (8..=15).contains(&num) {
        Ok(u16::from(num - 8))
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn nonzero(num: u8) -> Result<u16> {
    if num == 0 {
        Err(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(u16::from(num))
    }
}

fn scaled_uimm(val: i128, align: i128, max: i128, allow_zero: bool) -> Result<u16> {
    let min = if allow_zero { 0 } else { align };
    if val < min || val > max || val % align != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(u16::try_from(val).unwrap_or(0))
}

fn simm6(val: i128) -> Result<u16> {
    if (-32..=31).contains(&val) {
        let bits = u16::try_from(val & 0x3f).unwrap_or(0);
        Ok((((bits >> 5) & 1) << 12) | ((bits & 0x1f) << 2))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn shamt6_nz(val: i128) -> Result<u16> {
    if (1..=63).contains(&val) {
        let bits = u16::try_from(val).unwrap_or(0);
        Ok((((bits >> 5) & 1) << 12) | ((bits & 0x1f) << 2))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn mem_off(mem: &crate::operand::Mem) -> Result<i128> {
    match mem.offset() {
        Some(expr) => eval(expr, &|_| None).ok_or(Error::new(ErrorKind::UnsupportedForm)),
        None => Ok(0),
    }
}

fn expect_len(ops: &[Operand], n: usize) -> Result<()> {
    if ops.len() == n {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn clw_imm(imm: u16) -> u16 {
    (((imm >> 3) & 0x7) << 10) | (((imm >> 2) & 1) << 6) | (((imm >> 6) & 1) << 5)
}

fn cld_imm(imm: u16) -> u16 {
    (((imm >> 3) & 0x7) << 10) | (((imm >> 6) & 0x3) << 5)
}

fn cj_imm(val: i128) -> Result<u16> {
    if !(-2048..=2046).contains(&val) || val % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm = u16::try_from(val & 0x0fff).unwrap_or(0);
    Ok((((imm >> 11) & 1) << 12)
        | (((imm >> 4) & 1) << 11)
        | (((imm >> 8) & 0x3) << 9)
        | (((imm >> 10) & 1) << 8)
        | (((imm >> 6) & 1) << 7)
        | (((imm >> 7) & 1) << 6)
        | (((imm >> 1) & 0x7) << 3)
        | (((imm >> 5) & 1) << 2))
}

fn cb_imm(val: i128) -> Result<u16> {
    if !(-256..=254).contains(&val) || val % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm = u16::try_from(val & 0x01ff).unwrap_or(0);
    Ok((((imm >> 8) & 1) << 12)
        | (((imm >> 3) & 0x3) << 10)
        | (((imm >> 6) & 0x3) << 5)
        | (((imm >> 1) & 0x3) << 3)
        | (((imm >> 5) & 1) << 2))
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch table covers all RV64GC + Zcb compressed instructions"
)]
pub(crate) fn try_encode(
    mnemonic: &str,
    ops: &[Operand],
    bytes: &mut Vec<u8>,
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<bool> {
    let hw: u16 = match mnemonic {
        "c.unimp" => {
            expect_len(ops, 0)?;
            0x0000
        }
        "c.nop" => {
            expect_len(ops, 0)?;
            0x0001
        }
        "c.ebreak" => {
            expect_len(ops, 0)?;
            0x9002
        }
        "c.addi4spn" => {
            expect_len(ops, 3)?;
            let rd = prime(gpr_at(ops, 0)?.number())?;
            if gpr_at(ops, 1)?.number() != 2 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let imm = scaled_uimm(imm_at(ops, 2)?, 4, 1020, false)?;
            let bits = (((imm >> 4) & 0x3) << 11)
                | (((imm >> 6) & 0xf) << 7)
                | (((imm >> 2) & 1) << 6)
                | (((imm >> 3) & 1) << 5);
            bits | (rd << 2)
        }
        "c.lw" | "c.sw" => {
            expect_len(ops, 2)?;
            let r = prime(gpr_at(ops, 0)?.number())?;
            let mem = mem_at(ops, 1)?;
            let base = prime(mem.base().number())?;
            let imm = scaled_uimm(mem_off(mem)?, 4, 124, true)?;
            let op = if mnemonic == "c.lw" { 0x4000 } else { 0xc000 };
            op | clw_imm(imm) | (base << 7) | (r << 2)
        }
        "c.ld" | "c.sd" | "c.fld" | "c.fsd" => {
            expect_len(ops, 2)?;
            let is_fp = mnemonic == "c.fld" || mnemonic == "c.fsd";
            let r = reg_at(ops, 0, if is_fp { RegClass::Fpr } else { RegClass::Gpr })?;
            let rp = prime(r.number())?;
            let mem = mem_at(ops, 1)?;
            let base = prime(mem.base().number())?;
            let imm = scaled_uimm(mem_off(mem)?, 8, 248, true)?;
            let op = match mnemonic {
                "c.ld" => 0x6000,
                "c.sd" => 0xe000,
                "c.fld" => 0x2000,
                _ => 0xa000,
            };
            op | cld_imm(imm) | (base << 7) | (rp << 2)
        }
        "c.lbu" | "c.sb" => {
            expect_len(ops, 2)?;
            let r = prime(gpr_at(ops, 0)?.number())?;
            let mem = mem_at(ops, 1)?;
            let base = prime(mem.base().number())?;
            let imm = scaled_uimm(mem_off(mem)?, 1, 3, true)?;
            let op = if mnemonic == "c.lbu" { 0x8000 } else { 0x8800 };
            op | (base << 7) | ((imm & 1) << 6) | (((imm >> 1) & 1) << 5) | (r << 2)
        }
        "c.lhu" | "c.lh" | "c.sh" => {
            expect_len(ops, 2)?;
            let r = prime(gpr_at(ops, 0)?.number())?;
            let mem = mem_at(ops, 1)?;
            let base = prime(mem.base().number())?;
            let imm = scaled_uimm(mem_off(mem)?, 2, 2, true)?;
            let op = match mnemonic {
                "c.lhu" => 0x8400,
                "c.lh" => 0x8440,
                _ => 0x8c00,
            };
            op | (base << 7) | (((imm >> 1) & 1) << 5) | (r << 2)
        }
        "c.addi" | "c.addiw" | "c.li" => {
            expect_len(ops, 2)?;
            let rd = nonzero(gpr_at(ops, 0)?.number())?;
            let val = imm_at(ops, 1)?;
            if mnemonic == "c.addi" && val == 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let op = match mnemonic {
                "c.addi" => 0x0001,
                "c.addiw" => 0x2001,
                _ => 0x4001,
            };
            op | simm6(val)? | (rd << 7)
        }
        "c.addi16sp" => {
            expect_len(ops, 2)?;
            if gpr_at(ops, 0)?.number() != 2 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let val = imm_at(ops, 1)?;
            if val == 0 || !(-512..=496).contains(&val) || val % 16 != 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let imm = u16::try_from(val & 0x03ff).unwrap_or(0);
            0x6101
                | (((imm >> 9) & 1) << 12)
                | (((imm >> 4) & 1) << 6)
                | (((imm >> 6) & 1) << 5)
                | (((imm >> 7) & 0x3) << 3)
                | (((imm >> 5) & 1) << 2)
        }
        "c.lui" => {
            expect_len(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            if rd == 0 || rd == 2 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let val = imm_at(ops, 1)?;
            let bits: u16 = if (1..=31).contains(&val)
                || (0x000f_ffe0..=0x000f_ffff).contains(&val)
                || (-32..=-1).contains(&val)
            {
                u16::try_from(val & 0x3f).unwrap_or(0)
            } else {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            };
            0x6001 | (((bits >> 5) & 1) << 12) | ((bits & 0x1f) << 2) | (u16::from(rd) << 7)
        }
        "c.srli" | "c.srai" => {
            expect_len(ops, 2)?;
            let rd = prime(gpr_at(ops, 0)?.number())?;
            let op = if mnemonic == "c.srli" { 0x8001 } else { 0x8401 };
            op | shamt6_nz(imm_at(ops, 1)?)? | (rd << 7)
        }
        "c.andi" => {
            expect_len(ops, 2)?;
            let rd = prime(gpr_at(ops, 0)?.number())?;
            0x8801 | simm6(imm_at(ops, 1)?)? | (rd << 7)
        }
        "c.slli" => {
            expect_len(ops, 2)?;
            let rd = nonzero(gpr_at(ops, 0)?.number())?;
            0x0002 | shamt6_nz(imm_at(ops, 1)?)? | (rd << 7)
        }
        "c.sub" | "c.xor" | "c.or" | "c.and" | "c.subw" | "c.addw" | "c.mul" => {
            expect_len(ops, 2)?;
            let rd = prime(gpr_at(ops, 0)?.number())?;
            let rs2 = prime(gpr_at(ops, 1)?.number())?;
            let op = match mnemonic {
                "c.sub" => 0x8c01,
                "c.xor" => 0x8c21,
                "c.or" => 0x8c41,
                "c.and" => 0x8c61,
                "c.subw" => 0x9c01,
                "c.addw" => 0x9c21,
                _ => 0x9c41,
            };
            op | (rd << 7) | (rs2 << 2)
        }
        "c.zext.b" | "c.sext.b" | "c.zext.h" | "c.sext.h" | "c.zext.w" | "c.not" => {
            expect_len(ops, 1)?;
            let rd = prime(gpr_at(ops, 0)?.number())?;
            let op = match mnemonic {
                "c.zext.b" => 0x9c61,
                "c.sext.b" => 0x9c65,
                "c.zext.h" => 0x9c69,
                "c.sext.h" => 0x9c6d,
                "c.zext.w" => 0x9c71,
                _ => 0x9c75,
            };
            op | (rd << 7)
        }
        "c.j" => {
            expect_len(ops, 1)?;
            let imm = branch_sym_or_imm(ops, 0, ElfRelocKind::RvcJump, relocs, |v| {
                cj_imm(v).map(u32::from)
            })?;
            0xa001 | ((imm & 0xffff) as u16)
        }
        "c.beqz" | "c.bnez" => {
            expect_len(ops, 2)?;
            let rs1 = prime(gpr_at(ops, 0)?.number())?;
            let imm = branch_sym_or_imm(ops, 1, ElfRelocKind::RvcBranch, relocs, |v| {
                cb_imm(v).map(u32::from)
            })?;
            let op = if mnemonic == "c.beqz" { 0xc001 } else { 0xe001 };
            op | ((imm & 0xffff) as u16) | (rs1 << 7)
        }
        "c.lwsp" | "c.ldsp" | "c.fldsp" => {
            expect_len(ops, 2)?;
            let rd = if mnemonic == "c.fldsp" {
                u16::from(reg_at(ops, 0, RegClass::Fpr)?.number())
            } else {
                nonzero(gpr_at(ops, 0)?.number())?
            };
            let mem = mem_at(ops, 1)?;
            if mem.base().number() != 2 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            if mnemonic == "c.lwsp" {
                let imm = scaled_uimm(mem_off(mem)?, 4, 252, true)?;
                0x4002
                    | (((imm >> 5) & 1) << 12)
                    | (((imm >> 2) & 0x7) << 4)
                    | (((imm >> 6) & 0x3) << 2)
                    | (rd << 7)
            } else {
                let imm = scaled_uimm(mem_off(mem)?, 8, 504, true)?;
                let op = if mnemonic == "c.ldsp" { 0x6002 } else { 0x2002 };
                op | (((imm >> 5) & 1) << 12)
                    | (((imm >> 3) & 0x3) << 5)
                    | (((imm >> 6) & 0x7) << 2)
                    | (rd << 7)
            }
        }
        "c.swsp" | "c.sdsp" | "c.fsdsp" => {
            expect_len(ops, 2)?;
            let is_fp = mnemonic == "c.fsdsp";
            let rs2 = u16::from(
                reg_at(ops, 0, if is_fp { RegClass::Fpr } else { RegClass::Gpr })?.number(),
            );
            let mem = mem_at(ops, 1)?;
            if mem.base().number() != 2 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            if mnemonic == "c.swsp" {
                let imm = scaled_uimm(mem_off(mem)?, 4, 252, true)?;
                0xc002 | (((imm >> 2) & 0xf) << 9) | (((imm >> 6) & 0x3) << 7) | (rs2 << 2)
            } else {
                let imm = scaled_uimm(mem_off(mem)?, 8, 504, true)?;
                let op = if mnemonic == "c.sdsp" { 0xe002 } else { 0xa002 };
                op | (((imm >> 3) & 0x7) << 10) | (((imm >> 6) & 0x7) << 7) | (rs2 << 2)
            }
        }
        "c.jr" | "c.jalr" => {
            expect_len(ops, 1)?;
            let rs1 = nonzero(gpr_at(ops, 0)?.number())?;
            let op = if mnemonic == "c.jr" { 0x8002 } else { 0x9002 };
            op | (rs1 << 7)
        }
        "c.mv" | "c.add" => {
            expect_len(ops, 2)?;
            let rd = nonzero(gpr_at(ops, 0)?.number())?;
            let rs2 = nonzero(gpr_at(ops, 1)?.number())?;
            let op = if mnemonic == "c.mv" { 0x8002 } else { 0x9002 };
            op | (rd << 7) | (rs2 << 2)
        }
        _ => return Ok(false),
    };
    bytes.extend_from_slice(&hw.to_le_bytes());
    Ok(true)
}

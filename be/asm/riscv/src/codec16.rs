use stratum_asm::{AsmModule, Error, Expr, Instruction, Operand, Result};

use crate::alloc_prelude::{Vec, vec};
use crate::tables::OPS_16;
use crate::{
    Form16, OpDef16, RegisterClass, Xlen, decoded16, expect_operands, immediate_value, memory,
    memory_operand, operand, register, register_operand, require_xlen, sign_extend, signed_field,
    unsigned_immediate,
};

const fn reg_prime(bits: u16, shift: u32) -> u8 {
    8 + (((bits >> shift) & 0x7) as u8)
}

const fn reg_full(bits: u16, shift: u32) -> u8 {
    ((bits >> shift) & 0x1f) as u8
}

fn require_prime(reg: u8, what: &'static str) -> Result<u16> {
    if (8..=15).contains(&reg) {
        Ok(u16::from(reg - 8))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn require_nonzero_reg(reg: u8, what: &'static str) -> Result<u16> {
    if reg == 0 {
        Err(Error::ValueOutOfRange(what))
    } else {
        Ok(u16::from(reg))
    }
}

fn prime_reg(
    module: &AsmModule,
    operands: &[Operand],
    idx: usize,
    cls: RegisterClass,
    what: &'static str,
) -> Result<u16> {
    require_prime(
        register_operand(module, operand(operands, idx)?, cls)?,
        what,
    )
}

fn prime_gpr(
    module: &AsmModule,
    operands: &[Operand],
    idx: usize,
    what: &'static str,
) -> Result<u16> {
    prime_reg(module, operands, idx, RegisterClass::Gpr, what)
}

fn fpr_u16(module: &AsmModule, operands: &[Operand], idx: usize) -> Result<u16> {
    let reg = register_operand(module, operand(operands, idx)?, RegisterClass::Fpr)?;
    Ok(u16::from(reg))
}

fn simm6_op(
    module: &AsmModule,
    operands: &[Operand],
    idx: usize,
    what: &'static str,
) -> Result<u32> {
    signed_field(immediate_value(module, operand(operands, idx)?)?, 6, what)
}

fn sp_mem(module: &mut AsmModule, imm: u16) -> Result<Operand> {
    memory(module, 2, i128::from(imm), RegisterClass::Gpr)
}

fn nonzero_gpr(
    module: &AsmModule,
    operands: &[Operand],
    idx: usize,
    what: &'static str,
) -> Result<u16> {
    require_nonzero_reg(
        register_operand(module, operand(operands, idx)?, RegisterClass::Gpr)?,
        what,
    )
}

fn scaled_uimm(
    value: i128,
    align: i128,
    max: i128,
    allow_zero: bool,
    what: &'static str,
) -> Result<u16> {
    let min = if allow_zero { 0 } else { align };
    if value < min || value > max || value % align != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(u16::try_from(value).unwrap_or(0))
}

fn encode_ci_imm6(imm: u32) -> u16 {
    let lo = (imm & 0x1f) as u16;
    let hi = ((imm >> 5) & 0x1) as u16;
    (hi << 12) | (lo << 2)
}

const fn decode_ci_imm6(hw: u16) -> u32 {
    ((((hw >> 12) & 0x1) << 5) | ((hw >> 2) & 0x1f)) as u32
}

const fn encode_addi4spn_imm(imm: u16) -> u16 {
    (((imm >> 4) & 0x3) << 11)
        | (((imm >> 6) & 0xf) << 7)
        | (((imm >> 2) & 0x1) << 6)
        | (((imm >> 3) & 0x1) << 5)
}

const fn decode_addi4spn_imm(hw: u16) -> u16 {
    (((hw >> 11) & 0x3) << 4)
        | (((hw >> 7) & 0xf) << 6)
        | (((hw >> 6) & 0x1) << 2)
        | (((hw >> 5) & 0x1) << 3)
}

const fn encode_clw_imm(imm: u16) -> u16 {
    (((imm >> 3) & 0x7) << 10) | (((imm >> 2) & 0x1) << 6) | (((imm >> 6) & 0x1) << 5)
}

const fn decode_clw_imm(hw: u16) -> u16 {
    (((hw >> 10) & 0x7) << 3) | (((hw >> 6) & 0x1) << 2) | (((hw >> 5) & 0x1) << 6)
}

const fn encode_cld_imm(imm: u16) -> u16 {
    (((imm >> 3) & 0x7) << 10) | (((imm >> 6) & 0x3) << 5)
}

const fn decode_cld_imm(hw: u16) -> u16 {
    (((hw >> 10) & 0x7) << 3) | (((hw >> 5) & 0x3) << 6)
}

const fn low16(v: u32) -> u16 {
    (v & 0xffff) as u16
}

const fn encode_addi16sp_imm(imm: u32) -> u16 {
    low16(
        (((imm >> 9) & 0x1) << 12)
            | (((imm >> 4) & 0x1) << 6)
            | (((imm >> 6) & 0x1) << 5)
            | (((imm >> 7) & 0x3) << 3)
            | (((imm >> 5) & 0x1) << 2),
    )
}

const fn decode_addi16sp_imm(hw: u16) -> u32 {
    ((((hw >> 12) & 0x1) << 9)
        | (((hw >> 6) & 0x1) << 4)
        | (((hw >> 5) & 0x1) << 6)
        | (((hw >> 3) & 0x3) << 7)
        | (((hw >> 2) & 0x1) << 5)) as u32
}

const fn encode_cj_imm(imm: u32) -> u16 {
    low16(
        (((imm >> 11) & 0x1) << 12)
            | (((imm >> 4) & 0x1) << 11)
            | (((imm >> 8) & 0x3) << 9)
            | (((imm >> 10) & 0x1) << 8)
            | (((imm >> 6) & 0x1) << 7)
            | (((imm >> 7) & 0x1) << 6)
            | (((imm >> 1) & 0x7) << 3)
            | (((imm >> 5) & 0x1) << 2),
    )
}

const fn decode_cj_imm(hw: u16) -> u32 {
    ((((hw >> 12) & 0x1) << 11)
        | (((hw >> 11) & 0x1) << 4)
        | (((hw >> 9) & 0x3) << 8)
        | (((hw >> 8) & 0x1) << 10)
        | (((hw >> 7) & 0x1) << 6)
        | (((hw >> 6) & 0x1) << 7)
        | (((hw >> 3) & 0x7) << 1)
        | (((hw >> 2) & 0x1) << 5)) as u32
}

const fn encode_cb_imm(imm: u32) -> u16 {
    low16(
        (((imm >> 8) & 0x1) << 12)
            | (((imm >> 3) & 0x3) << 10)
            | (((imm >> 6) & 0x3) << 5)
            | (((imm >> 1) & 0x3) << 3)
            | (((imm >> 5) & 0x1) << 2),
    )
}

const fn decode_cb_imm(hw: u16) -> u32 {
    ((((hw >> 12) & 0x1) << 8)
        | (((hw >> 10) & 0x3) << 3)
        | (((hw >> 5) & 0x3) << 6)
        | (((hw >> 3) & 0x3) << 1)
        | (((hw >> 2) & 0x1) << 5)) as u32
}

const fn encode_clwsp_imm(imm: u16) -> u16 {
    (((imm >> 5) & 0x1) << 12) | (((imm >> 2) & 0x7) << 4) | (((imm >> 6) & 0x3) << 2)
}

const fn decode_clwsp_imm(hw: u16) -> u16 {
    (((hw >> 12) & 0x1) << 5) | (((hw >> 4) & 0x7) << 2) | (((hw >> 2) & 0x3) << 6)
}

const fn encode_cldsp_imm(imm: u16) -> u16 {
    (((imm >> 5) & 0x1) << 12) | (((imm >> 3) & 0x3) << 5) | (((imm >> 6) & 0x7) << 2)
}

const fn decode_cldsp_imm(hw: u16) -> u16 {
    (((hw >> 12) & 0x1) << 5) | (((hw >> 5) & 0x3) << 3) | (((hw >> 2) & 0x7) << 6)
}

const fn encode_cswsp_imm(imm: u16) -> u16 {
    (((imm >> 2) & 0xf) << 9) | (((imm >> 6) & 0x3) << 7)
}

const fn decode_cswsp_imm(hw: u16) -> u16 {
    (((hw >> 9) & 0xf) << 2) | (((hw >> 7) & 0x3) << 6)
}

const fn encode_csdsp_imm(imm: u16) -> u16 {
    (((imm >> 3) & 0x7) << 10) | (((imm >> 6) & 0x7) << 7)
}

const fn decode_csdsp_imm(hw: u16) -> u16 {
    (((hw >> 10) & 0x7) << 3) | (((hw >> 7) & 0x7) << 6)
}

const fn encode_clbu_imm(imm: u16) -> u16 {
    ((imm & 0x1) << 6) | (((imm >> 1) & 0x1) << 5)
}

const fn decode_clbu_imm(hw: u16) -> u16 {
    ((hw >> 6) & 0x1) | (((hw >> 5) & 0x1) << 1)
}

fn require_sp(base: u8, what: &'static str) -> Result<()> {
    if base == 2 {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

pub(crate) fn encode_halfword(
    module: &AsmModule,
    xlen: Xlen,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u16>> {
    let Some(def) = OPS_16
        .iter()
        .find(|def| def.mnemonic == mnemonic && def.xlen.accepts(xlen))
    else {
        if OPS_16.iter().any(|def| def.mnemonic == mnemonic) {
            return Err(Error::Unsupported("riscv xlen"));
        }
        return Ok(None);
    };
    require_xlen(def.xlen, xlen, mnemonic)?;
    encode_form16(module, def, operands).map(Some)
}

#[expect(
    clippy::too_many_lines,
    reason = "16-bit compressed encoder handles every architectural C/Zcb/Zcmp/Zcmt form in one table switch"
)]
fn encode_form16(module: &AsmModule, def: &OpDef16, operands: &[Operand]) -> Result<u16> {
    let base = def.match_bits;
    match def.form {
        Form16::CZero => {
            if def.mnemonic == "c.sspush" && operands.len() == 1 {
                let r = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
                if r != 1 {
                    return Err(Error::ValueOutOfRange("c.sspush link register"));
                }
                return Ok(base);
            }
            if def.mnemonic == "c.sspopchk" && operands.len() == 1 {
                let r = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
                if r != 5 {
                    return Err(Error::ValueOutOfRange("c.sspopchk link register"));
                }
                return Ok(base);
            }
            expect_operands(operands, 0, "riscv compressed zero-operand")?;
            Ok(base)
        }
        Form16::CAddi4spn => {
            expect_operands(operands, 2, "riscv c.addi4spn")?;
            let rd = require_prime(
                register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?,
                "c.addi4spn rd'",
            )?;
            let imm = scaled_uimm(
                immediate_value(module, operand(operands, 1)?)?,
                4,
                1020,
                false,
                "c.addi4spn imm",
            )?;
            Ok(base | encode_addi4spn_imm(imm) | (rd << 2))
        }
        Form16::CLw | Form16::CFlw => {
            expect_operands(operands, 2, "riscv c.lw/c.flw")?;
            let cls = if matches!(def.form, Form16::CFlw) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rd = prime_reg(module, operands, 0, cls, "c.lw rd'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.lw rs1'")?;
            let imm = scaled_uimm(off, 4, 124, true, "c.lw offset")?;
            Ok(base | encode_clw_imm(imm) | (rs1 << 7) | (rd << 2))
        }
        Form16::CLd | Form16::CFld => {
            expect_operands(operands, 2, "riscv c.ld/c.fld")?;
            let cls = if matches!(def.form, Form16::CFld) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rd = prime_reg(module, operands, 0, cls, "c.ld rd'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.ld rs1'")?;
            let imm = scaled_uimm(off, 8, 248, true, "c.ld offset")?;
            Ok(base | encode_cld_imm(imm) | (rs1 << 7) | (rd << 2))
        }
        Form16::CSw | Form16::CFsw => {
            expect_operands(operands, 2, "riscv c.sw/c.fsw")?;
            let cls = if matches!(def.form, Form16::CFsw) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rs2 = prime_reg(module, operands, 0, cls, "c.sw rs2'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.sw rs1'")?;
            let imm = scaled_uimm(off, 4, 124, true, "c.sw offset")?;
            Ok(base | encode_clw_imm(imm) | (rs1 << 7) | (rs2 << 2))
        }
        Form16::CSd | Form16::CFsd => {
            expect_operands(operands, 2, "riscv c.sd/c.fsd")?;
            let cls = if matches!(def.form, Form16::CFsd) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rs2 = prime_reg(module, operands, 0, cls, "c.sd rs2'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.sd rs1'")?;
            let imm = scaled_uimm(off, 8, 248, true, "c.sd offset")?;
            Ok(base | encode_cld_imm(imm) | (rs1 << 7) | (rs2 << 2))
        }
        Form16::CLbu | Form16::CSb => {
            expect_operands(operands, 2, "riscv c.lbu/c.sb")?;
            let r = prime_gpr(module, operands, 0, "c.lbu/c.sb reg'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.lbu/c.sb rs1'")?;
            let imm = scaled_uimm(off, 1, 3, true, "c.lbu/c.sb offset")?;
            Ok(base | (rs1 << 7) | encode_clbu_imm(imm) | (r << 2))
        }
        Form16::CLh | Form16::CSh => {
            expect_operands(operands, 2, "riscv c.lh/c.lhu/c.sh")?;
            let r = prime_gpr(module, operands, 0, "c.lh/c.sh reg'")?;
            let (rs1, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rs1 = require_prime(rs1, "c.lh/c.sh rs1'")?;
            let imm = scaled_uimm(off, 2, 2, true, "c.lh/c.sh offset")?;
            Ok(base | (rs1 << 7) | (((imm >> 1) & 0x1) << 5) | (r << 2))
        }
        Form16::CAddi => {
            expect_operands(operands, 2, "riscv c.addi")?;
            let rd = nonzero_gpr(module, operands, 0, "c.addi rd")?;
            let val = immediate_value(module, operand(operands, 1)?)?;
            if val == 0 {
                return Err(Error::ValueOutOfRange("c.addi zero immediate"));
            }
            let imm = signed_field(val, 6, "c.addi imm")?;
            Ok(base | encode_ci_imm6(imm) | (rd << 7))
        }
        Form16::CAddiw | Form16::CLi => {
            expect_operands(operands, 2, "riscv c.addiw/c.li")?;
            let rd = nonzero_gpr(module, operands, 0, "c.addiw/c.li rd")?;
            let imm = simm6_op(module, operands, 1, "c.li imm")?;
            Ok(base | encode_ci_imm6(imm) | (rd << 7))
        }
        Form16::CAddi16sp => {
            expect_operands(operands, 1, "riscv c.addi16sp")?;
            let val = immediate_value(module, operand(operands, 0)?)?;
            if val == 0 || val % 16 != 0 {
                return Err(Error::ValueOutOfRange("c.addi16sp imm"));
            }
            let imm = signed_field(val, 10, "c.addi16sp imm")?;
            Ok(base | encode_addi16sp_imm(imm))
        }
        Form16::CLui => {
            expect_operands(operands, 2, "riscv c.lui")?;
            let rd = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            if rd == 0 || rd == 2 {
                return Err(Error::ValueOutOfRange("c.lui rd"));
            }
            let val = immediate_value(module, operand(operands, 1)?)?;
            if val == 0 {
                return Err(Error::ValueOutOfRange("c.lui zero immediate"));
            }
            let imm = signed_field(val, 6, "c.lui imm")?;
            Ok(base | encode_ci_imm6(imm) | (u16::from(rd) << 7))
        }
        Form16::CShiftPrime5 | Form16::CShiftPrime6 => {
            expect_operands(operands, 2, "riscv c.srli/c.srai")?;
            let rd = prime_gpr(module, operands, 0, "c.srli/c.srai rd'")?;
            let max = if matches!(def.form, Form16::CShiftPrime6) {
                63
            } else {
                31
            };
            let shamt = unsigned_immediate(module, operand(operands, 1)?, max, "c.shift amount")?;
            if shamt == 0 {
                return Err(Error::ValueOutOfRange("c.shift zero amount"));
            }
            Ok(base | encode_ci_imm6(shamt) | (rd << 7))
        }
        Form16::CSlli5 | Form16::CSlli6 => {
            expect_operands(operands, 2, "riscv c.slli")?;
            let rd = nonzero_gpr(module, operands, 0, "c.slli rd")?;
            let max = if matches!(def.form, Form16::CSlli6) {
                63
            } else {
                31
            };
            let shamt = unsigned_immediate(module, operand(operands, 1)?, max, "c.slli amount")?;
            if shamt == 0 {
                return Err(Error::ValueOutOfRange("c.slli zero amount"));
            }
            Ok(base | encode_ci_imm6(shamt) | (rd << 7))
        }
        Form16::CAndi => {
            expect_operands(operands, 2, "riscv c.andi")?;
            let rd = prime_gpr(module, operands, 0, "c.andi rd'")?;
            let imm = simm6_op(module, operands, 1, "c.andi imm")?;
            Ok(base | encode_ci_imm6(imm) | (rd << 7))
        }
        Form16::CAluPrime => {
            expect_operands(operands, 2, "riscv compressed alu prime")?;
            let rd = prime_gpr(module, operands, 0, "c.alu rd'")?;
            let rs2 = prime_gpr(module, operands, 1, "c.alu rs2'")?;
            Ok(base | (rd << 7) | (rs2 << 2))
        }
        Form16::CUnaryPrime => {
            expect_operands(operands, 1, "riscv compressed unary prime")?;
            let rd = prime_gpr(module, operands, 0, "c.unary rd'")?;
            Ok(base | (rd << 7))
        }
        Form16::CJump => {
            expect_operands(operands, 1, "riscv c.j/c.jal")?;
            let val = immediate_value(module, operand(operands, 0)?)?;
            if val % 2 != 0 {
                return Err(Error::ValueOutOfRange("c.j offset"));
            }
            let imm = signed_field(val, 12, "c.j offset")?;
            Ok(base | encode_cj_imm(imm))
        }
        Form16::CBranch => {
            expect_operands(operands, 2, "riscv c.beqz/c.bnez")?;
            let rs1 = prime_gpr(module, operands, 0, "c.branch rs1'")?;
            let val = immediate_value(module, operand(operands, 1)?)?;
            if val % 2 != 0 {
                return Err(Error::ValueOutOfRange("c.branch offset"));
            }
            let imm = signed_field(val, 9, "c.branch offset")?;
            Ok(base | encode_cb_imm(imm) | (rs1 << 7))
        }
        Form16::CLwsp | Form16::CFlwsp => {
            expect_operands(operands, 2, "riscv c.lwsp/c.flwsp")?;
            let rd = if matches!(def.form, Form16::CFlwsp) {
                fpr_u16(module, operands, 0)?
            } else {
                nonzero_gpr(module, operands, 0, "c.lwsp rd")?
            };
            let (sp, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            require_sp(sp, "c.lwsp base")?;
            let imm = scaled_uimm(off, 4, 252, true, "c.lwsp offset")?;
            Ok(base | encode_clwsp_imm(imm) | (rd << 7))
        }
        Form16::CLdsp | Form16::CFldsp => {
            expect_operands(operands, 2, "riscv c.ldsp/c.fldsp")?;
            let rd = if matches!(def.form, Form16::CFldsp) {
                fpr_u16(module, operands, 0)?
            } else {
                nonzero_gpr(module, operands, 0, "c.ldsp rd")?
            };
            let (sp, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            require_sp(sp, "c.ldsp base")?;
            let imm = scaled_uimm(off, 8, 504, true, "c.ldsp offset")?;
            Ok(base | encode_cldsp_imm(imm) | (rd << 7))
        }
        Form16::CSwsp | Form16::CFswsp => {
            expect_operands(operands, 2, "riscv c.swsp/c.fswsp")?;
            let cls = if matches!(def.form, Form16::CFswsp) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rs2 = u16::from(register_operand(module, operand(operands, 0)?, cls)?);
            let (sp, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            require_sp(sp, "c.swsp base")?;
            let imm = scaled_uimm(off, 4, 252, true, "c.swsp offset")?;
            Ok(base | encode_cswsp_imm(imm) | (rs2 << 2))
        }
        Form16::CSdsp | Form16::CFsdsp => {
            expect_operands(operands, 2, "riscv c.sdsp/c.fsdsp")?;
            let cls = if matches!(def.form, Form16::CFsdsp) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rs2 = u16::from(register_operand(module, operand(operands, 0)?, cls)?);
            let (sp, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            require_sp(sp, "c.sdsp base")?;
            let imm = scaled_uimm(off, 8, 504, true, "c.sdsp offset")?;
            Ok(base | encode_csdsp_imm(imm) | (rs2 << 2))
        }
        Form16::CJr => {
            expect_operands(operands, 1, "riscv c.jr/c.jalr")?;
            let rs1 = nonzero_gpr(module, operands, 0, "c.jr rs1")?;
            Ok(base | (rs1 << 7))
        }
        Form16::CMvAdd => {
            expect_operands(operands, 2, "riscv c.mv/c.add")?;
            let rd = nonzero_gpr(module, operands, 0, "c.mv/c.add rd")?;
            let rs2 = nonzero_gpr(module, operands, 1, "c.mv/c.add rs2")?;
            Ok(base | (rd << 7) | (rs2 << 2))
        }
        Form16::CZcmpPushPop => {
            expect_operands(operands, 2, "riscv zcmp push/pop")?;
            let rlist = unsigned_immediate(module, operand(operands, 0)?, 15, "zcmp rlist")?;
            if rlist < 4 {
                return Err(Error::ValueOutOfRange("zcmp rlist"));
            }
            let spimm = unsigned_immediate(module, operand(operands, 1)?, 3, "zcmp spimm")?;
            Ok(base | (low16(rlist) << 4) | (low16(spimm) << 2))
        }
        Form16::CZcmpMv => {
            expect_operands(operands, 2, "riscv zcmp mv")?;
            let s1 = unsigned_immediate(module, operand(operands, 0)?, 7, "zcmp sreg1")?;
            let s2 = unsigned_immediate(module, operand(operands, 1)?, 7, "zcmp sreg2")?;
            if def.mnemonic == "cm.mvsa01" && s1 == s2 {
                return Err(Error::ValueOutOfRange("cm.mvsa01 identical sregs"));
            }
            Ok(base | (low16(s1) << 7) | (low16(s2) << 2))
        }
        Form16::CZcmtJalt => {
            expect_operands(operands, 1, "riscv cm.jt/cm.jalt")?;
            let idx = unsigned_immediate(module, operand(operands, 0)?, 255, "zcmt index")?;
            if def.mnemonic == "cm.jt" && idx >= 32 {
                return Err(Error::ValueOutOfRange("cm.jt index"));
            }
            if def.mnemonic == "cm.jalt" && idx < 32 {
                return Err(Error::ValueOutOfRange("cm.jalt index"));
            }
            Ok(base | (low16(idx) << 2))
        }
    }
}

fn has_zcmp_or_zcmt(module: &AsmModule) -> bool {
    module.target().features.iter().any(|feature| {
        module
            .resolve(*feature)
            .is_ok_and(|name| matches!(name, "zcmp" | "zcmt"))
    })
}

pub(crate) fn decode_halfword(
    module: &mut AsmModule,
    xlen: Xlen,
    hw: u16,
) -> Result<Option<(Instruction, usize)>> {
    let use_zcmp = has_zcmp_or_zcmt(module);
    for def in OPS_16 {
        if !def.xlen.accepts(xlen) || (hw & def.mask) != def.match_bits {
            continue;
        }
        if def.zcmp_zcmt != use_zcmp && (def.zcmp_zcmt || def.form == Form16::CFsdsp) {
            continue;
        }
        if let Some(operands) = decode_form16(module, def, hw)? {
            return decoded16(module, def.mnemonic, operands, hw);
        }
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "16-bit compressed decoder handles every architectural C/Zcb/Zcmp/Zcmt form in one table switch"
)]
fn decode_form16(module: &mut AsmModule, def: &OpDef16, hw: u16) -> Result<Option<Vec<Operand>>> {
    match def.form {
        Form16::CZero => Ok(Some(Vec::new())),
        Form16::CAddi4spn => {
            let imm = decode_addi4spn_imm(hw);
            if imm == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ]))
        }
        Form16::CLw | Form16::CFlw => {
            let cls = if matches!(def.form, Form16::CFlw) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let imm = i128::from(decode_clw_imm(hw));
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), cls)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CLd | Form16::CFld => {
            let cls = if matches!(def.form, Form16::CFld) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let imm = i128::from(decode_cld_imm(hw));
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), cls)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CSw | Form16::CFsw => {
            let cls = if matches!(def.form, Form16::CFsw) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let imm = i128::from(decode_clw_imm(hw));
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), cls)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CSd | Form16::CFsd => {
            let cls = if matches!(def.form, Form16::CFsd) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let imm = i128::from(decode_cld_imm(hw));
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), cls)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CLbu | Form16::CSb => {
            let imm = i128::from(decode_clbu_imm(hw));
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), RegisterClass::Gpr)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CLh | Form16::CSh => {
            let imm = i128::from(((hw >> 5) & 0x1) << 1);
            Ok(Some(vec![
                register(module, reg_prime(hw, 2), RegisterClass::Gpr)?,
                memory(module, reg_prime(hw, 7), imm, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CAddi => {
            let rd = reg_full(hw, 7);
            let imm = sign_extend(decode_ci_imm6(hw), 6);
            if rd == 0 || imm == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, rd, RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(imm)),
            ]))
        }
        Form16::CAddiw | Form16::CLi => {
            let rd = reg_full(hw, 7);
            if rd == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, rd, RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(sign_extend(decode_ci_imm6(hw), 6))),
            ]))
        }
        Form16::CAddi16sp => {
            let imm = sign_extend(decode_addi16sp_imm(hw), 10);
            if imm == 0 {
                return Ok(None);
            }
            Ok(Some(vec![Operand::Immediate(Expr::Integer(imm))]))
        }
        Form16::CLui => {
            let rd = reg_full(hw, 7);
            let imm = sign_extend(decode_ci_imm6(hw), 6);
            if rd == 0 || rd == 2 || imm == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, rd, RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(imm)),
            ]))
        }
        Form16::CShiftPrime5 | Form16::CShiftPrime6 => {
            let shamt = decode_ci_imm6(hw);
            if shamt == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, reg_prime(hw, 7), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(shamt))),
            ]))
        }
        Form16::CSlli5 | Form16::CSlli6 => {
            let rd = reg_full(hw, 7);
            let shamt = decode_ci_imm6(hw);
            if rd == 0 || shamt == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, rd, RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(shamt))),
            ]))
        }
        Form16::CAndi => Ok(Some(vec![
            register(module, reg_prime(hw, 7), RegisterClass::Gpr)?,
            Operand::Immediate(Expr::Integer(sign_extend(decode_ci_imm6(hw), 6))),
        ])),
        Form16::CAluPrime => Ok(Some(vec![
            register(module, reg_prime(hw, 7), RegisterClass::Gpr)?,
            register(module, reg_prime(hw, 2), RegisterClass::Gpr)?,
        ])),
        Form16::CUnaryPrime => {
            let rd = register(module, reg_prime(hw, 7), RegisterClass::Gpr)?;
            Ok(Some(vec![rd]))
        }
        Form16::CJump => Ok(Some(vec![Operand::Immediate(Expr::Integer(sign_extend(
            decode_cj_imm(hw),
            12,
        )))])),
        Form16::CBranch => Ok(Some(vec![
            register(module, reg_prime(hw, 7), RegisterClass::Gpr)?,
            Operand::Immediate(Expr::Integer(sign_extend(decode_cb_imm(hw), 9))),
        ])),
        Form16::CLwsp | Form16::CFlwsp => {
            let rd = reg_full(hw, 7);
            let cls = if matches!(def.form, Form16::CFlwsp) {
                RegisterClass::Fpr
            } else {
                if rd == 0 {
                    return Ok(None);
                }
                RegisterClass::Gpr
            };
            Ok(Some(vec![
                register(module, rd, cls)?,
                sp_mem(module, decode_clwsp_imm(hw))?,
            ]))
        }
        Form16::CLdsp | Form16::CFldsp => {
            let rd = reg_full(hw, 7);
            let cls = if matches!(def.form, Form16::CFldsp) {
                RegisterClass::Fpr
            } else {
                if rd == 0 {
                    return Ok(None);
                }
                RegisterClass::Gpr
            };
            Ok(Some(vec![
                register(module, rd, cls)?,
                sp_mem(module, decode_cldsp_imm(hw))?,
            ]))
        }
        Form16::CSwsp | Form16::CFswsp => {
            let cls = if matches!(def.form, Form16::CFswsp) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            Ok(Some(vec![
                register(module, reg_full(hw, 2), cls)?,
                sp_mem(module, decode_cswsp_imm(hw))?,
            ]))
        }
        Form16::CSdsp | Form16::CFsdsp => {
            let cls = if matches!(def.form, Form16::CFsdsp) {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            Ok(Some(vec![
                register(module, reg_full(hw, 2), cls)?,
                sp_mem(module, decode_csdsp_imm(hw))?,
            ]))
        }
        Form16::CJr => {
            let rs1 = reg_full(hw, 7);
            if rs1 == 0 {
                return Ok(None);
            }
            Ok(Some(vec![register(module, rs1, RegisterClass::Gpr)?]))
        }
        Form16::CMvAdd => {
            let rd = reg_full(hw, 7);
            let rs2 = reg_full(hw, 2);
            if rs2 == 0 || rd == 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                register(module, rd, RegisterClass::Gpr)?,
                register(module, rs2, RegisterClass::Gpr)?,
            ]))
        }
        Form16::CZcmpPushPop => {
            let rlist = (hw >> 4) & 0xf;
            if rlist < 4 {
                return Ok(None);
            }
            let spimm = (hw >> 2) & 0x3;
            Ok(Some(vec![
                Operand::Immediate(Expr::Integer(i128::from(rlist))),
                Operand::Immediate(Expr::Integer(i128::from(spimm))),
            ]))
        }
        Form16::CZcmpMv => {
            let s1 = (hw >> 7) & 0x7;
            let s2 = (hw >> 2) & 0x7;
            if def.mnemonic == "cm.mvsa01" && s1 == s2 {
                return Ok(None);
            }
            Ok(Some(vec![
                Operand::Immediate(Expr::Integer(i128::from(s1))),
                Operand::Immediate(Expr::Integer(i128::from(s2))),
            ]))
        }
        Form16::CZcmtJalt => {
            let idx = (hw >> 2) & 0xff;
            Ok(Some(vec![Operand::Immediate(Expr::Integer(i128::from(
                idx,
            )))]))
        }
    }
}

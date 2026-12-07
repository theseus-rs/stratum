use alloc::string::String;
use stratum_asm::{AsmModule, Error, Expr, Instruction, Operand, Result};

use crate::alloc_prelude::{Vec, vec};
use crate::tables::OPS_32;
use crate::{
    Form32, OpDef32, RegisterClass, Xlen, aqrl_name, branch_immediate, decoded, expect_operands,
    expect_operands_between, fence_mask, memory, memory_operand, operand, push_rm_operand, rd,
    register, register_operand, rounding_mode, rs1, rs2, sign_extend, signed_field,
    signed_immediate, split_aqrl, u_immediate, unsigned_immediate, valid_rm,
};

pub(crate) const ALIAS_NAMES: &[&str] = &[
    "nop",
    "fence.tso",
    "pause",
    "ntl.p1",
    "ntl.pall",
    "ntl.s1",
    "ntl.all",
    "prefetch.i",
    "prefetch.r",
    "prefetch.w",
    "zext.h",
    "zext.w",
];

fn encode_s_imm(imm: u32) -> u32 {
    (((imm >> 5) & 0x7f) << 25) | ((imm & 0x1f) << 7)
}

const fn decode_s_imm(word: u32) -> u32 {
    (((word >> 25) & 0x7f) << 5) | ((word >> 7) & 0x1f)
}

fn encode_b_imm(imm: u32) -> u32 {
    (((imm >> 12) & 0x1) << 31)
        | (((imm >> 5) & 0x3f) << 25)
        | (((imm >> 1) & 0x0f) << 8)
        | (((imm >> 11) & 0x1) << 7)
}

const fn decode_b_imm(word: u32) -> u32 {
    (((word >> 31) & 0x1) << 12)
        | (((word >> 25) & 0x3f) << 5)
        | (((word >> 8) & 0x0f) << 1)
        | (((word >> 7) & 0x1) << 11)
}

fn encode_j_imm(imm: u32) -> u32 {
    (((imm >> 20) & 0x1) << 31)
        | (((imm >> 1) & 0x03ff) << 21)
        | (((imm >> 11) & 0x1) << 20)
        | (((imm >> 12) & 0x00ff) << 12)
}

const fn decode_j_imm(word: u32) -> u32 {
    (((word >> 31) & 0x1) << 20)
        | (((word >> 21) & 0x03ff) << 1)
        | (((word >> 20) & 0x1) << 11)
        | (((word >> 12) & 0x00ff) << 12)
}

fn zero_offset_mem(module: &AsmModule, op: &Operand, what: &'static str) -> Result<u8> {
    let (base, offset) = memory_operand(module, op, RegisterClass::Gpr)?;
    if offset != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(base)
}

fn vm_bit(module: &AsmModule, operands: &[Operand], base_len: usize) -> Result<u32> {
    if operands.len() == base_len {
        return Ok(1);
    }
    let op = operand(operands, base_len)?;
    match op {
        Operand::Mask(sym) | Operand::Opaque(sym) => {
            if matches!(module.resolve(*sym)?, "v0.t" | "v0") {
                Ok(0)
            } else {
                Err(Error::Unsupported("riscv vector mask"))
            }
        }
        _ => Err(Error::Unsupported("riscv vector mask")),
    }
}

fn push_vm_operand(module: &mut AsmModule, operands: &mut Vec<Operand>, word: u32) -> Result<()> {
    if ((word >> 25) & 1) == 0 {
        operands.push(Operand::Mask(module.intern("v0.t")?));
    }
    Ok(())
}

/// Splits a segmented vector load/store mnemonic (e.g., `vlseg3e16.v`) into `(base, nf)`.
fn split_vseg(mnemonic: &str) -> Option<(String, u32)> {
    let prefixes = [
        ("vluxseg", "vlux"),
        ("vsuxseg", "vsux"),
        ("vloxseg", "vlox"),
        ("vsoxseg", "vsox"),
        ("vlsseg", "vls"),
        ("vssseg", "vss"),
        ("vlseg", "vl"),
        ("vsseg", "vs"),
    ];
    for (seg_prefix, base_prefix) in prefixes {
        if let Some(rest) = mnemonic.strip_prefix(seg_prefix) {
            let mut chars = rest.chars();
            let digit = chars.next()?;
            if ('2'..='8').contains(&digit) {
                let nf = u32::from(digit as u8 - b'1');
                let mut base = String::from(base_prefix);
                base.push_str(chars.as_str());
                return Some((base, nf));
            }
        }
    }
    None
}

fn format_vseg(base: &str, nf: u32) -> String {
    if nf != 0 {
        let prefixes = [
            ("vlux", "vluxseg"),
            ("vsux", "vsuxseg"),
            ("vlox", "vloxseg"),
            ("vsox", "vsoxseg"),
            ("vls", "vlsseg"),
            ("vss", "vssseg"),
            ("vl", "vlseg"),
            ("vs", "vsseg"),
        ];
        for (base_prefix, seg_prefix) in prefixes {
            if let Some(rest) = base.strip_prefix(base_prefix) {
                let mut out = String::from(seg_prefix);
                out.push(char::from(b'1' + ((nf & 0x7) as u8)));
                out.push_str(rest);
                return out;
            }
        }
    }
    String::from(base)
}

fn encode_alias(
    module: &AsmModule,
    xlen: Xlen,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    match mnemonic {
        "nop" => {
            expect_operands(operands, 0, "riscv nop")?;
            Ok(Some(0x0000_0013))
        }
        "fence.tso" => {
            expect_operands(operands, 0, "riscv fence.tso")?;
            Ok(Some(0x8330_000f))
        }
        "pause" => {
            expect_operands(operands, 0, "riscv pause")?;
            Ok(Some(0x0100_000f))
        }
        "ntl.p1" | "ntl.pall" | "ntl.s1" | "ntl.all" => {
            expect_operands(operands, 0, "riscv ntl hint")?;
            let rs2_val: u32 = match mnemonic {
                "ntl.p1" => 2,
                "ntl.pall" => 3,
                "ntl.s1" => 4,
                _ => 5,
            };
            Ok(Some((rs2_val << 20) | 0x33))
        }
        "prefetch.i" | "prefetch.r" | "prefetch.w" => {
            expect_operands(operands, 1, "riscv prefetch")?;
            let (base, offset) = memory_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            if offset % 32 != 0 {
                return Err(Error::ValueOutOfRange("riscv prefetch offset alignment"));
            }
            let imm = signed_field(offset, 12, "riscv prefetch offset")?;
            let sub: u32 = match mnemonic {
                "prefetch.i" => 0,
                "prefetch.r" => 1,
                _ => 3,
            };
            Ok(Some(
                ((imm & 0xfe0) << 20) | (sub << 20) | (u32::from(base) << 15) | (6 << 12) | 0x13,
            ))
        }
        "zext.h" => {
            expect_operands(operands, 2, "riscv zext.h")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let rs1_reg = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let opcode: u32 = if matches!(xlen, Xlen::X64) {
                0x3b
            } else {
                0x33
            };
            Ok(Some(
                (0x04_u32 << 25)
                    | (u32::from(rs1_reg) << 15)
                    | (4 << 12)
                    | (u32::from(rd_reg) << 7)
                    | opcode,
            ))
        }
        "zext.w" => {
            if !matches!(xlen, Xlen::X64) {
                return Err(Error::Unsupported("riscv xlen"));
            }
            expect_operands(operands, 2, "riscv zext.w")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let rs1_reg = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            Ok(Some(
                (0x04_u32 << 25) | (u32::from(rs1_reg) << 15) | (u32::from(rd_reg) << 7) | 0x3b,
            ))
        }
        _ => Ok(None),
    }
}

fn find_op32<'a>(xlen: Xlen, name: &str) -> Result<Option<&'a OpDef32>> {
    if let Some(def) = OPS_32
        .iter()
        .find(|def| def.mnemonic == name && def.xlen.accepts(xlen))
    {
        return Ok(Some(def));
    }
    if OPS_32.iter().any(|def| def.mnemonic == name) {
        return Err(Error::Unsupported("riscv xlen"));
    }
    Ok(None)
}

pub(crate) fn encode_word(
    module: &AsmModule,
    xlen: Xlen,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u32> {
    if let Some(word) = encode_alias(module, xlen, mnemonic, operands)? {
        return Ok(word);
    }

    // Check Zalasr .aqrl variants first (lb.aqrl -> lb.aq + rl=1, sb.aqrl -> sb.rl + aq=1).
    if let Some(stem) = mnemonic.strip_suffix(".aqrl") {
        let load_name = {
            let mut s = String::from(stem);
            s.push_str(".aq");
            s
        };
        // In `OPS_32`, `.aq` entries are exclusively `Form32::ZalasrLoad` and
        // `.rl` entries are exclusively `Form32::ZalasrStore`.
        if let Some(def) = find_op32(xlen, &load_name)? {
            return encode_zalasr_load(module, def, operands, true);
        }
        let store_name = {
            let mut s = String::from(stem);
            s.push_str(".rl");
            s
        };
        if let Some(def) = find_op32(xlen, &store_name)? {
            return encode_zalasr_store(module, def, operands, true);
        }
    }

    // Direct lookup
    if let Some(def) = find_op32(xlen, mnemonic)? {
        return encode_form32(module, def, operands, false, false, 0);
    }

    // AMO / LR with .aq / .rl / .aqrl suffix
    let (base, aq, rl) = split_aqrl(mnemonic);
    if (aq || rl)
        && let Some(def) = find_op32(xlen, base)?
        && matches!(def.form, Form32::Lr | Form32::Amo)
    {
        return encode_form32(module, def, operands, aq, rl, 0);
    }

    // Vector segmented load/store with seg{2..8}
    if let Some((seg_base, nf)) = split_vseg(mnemonic)
        && let Some(def) = find_op32(xlen, &seg_base)?
        && matches!(
            def.form,
            Form32::VecUnitLoad
                | Form32::VecUnitStore
                | Form32::VecStrideLoad
                | Form32::VecStrideStore
                | Form32::VecIdxLoad
                | Form32::VecIdxStore
        )
    {
        return encode_form32(module, def, operands, false, false, nf);
    }

    Err(Error::Unsupported("riscv instruction"))
}

fn encode_zalasr_load(
    module: &AsmModule,
    def: &OpDef32,
    operands: &[Operand],
    rl: bool,
) -> Result<u32> {
    expect_operands(operands, 2, "riscv zalasr load")?;
    let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
    let rs1_reg = zero_offset_mem(module, operand(operands, 1)?, "zalasr load offset")?;
    Ok(def.match_bits
        | (u32::from(rl) << 25)
        | (u32::from(rs1_reg) << 15)
        | (u32::from(rd_reg) << 7))
}

fn encode_zalasr_store(
    module: &AsmModule,
    def: &OpDef32,
    operands: &[Operand],
    aq: bool,
) -> Result<u32> {
    expect_operands(operands, 2, "riscv zalasr store")?;
    let rs2_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
    let rs1_reg = zero_offset_mem(module, operand(operands, 1)?, "zalasr store offset")?;
    Ok(def.match_bits
        | (u32::from(aq) << 26)
        | (u32::from(rs2_reg) << 20)
        | (u32::from(rs1_reg) << 15))
}

#[expect(
    clippy::too_many_lines,
    reason = "data-driven 32-bit encoder covers all ratified RISC-V formats in one table dispatch"
)]
fn encode_form32(
    module: &AsmModule,
    def: &OpDef32,
    operands: &[Operand],
    aq: bool,
    rl: bool,
    nf: u32,
) -> Result<u32> {
    let base = def.match_bits;
    match def.form {
        Form32::Zero => {
            expect_operands(operands, 0, "riscv zero-operand")?;
            Ok(base)
        }
        Form32::Fence => {
            let (pred, succ) = if operands.is_empty() {
                (0x0f_u8, 0x0f_u8)
            } else {
                expect_operands(operands, 2, "riscv fence")?;
                (
                    fence_mask(module, operand(operands, 0)?)?,
                    fence_mask(module, operand(operands, 1)?)?,
                )
            };
            Ok(base | (u32::from(pred) << 24) | (u32::from(succ) << 20))
        }
        Form32::U => {
            expect_operands(operands, 2, "riscv u-type")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let imm = u_immediate(module, operand(operands, 1)?)?;
            Ok(base | (imm << 12) | (u32::from(rd_reg) << 7))
        }
        Form32::Jal => {
            let (rd_reg, target) = match operands.len() {
                1 => (1, operand(operands, 0)?),
                2 => (
                    register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?,
                    operand(operands, 1)?,
                ),
                _ => return Err(Error::Unsupported("riscv jal operand form")),
            };
            let imm = branch_immediate(module, target, 21, "jal immediate")?;
            Ok(base | encode_j_imm(imm) | (u32::from(rd_reg) << 7))
        }
        Form32::Jalr => {
            let (rd_reg, rs1_reg, imm) = match operands.len() {
                1 => {
                    let (b, o) = memory_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
                    (1, b, signed_field(o, 12, "jalr offset")?)
                }
                2 => {
                    let r = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
                    let (b, o) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
                    (r, b, signed_field(o, 12, "jalr offset")?)
                }
                3 => {
                    let r = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
                    let b = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
                    let i = signed_immediate(module, operand(operands, 2)?, 12, "jalr immediate")?;
                    (r, b, i)
                }
                _ => return Err(Error::Unsupported("riscv jalr operand form")),
            };
            Ok(base | (imm << 20) | (u32::from(rs1_reg) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::Branch => {
            expect_operands(operands, 3, "riscv branch")?;
            let r1 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r2 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let imm = branch_immediate(module, operand(operands, 2)?, 13, "branch immediate")?;
            Ok(base | encode_b_imm(imm) | (u32::from(r2) << 20) | (u32::from(r1) << 15))
        }
        Form32::Load | Form32::FpLoad => {
            expect_operands(operands, 2, "riscv load")?;
            let cls = if def.form == Form32::FpLoad {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rd_reg = register_operand(module, operand(operands, 0)?, cls)?;
            let (rs1_reg, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let imm = signed_field(off, 12, "load offset")?;
            Ok(base | (imm << 20) | (u32::from(rs1_reg) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::Store | Form32::FpStore => {
            expect_operands(operands, 2, "riscv store")?;
            let cls = if def.form == Form32::FpStore {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let rs2_reg = register_operand(module, operand(operands, 0)?, cls)?;
            let (rs1_reg, off) = memory_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let imm = signed_field(off, 12, "store offset")?;
            Ok(base | encode_s_imm(imm) | (u32::from(rs2_reg) << 20) | (u32::from(rs1_reg) << 15))
        }
        Form32::Imm12 => {
            expect_operands(operands, 3, "riscv i-type")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let rs1_reg = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let imm = signed_immediate(module, operand(operands, 2)?, 12, "i immediate")?;
            Ok(base | (imm << 20) | (u32::from(rs1_reg) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::Shift5 | Form32::Shift6 => {
            expect_operands(operands, 3, "riscv shift immediate")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let rs1_reg = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let max = if def.form == Form32::Shift6 { 63 } else { 31 };
            let shamt = unsigned_immediate(module, operand(operands, 2)?, max, "shift amount")?;
            Ok(base | (shamt << 20) | (u32::from(rs1_reg) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::Reg3 | Form32::VecVsetvl => {
            expect_operands(operands, 3, "riscv r-type")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let r2 = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
            Ok(base | (u32::from(r2) << 20) | (u32::from(r1) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::Reg2 => {
            expect_operands(operands, 2, "riscv unary gpr")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            Ok(base | (u32::from(r1) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::CsrReg => {
            expect_operands(operands, 3, "riscv csr")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let csr = unsigned_immediate(module, operand(operands, 1)?, 0x0fff, "csr")?;
            let r1 = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
            Ok(base | (csr << 20) | (u32::from(r1) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::CsrImm => {
            expect_operands(operands, 3, "riscv csr immediate")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let csr = unsigned_immediate(module, operand(operands, 1)?, 0x0fff, "csr")?;
            let zimm = unsigned_immediate(module, operand(operands, 2)?, 31, "csr immediate")?;
            Ok(base | (csr << 20) | (zimm << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::SysFenceOpt | Form32::SysFenceReq => {
            let (r1, r2) = match operands.len() {
                0 if def.form == Form32::SysFenceOpt => (0, 0),
                2 => (
                    register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?,
                    register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?,
                ),
                _ => return Err(Error::Unsupported("riscv system fence operand form")),
            };
            Ok(base | (u32::from(r2) << 20) | (u32::from(r1) << 15))
        }
        Form32::HLoad => {
            expect_operands(operands, 2, "riscv H load")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "riscv H offset")?;
            Ok(base | (u32::from(r1) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::HStore => {
            expect_operands(operands, 2, "riscv H store")?;
            let r2 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "riscv H offset")?;
            Ok(base | (u32::from(r2) << 20) | (u32::from(r1) << 15))
        }
        Form32::Cbo => {
            expect_operands(operands, 1, "riscv cbo")?;
            let r1 = zero_offset_mem(module, operand(operands, 0)?, "riscv cbo offset")?;
            Ok(base | (u32::from(r1) << 15))
        }
        Form32::Lr => {
            expect_operands(operands, 2, "riscv lr")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "lr offset")?;
            Ok(base
                | (u32::from(aq) << 26)
                | (u32::from(rl) << 25)
                | (u32::from(r1) << 15)
                | (u32::from(rd_reg) << 7))
        }
        Form32::Amo => {
            expect_operands(operands, 3, "riscv amo")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r2 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 2)?, "amo offset")?;
            Ok(base
                | (u32::from(aq) << 26)
                | (u32::from(rl) << 25)
                | (u32::from(r2) << 20)
                | (u32::from(r1) << 15)
                | (u32::from(rd_reg) << 7))
        }
        Form32::ZalasrLoad => encode_zalasr_load(module, def, operands, false),
        Form32::ZalasrStore => encode_zalasr_store(module, def, operands, false),
        Form32::CryptoBs => {
            expect_operands(operands, 4, "riscv crypto bs")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let r2 = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
            let bs = unsigned_immediate(module, operand(operands, 3)?, 3, "crypto bs")?;
            Ok(base
                | (bs << 30)
                | (u32::from(r2) << 20)
                | (u32::from(r1) << 15)
                | (u32::from(rd_reg) << 7))
        }
        Form32::CryptoRnum => {
            expect_operands(operands, 3, "riscv aes64ks1i")?;
            let rd_reg = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let rnum = unsigned_immediate(module, operand(operands, 2)?, 10, "aes64ks1i rnum")?;
            Ok(base | (rnum << 20) | (u32::from(r1) << 15) | (u32::from(rd_reg) << 7))
        }
        Form32::FpR4 => {
            expect_operands_between(operands, 4, 5, "riscv fp fused op")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let s1 = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            let s2 = register_operand(module, operand(operands, 2)?, RegisterClass::Fpr)?;
            let s3 = register_operand(module, operand(operands, 3)?, RegisterClass::Fpr)?;
            let rm = rounding_mode(module, operands, 4)?;
            Ok(base
                | (u32::from(s3) << 27)
                | (u32::from(s2) << 20)
                | (u32::from(s1) << 15)
                | (u32::from(rm) << 12)
                | (u32::from(d) << 7))
        }
        Form32::FpBinRm => {
            expect_operands_between(operands, 3, 4, "riscv fp arithmetic")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let s1 = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            let s2 = register_operand(module, operand(operands, 2)?, RegisterClass::Fpr)?;
            let rm = rounding_mode(module, operands, 3)?;
            Ok(base
                | (u32::from(s2) << 20)
                | (u32::from(s1) << 15)
                | (u32::from(rm) << 12)
                | (u32::from(d) << 7))
        }
        Form32::FpBin | Form32::FpCmp => {
            expect_operands(operands, 3, "riscv fp binary")?;
            let d_cls = if def.form == Form32::FpCmp {
                RegisterClass::Gpr
            } else {
                RegisterClass::Fpr
            };
            let d = register_operand(module, operand(operands, 0)?, d_cls)?;
            let s1 = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            let s2 = register_operand(module, operand(operands, 2)?, RegisterClass::Fpr)?;
            Ok(base | (u32::from(s2) << 20) | (u32::from(s1) << 15) | (u32::from(d) << 7))
        }
        Form32::FpUnaryFfRm | Form32::FpUnaryGfRm | Form32::FpUnaryFgRm => {
            expect_operands_between(operands, 2, 3, "riscv fp unary rm")?;
            let (d_cls, s_cls) = match def.form {
                Form32::FpUnaryFfRm => (RegisterClass::Fpr, RegisterClass::Fpr),
                Form32::FpUnaryGfRm => (RegisterClass::Gpr, RegisterClass::Fpr),
                _ => (RegisterClass::Fpr, RegisterClass::Gpr),
            };
            let d = register_operand(module, operand(operands, 0)?, d_cls)?;
            let s1 = register_operand(module, operand(operands, 1)?, s_cls)?;
            let rm = rounding_mode(module, operands, 2)?;
            if def.mnemonic == "fcvtmod.w.d" && rm != 1 {
                return Err(Error::ValueOutOfRange("fcvtmod.w.d rounding mode"));
            }
            Ok(base | (u32::from(s1) << 15) | (u32::from(rm) << 12) | (u32::from(d) << 7))
        }
        Form32::FpUnaryGf | Form32::FpUnaryFg => {
            expect_operands(operands, 2, "riscv fp unary")?;
            let (d_cls, s_cls) = if def.form == Form32::FpUnaryGf {
                (RegisterClass::Gpr, RegisterClass::Fpr)
            } else {
                (RegisterClass::Fpr, RegisterClass::Gpr)
            };
            let d = register_operand(module, operand(operands, 0)?, d_cls)?;
            let s1 = register_operand(module, operand(operands, 1)?, s_cls)?;
            Ok(base | (u32::from(s1) << 15) | (u32::from(d) << 7))
        }
        Form32::FpFli => {
            expect_operands(operands, 2, "riscv fli")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let idx = unsigned_immediate(module, operand(operands, 1)?, 31, "fli index")?;
            Ok(base | (idx << 15) | (u32::from(d) << 7))
        }
        Form32::FpPair => {
            expect_operands(operands, 3, "riscv fmvp")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let r2 = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
            Ok(base | (u32::from(r2) << 20) | (u32::from(r1) << 15) | (u32::from(d) << 7))
        }
        Form32::VecVsetvli => {
            expect_operands(operands, 3, "riscv vsetvli")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let r1 = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
            let zimm11 = unsigned_immediate(module, operand(operands, 2)?, 0x7ff, "vsetvli vtype")?;
            Ok(base | (zimm11 << 20) | (u32::from(r1) << 15) | (u32::from(d) << 7))
        }
        Form32::VecVsetivli => {
            expect_operands(operands, 3, "riscv vsetivli")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            let uimm5 = unsigned_immediate(module, operand(operands, 1)?, 31, "vsetivli avl")?;
            let zimm10 =
                unsigned_immediate(module, operand(operands, 2)?, 0x3ff, "vsetivli vtype")?;
            Ok(base | (zimm10 << 20) | (uimm5 << 15) | (u32::from(d) << 7))
        }
        Form32::VecVv
        | Form32::VecVvNoVm
        | Form32::VecVx
        | Form32::VecVxNoVm
        | Form32::VecVf
        | Form32::VecVfNoVm => {
            let has_vm = matches!(def.form, Form32::VecVv | Form32::VecVx | Form32::VecVf);
            let s1_cls = match def.form {
                Form32::VecVv | Form32::VecVvNoVm => RegisterClass::Vpr,
                Form32::VecVx | Form32::VecVxNoVm => RegisterClass::Gpr,
                _ => RegisterClass::Fpr,
            };
            if has_vm {
                expect_operands_between(operands, 3, 4, "riscv vector binary")?;
            } else {
                expect_operands(operands, 3, "riscv vector binary")?;
            }
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let vs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Vpr)?;
            let s1 = register_operand(module, operand(operands, 2)?, s1_cls)?;
            let vm = if has_vm {
                vm_bit(module, operands, 3)? << 25
            } else {
                0
            };
            Ok(base | vm | (u32::from(vs2) << 20) | (u32::from(s1) << 15) | (u32::from(vd) << 7))
        }
        Form32::VecViSimm | Form32::VecViSimmNoVm | Form32::VecViZimm | Form32::VecViZimmNoVm => {
            let has_vm = matches!(def.form, Form32::VecViSimm | Form32::VecViZimm);
            let signed = matches!(def.form, Form32::VecViSimm | Form32::VecViSimmNoVm);
            if has_vm {
                expect_operands_between(operands, 3, 4, "riscv vector imm")?;
            } else {
                expect_operands(operands, 3, "riscv vector imm")?;
            }
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let vs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Vpr)?;
            let imm = if signed {
                signed_immediate(module, operand(operands, 2)?, 5, "vector simm5")?
            } else {
                unsigned_immediate(module, operand(operands, 2)?, 31, "vector uimm5")?
            };
            let vm = if has_vm {
                vm_bit(module, operands, 3)? << 25
            } else {
                0
            };
            Ok(base | vm | (u32::from(vs2) << 20) | (imm << 15) | (u32::from(vd) << 7))
        }
        Form32::VecViZimm6 => {
            expect_operands_between(operands, 3, 4, "riscv vror.vi")?;
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let vs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Vpr)?;
            let imm = unsigned_immediate(module, operand(operands, 2)?, 63, "vror.vi shamt")?;
            let vm = vm_bit(module, operands, 3)?;
            Ok(base
                | (((imm >> 5) & 1) << 26)
                | (vm << 25)
                | (u32::from(vs2) << 20)
                | ((imm & 0x1f) << 15)
                | (u32::from(vd) << 7))
        }
        Form32::VecUnary | Form32::VecUnaryNoVm | Form32::VecMaskRd => {
            let has_vm = matches!(def.form, Form32::VecUnary | Form32::VecMaskRd);
            let d_cls = if def.form == Form32::VecMaskRd {
                RegisterClass::Gpr
            } else {
                RegisterClass::Vpr
            };
            if has_vm {
                expect_operands_between(operands, 2, 3, "riscv vector unary")?;
            } else {
                expect_operands(operands, 2, "riscv vector unary")?;
            }
            let d = register_operand(module, operand(operands, 0)?, d_cls)?;
            let vs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Vpr)?;
            let vm = if has_vm {
                vm_bit(module, operands, 2)? << 25
            } else {
                0
            };
            Ok(base | vm | (u32::from(vs2) << 20) | (u32::from(d) << 7))
        }
        Form32::VecMvVv | Form32::VecMvVx | Form32::VecMvVf => {
            expect_operands(operands, 2, "riscv vector move")?;
            let s1_cls = match def.form {
                Form32::VecMvVv => RegisterClass::Vpr,
                Form32::VecMvVx => RegisterClass::Gpr,
                _ => RegisterClass::Fpr,
            };
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let s1 = register_operand(module, operand(operands, 1)?, s1_cls)?;
            Ok(base | (u32::from(s1) << 15) | (u32::from(vd) << 7))
        }
        Form32::VecMvVi => {
            expect_operands(operands, 2, "riscv vmv.v.i")?;
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let imm = signed_immediate(module, operand(operands, 1)?, 5, "vmv.v.i simm5")?;
            Ok(base | (imm << 15) | (u32::from(vd) << 7))
        }
        Form32::VecMvXv | Form32::VecMvFv => {
            expect_operands(operands, 2, "riscv vector extract")?;
            let d_cls = if def.form == Form32::VecMvFv {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let d = register_operand(module, operand(operands, 0)?, d_cls)?;
            let vs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Vpr)?;
            Ok(base | (u32::from(vs2) << 20) | (u32::from(d) << 7))
        }
        Form32::VecVid => {
            expect_operands_between(operands, 1, 2, "riscv vid.v")?;
            let vd = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let vm = vm_bit(module, operands, 1)?;
            Ok(base | (vm << 25) | (u32::from(vd) << 7))
        }
        Form32::VecUnitLoad | Form32::VecUnitStore => {
            expect_operands_between(operands, 2, 3, "riscv vector unit load/store")?;
            let vreg = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "vector mem offset")?;
            let vm = vm_bit(module, operands, 2)?;
            Ok(base | (nf << 29) | (vm << 25) | (u32::from(r1) << 15) | (u32::from(vreg) << 7))
        }
        Form32::VecWholeLoad | Form32::VecWholeStore => {
            expect_operands(operands, 2, "riscv vector whole load/store")?;
            let vreg = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "vector whole mem offset")?;
            Ok(base | (u32::from(r1) << 15) | (u32::from(vreg) << 7))
        }
        Form32::VecStrideLoad | Form32::VecStrideStore => {
            expect_operands_between(operands, 3, 4, "riscv vector strided load/store")?;
            let vreg = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "vector strided mem offset")?;
            let r2 = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
            let vm = vm_bit(module, operands, 3)?;
            Ok(base
                | (nf << 29)
                | (vm << 25)
                | (u32::from(r2) << 20)
                | (u32::from(r1) << 15)
                | (u32::from(vreg) << 7))
        }
        Form32::VecIdxLoad | Form32::VecIdxStore => {
            expect_operands_between(operands, 3, 4, "riscv vector indexed load/store")?;
            let vreg = register_operand(module, operand(operands, 0)?, RegisterClass::Vpr)?;
            let r1 = zero_offset_mem(module, operand(operands, 1)?, "vector indexed mem offset")?;
            let vs2 = register_operand(module, operand(operands, 2)?, RegisterClass::Vpr)?;
            let vm = vm_bit(module, operands, 3)?;
            Ok(base
                | (nf << 29)
                | (vm << 25)
                | (u32::from(vs2) << 20)
                | (u32::from(r1) << 15)
                | (u32::from(vreg) << 7))
        }
        Form32::ZicfissPush => {
            expect_operands(operands, 1, "riscv sspush")?;
            let r2 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            if r2 != 1 && r2 != 5 {
                return Err(Error::ValueOutOfRange("sspush link register"));
            }
            Ok(base | (u32::from(r2) << 20))
        }
        Form32::ZicfissPopchk => {
            expect_operands(operands, 1, "riscv sspopchk")?;
            let r1 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            if r1 != 1 && r1 != 5 {
                return Err(Error::ValueOutOfRange("sspopchk link register"));
            }
            Ok(base | (u32::from(r1) << 15))
        }
        Form32::ZicfissRdp => {
            expect_operands(operands, 1, "riscv ssrdp")?;
            let d = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
            if d == 0 {
                return Err(Error::ValueOutOfRange("ssrdp rd"));
            }
            Ok(base | (u32::from(d) << 7))
        }
    }
}

pub(crate) fn decode_word(
    module: &mut AsmModule,
    xlen: Xlen,
    word: u32,
) -> Result<Option<(Instruction, usize)>> {
    if word == 0x0000_0013 {
        return decoded(module, "nop", Vec::new(), word);
    }
    if word == 0x8330_000f {
        return decoded(module, "fence.tso", Vec::new(), word);
    }
    if word == 0x0100_000f {
        return decoded(module, "pause", Vec::new(), word);
    }

    for def in OPS_32 {
        if !def.xlen.accepts(xlen) || (word & def.mask) != def.match_bits {
            continue;
        }
        if let Some(decoded) = decode_form32(module, def, word)? {
            return Ok(Some(decoded));
        }
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "data-driven 32-bit decoder covers all ratified RISC-V formats in one table dispatch"
)]
fn decode_form32(
    module: &mut AsmModule,
    def: &OpDef32,
    word: u32,
) -> Result<Option<(Instruction, usize)>> {
    match def.form {
        Form32::Zero => {
            if def.mnemonic == "fence.i" && word != 0x0000_100f {
                return Ok(None);
            }
            decoded(module, def.mnemonic, Vec::new(), word)
        }
        Form32::Fence => {
            if rd(word) != 0 || rs1(word) != 0 {
                return Ok(None);
            }
            let fm = (word >> 28) & 0x0f;
            if fm != 0 {
                return Ok(None);
            }
            let pred = (word >> 24) & 0x0f;
            let succ = (word >> 20) & 0x0f;
            let operands = if pred == 0x0f && succ == 0x0f {
                Vec::new()
            } else {
                vec![
                    Operand::Immediate(Expr::Integer(i128::from(pred))),
                    Operand::Immediate(Expr::Integer(i128::from(succ))),
                ]
            };
            decoded(module, "fence", operands, word)
        }
        Form32::U => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(word >> 12))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Jal => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(sign_extend(decode_j_imm(word), 21))),
            ];
            decoded(module, "jal", operands, word)
        }
        Form32::Jalr => {
            let offset = sign_extend((word >> 20) & 0x0fff, 12);
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                memory(module, rs1(word), offset, RegisterClass::Gpr)?,
            ];
            decoded(module, "jalr", operands, word)
        }
        Form32::Branch => {
            let operands = vec![
                register(module, rs1(word), RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(sign_extend(decode_b_imm(word), 13))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Load | Form32::FpLoad => {
            let cls = if def.form == Form32::FpLoad {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let offset = sign_extend((word >> 20) & 0x0fff, 12);
            let operands = vec![
                register(module, rd(word), cls)?,
                memory(module, rs1(word), offset, RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Store | Form32::FpStore => {
            let cls = if def.form == Form32::FpStore {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let offset = sign_extend(decode_s_imm(word), 12);
            let operands = vec![
                register(module, rs2(word), cls)?,
                memory(module, rs1(word), offset, RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Imm12 => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(sign_extend((word >> 20) & 0x0fff, 12))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Shift5 | Form32::Shift6 => {
            let mask = if def.form == Form32::Shift6 {
                0x3f
            } else {
                0x1f
            };
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from((word >> 20) & mask))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Reg3 | Form32::VecVsetvl => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Reg2 => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::CsrReg => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from((word >> 20) & 0x0fff))),
                register(module, rs1(word), RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::CsrImm => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from((word >> 20) & 0x0fff))),
                Operand::Immediate(Expr::Integer(i128::from(rs1(word)))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::SysFenceOpt | Form32::SysFenceReq => {
            let operands = if def.form == Form32::SysFenceOpt && rs1(word) == 0 && rs2(word) == 0 {
                Vec::new()
            } else {
                vec![
                    register(module, rs1(word), RegisterClass::Gpr)?,
                    register(module, rs2(word), RegisterClass::Gpr)?,
                ]
            };
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::HLoad => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::HStore => {
            let operands = vec![
                register(module, rs2(word), RegisterClass::Gpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Cbo => {
            let operands = vec![memory(module, rs1(word), 0, RegisterClass::Gpr)?];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::Lr | Form32::Amo => {
            let aq = ((word >> 26) & 1) != 0;
            let rl = ((word >> 25) & 1) != 0;
            let name = aqrl_name(def.mnemonic, aq, rl);
            let mut operands = vec![register(module, rd(word), RegisterClass::Gpr)?];
            if def.form == Form32::Amo {
                operands.push(register(module, rs2(word), RegisterClass::Gpr)?);
            }
            operands.push(memory(module, rs1(word), 0, RegisterClass::Gpr)?);
            decoded(module, &name, operands, word)
        }
        Form32::ZalasrLoad => {
            let rl = ((word >> 25) & 1) != 0;
            let mut name = String::from(def.mnemonic);
            if rl {
                name.push_str("rl");
            }
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            decoded(module, &name, operands, word)
        }
        Form32::ZalasrStore => {
            let aq = ((word >> 26) & 1) != 0;
            let name = if aq {
                let stem = def.mnemonic.strip_suffix(".rl").unwrap_or(def.mnemonic);
                let mut s = String::from(stem);
                s.push_str(".aqrl");
                s
            } else {
                String::from(def.mnemonic)
            };
            let operands = vec![
                register(module, rs2(word), RegisterClass::Gpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            decoded(module, &name, operands, word)
        }
        Form32::CryptoBs => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from((word >> 30) & 0x3))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::CryptoRnum => {
            let rnum = (word >> 20) & 0x0f;
            if rnum > 10 {
                return Ok(None);
            }
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(rnum))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpR4 => {
            let rm = ((word >> 12) & 0x07) as u8;
            if !valid_rm(rm) {
                return Ok(None);
            }
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Fpr)?,
                register(module, rs1(word), RegisterClass::Fpr)?,
                register(module, rs2(word), RegisterClass::Fpr)?,
                register(module, ((word >> 27) & 0x1f) as u8, RegisterClass::Fpr)?,
            ];
            push_rm_operand(module, &mut operands, rm)?;
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpBinRm => {
            let rm = ((word >> 12) & 0x07) as u8;
            if !valid_rm(rm) {
                return Ok(None);
            }
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Fpr)?,
                register(module, rs1(word), RegisterClass::Fpr)?,
                register(module, rs2(word), RegisterClass::Fpr)?,
            ];
            push_rm_operand(module, &mut operands, rm)?;
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpBin | Form32::FpCmp => {
            let d_cls = if def.form == Form32::FpCmp {
                RegisterClass::Gpr
            } else {
                RegisterClass::Fpr
            };
            let operands = vec![
                register(module, rd(word), d_cls)?,
                register(module, rs1(word), RegisterClass::Fpr)?,
                register(module, rs2(word), RegisterClass::Fpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpUnaryFfRm | Form32::FpUnaryGfRm | Form32::FpUnaryFgRm => {
            let rm = ((word >> 12) & 0x07) as u8;
            if !valid_rm(rm) {
                return Ok(None);
            }
            let (d_cls, s_cls) = match def.form {
                Form32::FpUnaryFfRm => (RegisterClass::Fpr, RegisterClass::Fpr),
                Form32::FpUnaryGfRm => (RegisterClass::Gpr, RegisterClass::Fpr),
                _ => (RegisterClass::Fpr, RegisterClass::Gpr),
            };
            let mut operands = vec![
                register(module, rd(word), d_cls)?,
                register(module, rs1(word), s_cls)?,
            ];
            push_rm_operand(module, &mut operands, rm)?;
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpUnaryGf | Form32::FpUnaryFg => {
            let (d_cls, s_cls) = if def.form == Form32::FpUnaryGf {
                (RegisterClass::Gpr, RegisterClass::Fpr)
            } else {
                (RegisterClass::Fpr, RegisterClass::Gpr)
            };
            let operands = vec![
                register(module, rd(word), d_cls)?,
                register(module, rs1(word), s_cls)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpFli => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Fpr)?,
                Operand::Immediate(Expr::Integer(i128::from(rs1(word)))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::FpPair => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Fpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecVsetvli => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                register(module, rs1(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from((word >> 20) & 0x7ff))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecVsetivli => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Gpr)?,
                Operand::Immediate(Expr::Integer(i128::from(rs1(word)))),
                Operand::Immediate(Expr::Integer(i128::from((word >> 20) & 0x3ff))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecVv
        | Form32::VecVvNoVm
        | Form32::VecVx
        | Form32::VecVxNoVm
        | Form32::VecVf
        | Form32::VecVfNoVm => {
            let has_vm = matches!(def.form, Form32::VecVv | Form32::VecVx | Form32::VecVf);
            let s1_cls = match def.form {
                Form32::VecVv | Form32::VecVvNoVm => RegisterClass::Vpr,
                Form32::VecVx | Form32::VecVxNoVm => RegisterClass::Gpr,
                _ => RegisterClass::Fpr,
            };
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
                register(module, rs1(word), s1_cls)?,
            ];
            if has_vm {
                push_vm_operand(module, &mut operands, word)?;
            }
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecViSimm | Form32::VecViSimmNoVm | Form32::VecViZimm | Form32::VecViZimmNoVm => {
            let has_vm = matches!(def.form, Form32::VecViSimm | Form32::VecViZimm);
            let signed = matches!(def.form, Form32::VecViSimm | Form32::VecViSimmNoVm);
            let imm = if signed {
                sign_extend(u32::from(rs1(word)), 5)
            } else {
                i128::from(rs1(word))
            };
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
                Operand::Immediate(Expr::Integer(imm)),
            ];
            if has_vm {
                push_vm_operand(module, &mut operands, word)?;
            }
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecViZimm6 => {
            let imm = (((word >> 26) & 1) << 5) | u32::from(rs1(word));
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ];
            push_vm_operand(module, &mut operands, word)?;
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecUnary | Form32::VecUnaryNoVm | Form32::VecMaskRd => {
            let has_vm = matches!(def.form, Form32::VecUnary | Form32::VecMaskRd);
            let d_cls = if def.form == Form32::VecMaskRd {
                RegisterClass::Gpr
            } else {
                RegisterClass::Vpr
            };
            let mut operands = vec![
                register(module, rd(word), d_cls)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
            ];
            if has_vm {
                push_vm_operand(module, &mut operands, word)?;
            }
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecMvVv | Form32::VecMvVx | Form32::VecMvVf => {
            let s1_cls = match def.form {
                Form32::VecMvVv => RegisterClass::Vpr,
                Form32::VecMvVx => RegisterClass::Gpr,
                _ => RegisterClass::Fpr,
            };
            let operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                register(module, rs1(word), s1_cls)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecMvVi => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                Operand::Immediate(Expr::Integer(sign_extend(u32::from(rs1(word)), 5))),
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecMvXv | Form32::VecMvFv => {
            let d_cls = if def.form == Form32::VecMvFv {
                RegisterClass::Fpr
            } else {
                RegisterClass::Gpr
            };
            let operands = vec![
                register(module, rd(word), d_cls)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecVid => {
            let mut operands = vec![register(module, rd(word), RegisterClass::Vpr)?];
            push_vm_operand(module, &mut operands, word)?;
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecUnitLoad | Form32::VecUnitStore => {
            let nf = (word >> 29) & 0x7;
            let name = format_vseg(def.mnemonic, nf);
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            push_vm_operand(module, &mut operands, word)?;
            decoded(module, &name, operands, word)
        }
        Form32::VecWholeLoad | Form32::VecWholeStore => {
            let operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
            ];
            decoded(module, def.mnemonic, operands, word)
        }
        Form32::VecStrideLoad | Form32::VecStrideStore => {
            let nf = (word >> 29) & 0x7;
            let name = format_vseg(def.mnemonic, nf);
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Gpr)?,
            ];
            push_vm_operand(module, &mut operands, word)?;
            decoded(module, &name, operands, word)
        }
        Form32::VecIdxLoad | Form32::VecIdxStore => {
            let nf = (word >> 29) & 0x7;
            let name = format_vseg(def.mnemonic, nf);
            let mut operands = vec![
                register(module, rd(word), RegisterClass::Vpr)?,
                memory(module, rs1(word), 0, RegisterClass::Gpr)?,
                register(module, rs2(word), RegisterClass::Vpr)?,
            ];
            push_vm_operand(module, &mut operands, word)?;
            decoded(module, &name, operands, word)
        }
        Form32::ZicfissPush => {
            let r2 = rs2(word);
            if r2 != 1 && r2 != 5 {
                return Ok(None);
            }
            let ops = vec![register(module, r2, RegisterClass::Gpr)?];
            decoded(module, def.mnemonic, ops, word)
        }
        Form32::ZicfissPopchk => {
            let r1 = rs1(word);
            if r1 != 1 && r1 != 5 {
                return Ok(None);
            }
            let ops = vec![register(module, r1, RegisterClass::Gpr)?];
            decoded(module, def.mnemonic, ops, word)
        }
        Form32::ZicfissRdp => {
            let d = rd(word);
            if d == 0 {
                return Ok(None);
            }
            let ops = vec![register(module, d, RegisterClass::Gpr)?];
            decoded(module, def.mnemonic, ops, word)
        }
    }
}

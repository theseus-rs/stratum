//! The byte-identical RISC-V GAS instruction encoder.

use crate::compressed;
use crate::csr::lookup_csr;
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{Mem, Operand, parse};
use crate::reg::{RegClass, Register};
use crate::reloc::{ElfRelocKind, ElfRelocReq, Encoded, FullEncoded, RelocReq};
use crate::vector;
use alloc::string::String;
use alloc::vec::Vec;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, contains_location as contains_dot, eval, eval_dot_relative,
};

/// Encodes a single RISC-V instruction into its little-endian machine-code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, an immediate is out of range, or the operand combination is invalid.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_full(mnemonic, operands)?.bytes)
}

/// Encodes a single RISC-V instruction, reporting core symbolic relocations (`Branch`, `Jal`, `Call`).
///
/// # Errors
///
/// Returns an [`Error`] under exactly the same conditions as [`encode`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let full = encode_full(mnemonic, operands)?;
    let relocations = full
        .relocations
        .into_iter()
        .filter_map(|req| {
            req.kind.as_core_kind().map(|kind| RelocReq {
                offset: req.offset,
                kind,
                symbol: req.symbol,
                addend: req.addend,
            })
        })
        .collect();
    Ok(Encoded {
        bytes: full.bytes,
        relocations,
    })
}

/// Encodes a single RISC-V instruction, reporting all psABI ELF relocations (including `%hi`,
/// `%lo`, `%pcrel_hi`, `%pcrel_lo`, `%tprel_*`, `%got_pcrel_hi`, and compressed branch/jump forms).
///
/// # Errors
///
/// Returns an [`Error`] under exactly the same conditions as [`encode`].
pub fn encode_full(mnemonic: &str, operands: &str) -> Result<FullEncoded> {
    encode_with_profile(mnemonic, operands, false, None)
}

/// Encode using the active XLEN and compressed-instruction option. Unlike the
/// standalone encoder, this enforces the C mode for explicit compressed forms.
///
/// # Errors
///
/// Returns an [`Error`] for invalid instructions or forms disabled by this profile.
pub fn encode_for_target(
    mnemonic: &str,
    operands: &str,
    rv32: bool,
    rvc: bool,
) -> Result<FullEncoded> {
    encode_with_profile(mnemonic, operands, rv32, Some(rvc))
}

fn encode_with_profile(
    mnemonic: &str,
    operands: &str,
    rv32: bool,
    rvc: Option<bool>,
) -> Result<FullEncoded> {
    let name = mnemonic.to_ascii_lowercase();
    let ops = parse(operands)?;
    let mut bytes = Vec::new();
    let mut relocations = Vec::new();

    if rvc.is_some() {
        compressed::validate_profile(&name, &ops, rv32, rvc == Some(true))?;
    }
    if name.starts_with("c.") {
        if compressed::try_encode(&name, &ops, &mut bytes, &mut relocations)? {
            return Ok(FullEncoded { bytes, relocations });
        }
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    if name.starts_with('v') {
        if vector::try_encode(&name, &ops, &mut bytes)? {
            return Ok(FullEncoded { bytes, relocations });
        }
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }

    if name == "li" {
        encode_li(&ops, &mut bytes, rv32, rvc == Some(true))?;
    } else {
        if !encode_address_pair(&name, &ops, rv32, &mut bytes, &mut relocations)? {
            encode_scalar(&name, &ops, &mut bytes, &mut relocations)?;
        }
        // Never shrink a relocation field or hide an invalid scalar operand.
        if rvc == Some(true) {
            if let [reloc] = relocations.as_mut_slice() {
                shorten_branch(&name, &ops, rv32, &mut bytes, reloc);
            } else {
                compressed::shorten(&name, &ops, rv32, &mut bytes);
            }
        }
    }
    Ok(FullEncoded { bytes, relocations })
}

// The low relocation names the AUIPC site, not the final target. The
// directive engine binds this local name uniquely for each expansion.
fn encode_address_pair(
    name: &str,
    ops: &[Operand],
    rv32: bool,
    bytes: &mut Vec<u8>,
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<bool> {
    let Some(Operand::Immediate(expr)) = ops.get(1) else {
        return Ok(false);
    };
    let base = match name {
        "la" | "lla" | "lga" | "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" => {
            expect_count(ops, 2)?;
            gpr_at(ops, 0)?
        }
        "sb" | "sh" | "sw" | "sd" | "flw" | "fld" | "flq" | "fsw" | "fsd" | "fsq" => {
            expect_count(ops, 3)?;
            gpr_at(ops, 2)?
        }
        _ => return Ok(false),
    };
    let (symbol, addend) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let rd = base.number();
    let kind = if name == "lga" {
        ElfRelocKind::GotHi20
    } else {
        ElfRelocKind::PcrelHi20
    };
    relocs.push(ElfRelocReq {
        offset: 0,
        kind,
        symbol,
        addend,
    });
    push_word(bytes, utype(0x17, rd, 0));
    match name {
        "la" | "lla" => push_word(bytes, itype(0x13, 0, rd, rd, 0)),
        "lga" => push_word(bytes, itype(0x03, if rv32 { 2 } else { 3 }, rd, rd, 0)),
        _ => {
            let reg = ops.first().ok_or(Error::new(ErrorKind::OperandCount))?;
            encode_scalar(
                name,
                &[reg.clone(), Operand::Memory(Mem::base_only(base))],
                bytes,
                relocs,
            )?;
        }
    }
    let store = matches!(name, "sb" | "sh" | "sw" | "sd" | "fsw" | "fsd" | "fsq");
    relocs.push(ElfRelocReq {
        offset: 4,
        kind: if store {
            ElfRelocKind::PcrelLo12S
        } else {
            ElfRelocKind::PcrelLo12I
        },
        symbol: String::from(".L0 "),
        addend: 0,
    });
    Ok(true)
}

fn shorten_branch(
    name: &str,
    ops: &[Operand],
    rv32: bool,
    bytes: &mut Vec<u8>,
    reloc: &mut ElfRelocReq,
) {
    let hw = match (name, ops) {
        ("j", _) => 0xa001_u16,
        ("jal", [_]) if rv32 => 0x2001,
        ("beqz" | "bnez", [Operand::Register(reg), _])
        | ("beq" | "bne", [Operand::Register(reg), _, _]) => {
            if !(8..=15).contains(&reg.number())
                || !(ops.len() == 2 || gpr_at(ops, 1).is_ok_and(|r| r.number() == 0))
            {
                return;
            }
            let op = if name.starts_with("beq") {
                0xc001
            } else {
                0xe001
            };
            op | (u16::from(reg.number() - 8) << 7)
        }
        _ => return,
    };
    reloc.kind = if reloc.kind == ElfRelocKind::Branch {
        ElfRelocKind::RvcBranch
    } else {
        ElfRelocKind::RvcJump
    };
    bytes.clear();
    bytes.extend_from_slice(&hw.to_le_bytes());
}

/// Layout-selected promotion of an initially shortest symbolic control transfer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BranchForm {
    /// No promotion.
    #[default]
    Original,
    /// A single 32-bit B- or J-type instruction.
    Wide,
    /// An inverted compressed branch over JAL.
    FarCompressed,
    /// An inverted 32-bit branch over JAL.
    Far,
}

/// Widen a symbolic conditional branch or jump. Returns the new relocation
/// kind and the byte offset of the relocated instruction within the expansion.
///
/// # Errors
///
/// Returns an [`Error`] if the instruction is not a promotable branch.
pub fn promote_branch(bytes: &mut Vec<u8>, form: BranchForm) -> Result<(ElfRelocKind, u64)> {
    if form == BranchForm::Original {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let branch = match bytes.as_slice() {
        [lo, hi] => {
            let hw = u16::from_le_bytes([*lo, *hi]);
            if matches!(hw & 0xe003, 0x2001 | 0xa001) && form == BranchForm::Wide {
                let rd = u8::from(hw & 0x8000 == 0);
                bytes.clear();
                push_word(bytes, jtype(rd, 0));
                return Ok((ElfRelocKind::Jal, 0));
            }
            if !matches!(hw & 0xe003, 0xc001 | 0xe001) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            if form == BranchForm::FarCompressed {
                bytes.clear();
                bytes.extend_from_slice(&((hw ^ 0x2000) | compressed::cb_imm(6)?).to_le_bytes());
                push_word(bytes, jtype(0, 0));
                return Ok((ElfRelocKind::Jal, 2));
            }
            let rs = 8 + u8::try_from((hw >> 7) & 7).unwrap_or(0);
            btype(u8::from(hw & 0x2000 != 0), rs, 0, 0)
        }
        [a, b, c, d] if *a & 0x7f == 0x63 && form == BranchForm::Far => {
            u32::from_le_bytes([*a, *b, *c, *d]) & 0x01ff_f07f
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    bytes.clear();
    if form == BranchForm::Wide {
        push_word(bytes, branch);
        Ok((ElfRelocKind::Branch, 0))
    } else {
        push_word(bytes, (branch ^ 0x1000) | btype(0, 0, 0, 8));
        push_word(bytes, jtype(0, 0));
        Ok((ElfRelocKind::Jal, 4))
    }
}

/// Set the displacement of a compressed branch or jump without changing its registers.
///
/// # Errors
///
/// Returns an [`Error`] for misaligned or out-of-range displacements.
pub fn patch_compressed_branch(bytes: &mut [u8], delta: i128) -> Result<()> {
    let [lo, hi] = bytes else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let hw = u16::from_le_bytes([*lo, *hi]);
    let patched = match hw & 0xe003 {
        0x2001 | 0xa001 => (hw & 0xe003) | compressed::cj_imm(delta)?,
        0xc001 | 0xe001 => (hw & 0xe383) | compressed::cb_imm(delta)?,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    bytes.copy_from_slice(&patched.to_le_bytes());
    Ok(())
}

#[derive(Clone, Copy)]
struct ROp {
    name: &'static str,
    opcode: u8,
    funct3: u8,
    funct7: u8,
}

#[derive(Clone, Copy)]
struct UnaryGprOp {
    name: &'static str,
    opcode: u8,
    funct3: u8,
    imm12: u16,
}

#[derive(Clone, Copy)]
struct ShiftOp {
    name: &'static str,
    opcode: u8,
    funct3: u8,
    top: u16,
    max: i128,
}

#[derive(Clone, Copy)]
struct AmoOp {
    name: &'static str,
    funct5: u8,
    funct3: u8,
    lr: bool,
}

#[derive(Clone, Copy)]
struct FpOp {
    name: &'static str,
    base: u32,
    kind: FpKind,
}

#[derive(Clone, Copy)]
enum FpKind {
    Load,
    Store,
    R4,
    BinRm,
    Bin,
    Cmp,
    UnaryFfRm,
    UnaryGfRm,
    UnaryFgRm,
    UnaryGf,
    UnaryFg,
    PseudoSgnj,
}

const R_OPS: &[ROp] = &[
    // RV32I + RV64I
    ROp {
        name: "add",
        opcode: 0x33,
        funct3: 0,
        funct7: 0x00,
    },
    ROp {
        name: "sub",
        opcode: 0x33,
        funct3: 0,
        funct7: 0x20,
    },
    ROp {
        name: "sll",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x00,
    },
    ROp {
        name: "slt",
        opcode: 0x33,
        funct3: 2,
        funct7: 0x00,
    },
    ROp {
        name: "sltu",
        opcode: 0x33,
        funct3: 3,
        funct7: 0x00,
    },
    ROp {
        name: "xor",
        opcode: 0x33,
        funct3: 4,
        funct7: 0x00,
    },
    ROp {
        name: "srl",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x00,
    },
    ROp {
        name: "sra",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x20,
    },
    ROp {
        name: "or",
        opcode: 0x33,
        funct3: 6,
        funct7: 0x00,
    },
    ROp {
        name: "and",
        opcode: 0x33,
        funct3: 7,
        funct7: 0x00,
    },
    ROp {
        name: "addw",
        opcode: 0x3b,
        funct3: 0,
        funct7: 0x00,
    },
    ROp {
        name: "subw",
        opcode: 0x3b,
        funct3: 0,
        funct7: 0x20,
    },
    ROp {
        name: "sllw",
        opcode: 0x3b,
        funct3: 1,
        funct7: 0x00,
    },
    ROp {
        name: "srlw",
        opcode: 0x3b,
        funct3: 5,
        funct7: 0x00,
    },
    ROp {
        name: "sraw",
        opcode: 0x3b,
        funct3: 5,
        funct7: 0x20,
    },
    // M
    ROp {
        name: "mul",
        opcode: 0x33,
        funct3: 0,
        funct7: 0x01,
    },
    ROp {
        name: "mulh",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x01,
    },
    ROp {
        name: "mulhsu",
        opcode: 0x33,
        funct3: 2,
        funct7: 0x01,
    },
    ROp {
        name: "mulhu",
        opcode: 0x33,
        funct3: 3,
        funct7: 0x01,
    },
    ROp {
        name: "div",
        opcode: 0x33,
        funct3: 4,
        funct7: 0x01,
    },
    ROp {
        name: "divu",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x01,
    },
    ROp {
        name: "rem",
        opcode: 0x33,
        funct3: 6,
        funct7: 0x01,
    },
    ROp {
        name: "remu",
        opcode: 0x33,
        funct3: 7,
        funct7: 0x01,
    },
    ROp {
        name: "mulw",
        opcode: 0x3b,
        funct3: 0,
        funct7: 0x01,
    },
    ROp {
        name: "divw",
        opcode: 0x3b,
        funct3: 4,
        funct7: 0x01,
    },
    ROp {
        name: "divuw",
        opcode: 0x3b,
        funct3: 5,
        funct7: 0x01,
    },
    ROp {
        name: "remw",
        opcode: 0x3b,
        funct3: 6,
        funct7: 0x01,
    },
    ROp {
        name: "remuw",
        opcode: 0x3b,
        funct3: 7,
        funct7: 0x01,
    },
    // Zba
    ROp {
        name: "sh1add",
        opcode: 0x33,
        funct3: 2,
        funct7: 0x10,
    },
    ROp {
        name: "sh2add",
        opcode: 0x33,
        funct3: 4,
        funct7: 0x10,
    },
    ROp {
        name: "sh3add",
        opcode: 0x33,
        funct3: 6,
        funct7: 0x10,
    },
    ROp {
        name: "add.uw",
        opcode: 0x3b,
        funct3: 0,
        funct7: 0x04,
    },
    ROp {
        name: "sh1add.uw",
        opcode: 0x3b,
        funct3: 2,
        funct7: 0x10,
    },
    ROp {
        name: "sh2add.uw",
        opcode: 0x3b,
        funct3: 4,
        funct7: 0x10,
    },
    ROp {
        name: "sh3add.uw",
        opcode: 0x3b,
        funct3: 6,
        funct7: 0x10,
    },
    // Zbb
    ROp {
        name: "andn",
        opcode: 0x33,
        funct3: 7,
        funct7: 0x20,
    },
    ROp {
        name: "orn",
        opcode: 0x33,
        funct3: 6,
        funct7: 0x20,
    },
    ROp {
        name: "xnor",
        opcode: 0x33,
        funct3: 4,
        funct7: 0x20,
    },
    ROp {
        name: "max",
        opcode: 0x33,
        funct3: 6,
        funct7: 0x05,
    },
    ROp {
        name: "maxu",
        opcode: 0x33,
        funct3: 7,
        funct7: 0x05,
    },
    ROp {
        name: "min",
        opcode: 0x33,
        funct3: 4,
        funct7: 0x05,
    },
    ROp {
        name: "minu",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x05,
    },
    ROp {
        name: "rol",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x30,
    },
    ROp {
        name: "ror",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x30,
    },
    ROp {
        name: "rolw",
        opcode: 0x3b,
        funct3: 1,
        funct7: 0x30,
    },
    ROp {
        name: "rorw",
        opcode: 0x3b,
        funct3: 5,
        funct7: 0x30,
    },
    // Zbc
    ROp {
        name: "clmul",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x05,
    },
    ROp {
        name: "clmulr",
        opcode: 0x33,
        funct3: 2,
        funct7: 0x05,
    },
    ROp {
        name: "clmulh",
        opcode: 0x33,
        funct3: 3,
        funct7: 0x05,
    },
    // Zbs
    ROp {
        name: "bclr",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x24,
    },
    ROp {
        name: "bext",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x24,
    },
    ROp {
        name: "binv",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x34,
    },
    ROp {
        name: "bset",
        opcode: 0x33,
        funct3: 1,
        funct7: 0x14,
    },
    // Zicond
    ROp {
        name: "czero.eqz",
        opcode: 0x33,
        funct3: 5,
        funct7: 0x07,
    },
    ROp {
        name: "czero.nez",
        opcode: 0x33,
        funct3: 7,
        funct7: 0x07,
    },
];

const UNARY_GPR_OPS: &[UnaryGprOp] = &[
    UnaryGprOp {
        name: "clz",
        opcode: 0x13,
        funct3: 1,
        imm12: 0x600,
    },
    UnaryGprOp {
        name: "ctz",
        opcode: 0x13,
        funct3: 1,
        imm12: 0x601,
    },
    UnaryGprOp {
        name: "cpop",
        opcode: 0x13,
        funct3: 1,
        imm12: 0x602,
    },
    UnaryGprOp {
        name: "sext.b",
        opcode: 0x13,
        funct3: 1,
        imm12: 0x604,
    },
    UnaryGprOp {
        name: "sext.h",
        opcode: 0x13,
        funct3: 1,
        imm12: 0x605,
    },
    UnaryGprOp {
        name: "orc.b",
        opcode: 0x13,
        funct3: 5,
        imm12: 0x287,
    },
    UnaryGprOp {
        name: "rev8",
        opcode: 0x13,
        funct3: 5,
        imm12: 0x6b8,
    },
    UnaryGprOp {
        name: "clzw",
        opcode: 0x1b,
        funct3: 1,
        imm12: 0x600,
    },
    UnaryGprOp {
        name: "ctzw",
        opcode: 0x1b,
        funct3: 1,
        imm12: 0x601,
    },
    UnaryGprOp {
        name: "cpopw",
        opcode: 0x1b,
        funct3: 1,
        imm12: 0x602,
    },
    UnaryGprOp {
        name: "zext.h",
        opcode: 0x3b,
        funct3: 4,
        imm12: 0x080,
    },
    UnaryGprOp {
        name: "zext.w",
        opcode: 0x3b,
        funct3: 0,
        imm12: 0x080,
    },
];

const SHIFT_OPS: &[ShiftOp] = &[
    ShiftOp {
        name: "slli",
        opcode: 0x13,
        funct3: 1,
        top: 0x000,
        max: 63,
    },
    ShiftOp {
        name: "srli",
        opcode: 0x13,
        funct3: 5,
        top: 0x000,
        max: 63,
    },
    ShiftOp {
        name: "srai",
        opcode: 0x13,
        funct3: 5,
        top: 0x400,
        max: 63,
    },
    ShiftOp {
        name: "slliw",
        opcode: 0x1b,
        funct3: 1,
        top: 0x000,
        max: 31,
    },
    ShiftOp {
        name: "srliw",
        opcode: 0x1b,
        funct3: 5,
        top: 0x000,
        max: 31,
    },
    ShiftOp {
        name: "sraiw",
        opcode: 0x1b,
        funct3: 5,
        top: 0x400,
        max: 31,
    },
    ShiftOp {
        name: "slli.uw",
        opcode: 0x1b,
        funct3: 1,
        top: 0x080,
        max: 63,
    },
    ShiftOp {
        name: "rori",
        opcode: 0x13,
        funct3: 5,
        top: 0x600,
        max: 63,
    },
    ShiftOp {
        name: "roriw",
        opcode: 0x1b,
        funct3: 5,
        top: 0x600,
        max: 31,
    },
    ShiftOp {
        name: "bclri",
        opcode: 0x13,
        funct3: 1,
        top: 0x480,
        max: 63,
    },
    ShiftOp {
        name: "bexti",
        opcode: 0x13,
        funct3: 5,
        top: 0x480,
        max: 63,
    },
    ShiftOp {
        name: "binvi",
        opcode: 0x13,
        funct3: 1,
        top: 0x680,
        max: 63,
    },
    ShiftOp {
        name: "bseti",
        opcode: 0x13,
        funct3: 1,
        top: 0x280,
        max: 63,
    },
];

const AMO_OPS: &[AmoOp] = &[
    AmoOp {
        name: "lr.w",
        funct5: 0x02,
        funct3: 2,
        lr: true,
    },
    AmoOp {
        name: "sc.w",
        funct5: 0x03,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amoswap.w",
        funct5: 0x01,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amoadd.w",
        funct5: 0x00,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amoxor.w",
        funct5: 0x04,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amoand.w",
        funct5: 0x0c,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amoor.w",
        funct5: 0x08,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amomin.w",
        funct5: 0x10,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amomax.w",
        funct5: 0x14,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amominu.w",
        funct5: 0x18,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "amomaxu.w",
        funct5: 0x1c,
        funct3: 2,
        lr: false,
    },
    AmoOp {
        name: "lr.d",
        funct5: 0x02,
        funct3: 3,
        lr: true,
    },
    AmoOp {
        name: "sc.d",
        funct5: 0x03,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amoswap.d",
        funct5: 0x01,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amoadd.d",
        funct5: 0x00,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amoxor.d",
        funct5: 0x04,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amoand.d",
        funct5: 0x0c,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amoor.d",
        funct5: 0x08,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amomin.d",
        funct5: 0x10,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amomax.d",
        funct5: 0x14,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amominu.d",
        funct5: 0x18,
        funct3: 3,
        lr: false,
    },
    AmoOp {
        name: "amomaxu.d",
        funct5: 0x1c,
        funct3: 3,
        lr: false,
    },
];

const FP_OPS: &[FpOp] = &[
    // Loads & stores
    FpOp {
        name: "flw",
        base: 0x0000_2007,
        kind: FpKind::Load,
    },
    FpOp {
        name: "fld",
        base: 0x0000_3007,
        kind: FpKind::Load,
    },
    FpOp {
        name: "flq",
        base: 0x0000_4007,
        kind: FpKind::Load,
    },
    FpOp {
        name: "fsw",
        base: 0x0000_2027,
        kind: FpKind::Store,
    },
    FpOp {
        name: "fsd",
        base: 0x0000_3027,
        kind: FpKind::Store,
    },
    FpOp {
        name: "fsq",
        base: 0x0000_4027,
        kind: FpKind::Store,
    },
    // Fused multiply-add
    FpOp {
        name: "fmadd.s",
        base: 0x0000_0043,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fmsub.s",
        base: 0x0000_0047,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmsub.s",
        base: 0x0000_004b,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmadd.s",
        base: 0x0000_004f,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fmadd.d",
        base: 0x0200_0043,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fmsub.d",
        base: 0x0200_0047,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmsub.d",
        base: 0x0200_004b,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmadd.d",
        base: 0x0200_004f,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fmadd.q",
        base: 0x0600_0043,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fmsub.q",
        base: 0x0600_0047,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmsub.q",
        base: 0x0600_004b,
        kind: FpKind::R4,
    },
    FpOp {
        name: "fnmadd.q",
        base: 0x0600_004f,
        kind: FpKind::R4,
    },
    // Binary with rounding mode
    FpOp {
        name: "fadd.s",
        base: 0x0000_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fsub.s",
        base: 0x0800_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fmul.s",
        base: 0x1000_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fdiv.s",
        base: 0x1800_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fadd.d",
        base: 0x0200_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fsub.d",
        base: 0x0a00_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fmul.d",
        base: 0x1200_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fdiv.d",
        base: 0x1a00_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fadd.q",
        base: 0x0600_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fsub.q",
        base: 0x0e00_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fmul.q",
        base: 0x1600_0053,
        kind: FpKind::BinRm,
    },
    FpOp {
        name: "fdiv.q",
        base: 0x1e00_0053,
        kind: FpKind::BinRm,
    },
    // Sign-injection & min/max
    FpOp {
        name: "fsgnj.s",
        base: 0x2000_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjn.s",
        base: 0x2000_1053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjx.s",
        base: 0x2000_2053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmin.s",
        base: 0x2800_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmax.s",
        base: 0x2800_1053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnj.d",
        base: 0x2200_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjn.d",
        base: 0x2200_1053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjx.d",
        base: 0x2200_2053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmin.d",
        base: 0x2a00_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmax.d",
        base: 0x2a00_1053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnj.q",
        base: 0x2600_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjn.q",
        base: 0x2600_1053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fsgnjx.q",
        base: 0x2600_2053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmin.q",
        base: 0x2e00_0053,
        kind: FpKind::Bin,
    },
    FpOp {
        name: "fmax.q",
        base: 0x2e00_1053,
        kind: FpKind::Bin,
    },
    // FP pseudos (fmv/fabs/fneg -> fsgnj/fsgnjx/fsgnjn with rs2 = rs1)
    FpOp {
        name: "fmv.s",
        base: 0x2000_0053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fneg.s",
        base: 0x2000_1053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fabs.s",
        base: 0x2000_2053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fmv.d",
        base: 0x2200_0053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fneg.d",
        base: 0x2200_1053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fabs.d",
        base: 0x2200_2053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fmv.q",
        base: 0x2600_0053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fneg.q",
        base: 0x2600_1053,
        kind: FpKind::PseudoSgnj,
    },
    FpOp {
        name: "fabs.q",
        base: 0x2600_2053,
        kind: FpKind::PseudoSgnj,
    },
    // Compares
    FpOp {
        name: "fle.s",
        base: 0xa000_0053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "flt.s",
        base: 0xa000_1053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "feq.s",
        base: 0xa000_2053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "fle.d",
        base: 0xa200_0053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "flt.d",
        base: 0xa200_1053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "feq.d",
        base: 0xa200_2053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "fle.q",
        base: 0xa600_0053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "flt.q",
        base: 0xa600_1053,
        kind: FpKind::Cmp,
    },
    FpOp {
        name: "feq.q",
        base: 0xa600_2053,
        kind: FpKind::Cmp,
    },
    // Sqrt & FP-to-FP conversions
    FpOp {
        name: "fsqrt.s",
        base: 0x5800_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fsqrt.d",
        base: 0x5a00_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fsqrt.q",
        base: 0x5e00_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.s.d",
        base: 0x4010_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.d.s",
        base: 0x4200_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.s.q",
        base: 0x4030_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.q.s",
        base: 0x4600_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.d.q",
        base: 0x4230_0053,
        kind: FpKind::UnaryFfRm,
    },
    FpOp {
        name: "fcvt.q.d",
        base: 0x4610_0053,
        kind: FpKind::UnaryFfRm,
    },
    // FP-to-INT conversions
    FpOp {
        name: "fcvt.w.s",
        base: 0xc000_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.wu.s",
        base: 0xc010_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.l.s",
        base: 0xc020_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.lu.s",
        base: 0xc030_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.w.d",
        base: 0xc200_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.wu.d",
        base: 0xc210_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.l.d",
        base: 0xc220_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.lu.d",
        base: 0xc230_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.w.q",
        base: 0xc600_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.wu.q",
        base: 0xc610_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.l.q",
        base: 0xc620_0053,
        kind: FpKind::UnaryGfRm,
    },
    FpOp {
        name: "fcvt.lu.q",
        base: 0xc630_0053,
        kind: FpKind::UnaryGfRm,
    },
    // INT-to-FP conversions
    FpOp {
        name: "fcvt.s.w",
        base: 0xd000_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.s.wu",
        base: 0xd010_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.s.l",
        base: 0xd020_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.s.lu",
        base: 0xd030_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.d.w",
        base: 0xd200_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.d.wu",
        base: 0xd210_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.d.l",
        base: 0xd220_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.d.lu",
        base: 0xd230_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.q.w",
        base: 0xd600_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.q.wu",
        base: 0xd610_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.q.l",
        base: 0xd620_0053,
        kind: FpKind::UnaryFgRm,
    },
    FpOp {
        name: "fcvt.q.lu",
        base: 0xd630_0053,
        kind: FpKind::UnaryFgRm,
    },
    // Moves & classify
    FpOp {
        name: "fmv.x.w",
        base: 0xe000_0053,
        kind: FpKind::UnaryGf,
    },
    FpOp {
        name: "fclass.s",
        base: 0xe000_1053,
        kind: FpKind::UnaryGf,
    },
    FpOp {
        name: "fmv.x.d",
        base: 0xe200_0053,
        kind: FpKind::UnaryGf,
    },
    FpOp {
        name: "fclass.d",
        base: 0xe200_1053,
        kind: FpKind::UnaryGf,
    },
    FpOp {
        name: "fclass.q",
        base: 0xe600_1053,
        kind: FpKind::UnaryGf,
    },
    FpOp {
        name: "fmv.w.x",
        base: 0xf000_0053,
        kind: FpKind::UnaryFg,
    },
    FpOp {
        name: "fmv.d.x",
        base: 0xf200_0053,
        kind: FpKind::UnaryFg,
    },
];

#[expect(
    clippy::too_many_lines,
    reason = "scalar GAS encoder dispatches RV32/RV64 I/M/A/F/D/Q/B/Zicsr/Zicond/System and standard pseudos"
)]
fn encode_scalar(
    name: &str,
    ops: &[Operand],
    bytes: &mut Vec<u8>,
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<()> {
    match name {
        // Zero-operand instructions
        "nop" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0000_0013);
            return Ok(());
        }
        "ret" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0000_8067);
            return Ok(());
        }
        "ecall" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0000_0073);
            return Ok(());
        }
        "ebreak" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0010_0073);
            return Ok(());
        }
        "fence.i" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0000_100f);
            return Ok(());
        }
        "fence.tso" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x8330_000f);
            return Ok(());
        }
        "pause" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x0100_000f);
            return Ok(());
        }
        "sret" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x1020_0073);
            return Ok(());
        }
        "mret" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x3020_0073);
            return Ok(());
        }
        "wfi" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x1050_0073);
            return Ok(());
        }
        "dret" => {
            expect_count(ops, 0)?;
            push_word(bytes, 0x7b20_0073);
            return Ok(());
        }
        "fence" => return encode_fence(ops, bytes),
        "sfence.vma" => return encode_sfence_vma(ops, bytes),

        // Special 4-operand `add rd, rs1, rs2, %tprel_add(sym)`
        "add" if ops.len() == 4 => {
            let rd = gpr_at(ops, 0)?.number();
            let rs1 = gpr_at(ops, 1)?.number();
            let rs2 = gpr_at(ops, 2)?.number();
            let (kind, symbol, addend) = modifier_reloc_at(ops, 3, RelocCtx::TprelAdd)?;
            relocs.push(ElfRelocReq {
                offset: 0,
                kind,
                symbol,
                addend,
            });
            push_word(bytes, rtype(0, rs2, rs1, 0, rd, 0x33));
            return Ok(());
        }

        // Immediate ALU (with %lo / %pcrel_lo / %tprel_lo support on addi)
        "addi" | "slti" | "sltiu" | "xori" | "ori" | "andi" | "addiw" => {
            expect_count(ops, 3)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs1 = gpr_at(ops, 1)?.number();
            let (opcode, funct3) = match name {
                "addi" => (0x13, 0),
                "slti" => (0x13, 2),
                "sltiu" => (0x13, 3),
                "xori" => (0x13, 4),
                "ori" => (0x13, 6),
                "andi" => (0x13, 7),
                _ => (0x1b, 0),
            };
            let imm = if let Some((kind, symbol, addend)) =
                try_modifier_reloc_at(ops, 2, RelocCtx::Lo12I)?
            {
                relocs.push(ElfRelocReq {
                    offset: 0,
                    kind,
                    symbol,
                    addend,
                });
                absolute_low(kind, addend)
            } else {
                imm12(imm_at(ops, 2)?)?
            };
            push_word(bytes, itype(opcode, funct3, rd, rs1, imm));
            return Ok(());
        }

        // U-type with %hi / %pcrel_hi / %tprel_hi / %got_pcrel_hi support
        "lui" | "auipc" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let opcode = if name == "lui" { 0x37 } else { 0x17 };
            let ctx = if name == "lui" {
                RelocCtx::LuiHi20
            } else {
                RelocCtx::AuipcHi20
            };
            let imm = if let Some((kind, symbol, addend)) = try_modifier_reloc_at(ops, 1, ctx)? {
                relocs.push(ElfRelocReq {
                    offset: 0,
                    kind,
                    symbol,
                    addend,
                });
                if matches!(kind, ElfRelocKind::Hi20 | ElfRelocKind::TprelHi20) {
                    lower_20(addend.wrapping_add(0x800) >> 12)
                } else {
                    0
                }
            } else {
                imm20_upper(imm_at(ops, 1)?)?
            };
            push_word(bytes, utype(opcode, rd, imm));
            return Ok(());
        }

        // Integer loads & stores (with %lo / %pcrel_lo / %tprel_lo memory offsets)
        "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let mem = mem_at(ops, 1)?;
            let imm = mem_offset_with_reloc(mem, RelocCtx::Lo12I, relocs)?;
            let funct3 = match name {
                "lb" => 0,
                "lh" => 1,
                "lw" => 2,
                "ld" => 3,
                "lbu" => 4,
                "lhu" => 5,
                _ => 6,
            };
            push_word(bytes, itype(0x03, funct3, rd, mem.base().number(), imm));
            return Ok(());
        }
        "sb" | "sh" | "sw" | "sd" => {
            expect_count(ops, 2)?;
            let rs2 = gpr_at(ops, 0)?.number();
            let mem = mem_at(ops, 1)?;
            let imm = mem_offset_with_reloc(mem, RelocCtx::Lo12S, relocs)?;
            let funct3 = match name {
                "sb" => 0,
                "sh" => 1,
                "sw" => 2,
                _ => 3,
            };
            push_word(bytes, stype(funct3, mem.base().number(), rs2, imm));
            return Ok(());
        }

        // Branches
        "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" => {
            expect_count(ops, 3)?;
            let rs1 = gpr_at(ops, 0)?.number();
            let rs2 = gpr_at(ops, 1)?.number();
            let imm = branch_sym_or_imm(ops, 2, ElfRelocKind::Branch, relocs, branch_target_short)?;
            let funct3 = match name {
                "beq" => 0,
                "bne" => 1,
                "blt" => 4,
                "bge" => 5,
                "bltu" => 6,
                _ => 7,
            };
            push_word(bytes, btype(funct3, rs1, rs2, imm));
            return Ok(());
        }
        // Branch pseudos
        "beqz" | "bnez" | "blez" | "bgez" | "bltz" | "bgtz" => {
            expect_count(ops, 2)?;
            let r = gpr_at(ops, 0)?.number();
            let imm = branch_sym_or_imm(ops, 1, ElfRelocKind::Branch, relocs, branch_target_short)?;
            let (funct3, rs1, rs2) = match name {
                "beqz" => (0, r, 0),
                "bnez" => (1, r, 0),
                "blez" => (5, 0, r),
                "bgez" => (5, r, 0),
                "bltz" => (4, r, 0),
                _ => (4, 0, r),
            };
            push_word(bytes, btype(funct3, rs1, rs2, imm));
            return Ok(());
        }
        "bgt" | "ble" | "bgtu" | "bleu" => {
            expect_count(ops, 3)?;
            let rs1 = gpr_at(ops, 0)?.number();
            let rs2 = gpr_at(ops, 1)?.number();
            let imm = branch_sym_or_imm(ops, 2, ElfRelocKind::Branch, relocs, branch_target_short)?;
            let funct3 = match name {
                "bgt" => 4,
                "ble" => 5,
                "bgtu" => 6,
                _ => 7,
            };
            push_word(bytes, btype(funct3, rs2, rs1, imm));
            return Ok(());
        }

        // Jumps & Calls
        "j" => {
            expect_count(ops, 1)?;
            let imm = branch_sym_or_imm(ops, 0, ElfRelocKind::Jal, relocs, branch_target)?;
            push_word(bytes, jtype(0, imm));
            return Ok(());
        }
        "jal" => {
            let (rd, target_index) = match ops.len() {
                1 => (Register::RA, 0),
                2 => (gpr_at(ops, 0)?, 1),
                _ => return Err(Error::new(ErrorKind::OperandCount)),
            };
            let imm =
                branch_sym_or_imm(ops, target_index, ElfRelocKind::Jal, relocs, branch_target)?;
            push_word(bytes, jtype(rd.number(), imm));
            return Ok(());
        }
        "jr" => {
            expect_count(ops, 1)?;
            let rs1 = gpr_at(ops, 0)?.number();
            push_word(bytes, itype(0x67, 0, 0, rs1, 0));
            return Ok(());
        }
        "jalr" => {
            match ops.len() {
                1 => {
                    let (rs1, imm) = match ops.first() {
                        Some(Operand::Register(r)) if r.is_gpr() => (r.number(), 0),
                        Some(Operand::Memory(m)) => (
                            m.base().number(),
                            mem_offset_with_reloc(m, RelocCtx::Lo12I, relocs)?,
                        ),
                        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
                    };
                    push_word(bytes, itype(0x67, 0, 1, rs1, imm));
                }
                2 => {
                    let rd = gpr_at(ops, 0)?.number();
                    let (rs1, imm) = match ops.get(1) {
                        Some(Operand::Register(r)) if r.is_gpr() => (r.number(), 0),
                        Some(Operand::Memory(m)) => (
                            m.base().number(),
                            mem_offset_with_reloc(m, RelocCtx::Lo12I, relocs)?,
                        ),
                        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
                    };
                    push_word(bytes, itype(0x67, 0, rd, rs1, imm));
                }
                3 => {
                    let rd = gpr_at(ops, 0)?.number();
                    let rs1 = gpr_at(ops, 1)?.number();
                    let imm = if let Some((kind, symbol, addend)) =
                        try_modifier_reloc_at(ops, 2, RelocCtx::Lo12I)?
                    {
                        relocs.push(ElfRelocReq {
                            offset: 0,
                            kind,
                            symbol,
                            addend,
                        });
                        absolute_low(kind, addend)
                    } else {
                        imm12(imm_at(ops, 2)?)?
                    };
                    push_word(bytes, itype(0x67, 0, rd, rs1, imm));
                }
                _ => return Err(Error::new(ErrorKind::OperandCount)),
            }
            return Ok(());
        }
        "call" | "tail" => {
            let (base, link, target_idx) = if name == "call" && ops.len() == 2 {
                (Register::T1.number(), gpr_at(ops, 0)?.number(), 1)
            } else {
                expect_count(ops, 1)?;
                if name == "call" {
                    (Register::RA.number(), Register::RA.number(), 0)
                } else {
                    (Register::T1.number(), 0, 0)
                }
            };
            let _ = branch_sym_or_imm(
                ops,
                target_idx,
                ElfRelocKind::CallPlt,
                relocs,
                branch_target,
            )?;
            push_word(bytes, utype(0x17, base, 0));
            push_word(bytes, itype(0x67, 0, link, base, 0));
            return Ok(());
        }
        "la" | "lla" | "lga" => return Err(Error::new(ErrorKind::UnsupportedForm)),

        // Standard integer pseudos
        "mv" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            push_word(bytes, itype(0x13, 0, rd, rs, 0));
            return Ok(());
        }
        "not" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            push_word(bytes, itype(0x13, 4, rd, rs, 0x0fff));
            return Ok(());
        }
        "neg" | "negw" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            let opcode = if name == "neg" { 0x33 } else { 0x3b };
            push_word(bytes, rtype(0x20, rs, 0, 0, rd, opcode));
            return Ok(());
        }
        "sext.w" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            push_word(bytes, itype(0x1b, 0, rd, rs, 0));
            return Ok(());
        }
        "zext.b" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            push_word(bytes, itype(0x13, 7, rd, rs, 0xff));
            return Ok(());
        }
        "seqz" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            push_word(bytes, itype(0x13, 3, rd, rs, 1));
            return Ok(());
        }
        "snez" | "sltz" | "sgtz" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let rs = gpr_at(ops, 1)?.number();
            let (funct3, rs1, rs2) = match name {
                "snez" => (3, 0, rs),
                "sltz" => (2, rs, 0),
                _ => (2, 0, rs),
            };
            push_word(bytes, rtype(0, rs2, rs1, funct3, rd, 0x33));
            return Ok(());
        }

        // CSR instructions & CSR pseudos
        "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" => {
            expect_count(ops, 3)?;
            let rd = gpr_at(ops, 0)?.number();
            let csr = csr_at(ops, 1)?;
            let (funct3, rs1) = match name {
                "csrrw" => (1, gpr_at(ops, 2)?.number()),
                "csrrs" => (2, gpr_at(ops, 2)?.number()),
                "csrrc" => (3, gpr_at(ops, 2)?.number()),
                "csrrwi" => (5, uimm5_at(ops, 2)?),
                "csrrsi" => (6, uimm5_at(ops, 2)?),
                _ => (7, uimm5_at(ops, 2)?),
            };
            push_word(bytes, itype(0x73, funct3, rd, rs1, csr));
            return Ok(());
        }
        "csrr" => {
            expect_count(ops, 2)?;
            let rd = gpr_at(ops, 0)?.number();
            let csr = csr_at(ops, 1)?;
            push_word(bytes, itype(0x73, 2, rd, 0, csr));
            return Ok(());
        }
        "csrw" | "csrs" | "csrc" | "csrwi" | "csrsi" | "csrci" => {
            expect_count(ops, 2)?;
            let csr = csr_at(ops, 0)?;
            let (funct3, rs1) = match name {
                "csrw" => (1, gpr_at(ops, 1)?.number()),
                "csrs" => (2, gpr_at(ops, 1)?.number()),
                "csrc" => (3, gpr_at(ops, 1)?.number()),
                "csrwi" => (5, uimm5_at(ops, 1)?),
                "csrsi" => (6, uimm5_at(ops, 1)?),
                _ => (7, uimm5_at(ops, 1)?),
            };
            push_word(bytes, itype(0x73, funct3, 0, rs1, csr));
            return Ok(());
        }
        "rdcycle" | "rdtime" | "rdinstret" | "frcsr" | "frrm" | "frflags" => {
            expect_count(ops, 1)?;
            let rd = gpr_at(ops, 0)?.number();
            let csr = match name {
                "rdcycle" => 0xc00,
                "rdtime" => 0xc01,
                "rdinstret" => 0xc02,
                "frcsr" => 0x003,
                "frrm" => 0x002,
                _ => 0x001,
            };
            push_word(bytes, itype(0x73, 2, rd, 0, csr));
            return Ok(());
        }
        "fscsr" | "fsrm" | "fsflags" => {
            let (rd, rs1) = match ops.len() {
                1 => (0, gpr_at(ops, 0)?.number()),
                2 => (gpr_at(ops, 0)?.number(), gpr_at(ops, 1)?.number()),
                _ => return Err(Error::new(ErrorKind::OperandCount)),
            };
            let csr = match name {
                "fscsr" => 0x003,
                "fsrm" => 0x002,
                _ => 0x001,
            };
            push_word(bytes, itype(0x73, 1, rd, rs1, csr));
            return Ok(());
        }
        _ => {}
    }

    // Table-driven R-type (I/M/Zba/Zbb/Zbc/Zbs/Zicond)
    if let Some(def) = R_OPS.iter().find(|def| def.name == name) {
        expect_count(ops, 3)?;
        let rd = gpr_at(ops, 0)?.number();
        let rs1 = gpr_at(ops, 1)?.number();
        let rs2 = gpr_at(ops, 2)?.number();
        push_word(
            bytes,
            rtype(def.funct7, rs2, rs1, def.funct3, rd, def.opcode),
        );
        return Ok(());
    }

    // Unary GPR ops (Zbb/Zba)
    if let Some(def) = UNARY_GPR_OPS.iter().find(|def| def.name == name) {
        expect_count(ops, 2)?;
        let rd = gpr_at(ops, 0)?.number();
        let rs1 = gpr_at(ops, 1)?.number();
        push_word(bytes, itype(def.opcode, def.funct3, rd, rs1, def.imm12));
        return Ok(());
    }

    // Immediate shift / bitmanip ops
    if let Some(def) = SHIFT_OPS.iter().find(|def| def.name == name) {
        expect_count(ops, 3)?;
        let rd = gpr_at(ops, 0)?.number();
        let rs1 = gpr_at(ops, 1)?.number();
        let val = imm_at(ops, 2)?;
        if val < 0 || val > def.max {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let shamt = u16::try_from(val).unwrap_or(0);
        push_word(
            bytes,
            itype(def.opcode, def.funct3, rd, rs1, def.top | shamt),
        );
        return Ok(());
    }

    // Atomic (A extension with optional .aq/.rl/.aqrl)
    let (amo_base, aq, rl) = split_aqrl(name);
    if let Some(def) = AMO_OPS.iter().find(|def| def.name == amo_base) {
        let (rd, rs2, mem) = if def.lr {
            expect_count(ops, 2)?;
            (gpr_at(ops, 0)?.number(), 0, mem_at(ops, 1)?)
        } else {
            expect_count(ops, 3)?;
            (
                gpr_at(ops, 0)?.number(),
                gpr_at(ops, 1)?.number(),
                mem_at(ops, 2)?,
            )
        };
        if let Some(off) = mem.offset()
            && eval_const(off)? != 0
        {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let funct7 = (def.funct5 << 2) | (u8::from(aq) << 1) | u8::from(rl);
        push_word(
            bytes,
            rtype(funct7, rs2, mem.base().number(), def.funct3, rd, 0x2f),
        );
        return Ok(());
    }

    // Floating-point (F, D, Q)
    if let Some(def) = FP_OPS.iter().find(|def| def.name == name) {
        encode_fp(def, ops, bytes, relocs)?;
        return Ok(());
    }

    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn encode_fence(ops: &[Operand], bytes: &mut Vec<u8>) -> Result<()> {
    let (pred, succ) = if ops.is_empty() {
        (0x0f_u16, 0x0f_u16)
    } else if ops.len() == 2 {
        (fence_arg_at(ops, 0)?, fence_arg_at(ops, 1)?)
    } else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    push_word(bytes, itype(0x0f, 0, 0, 0, (pred << 4) | succ));
    Ok(())
}

fn fence_arg_at(ops: &[Operand], idx: usize) -> Result<u16> {
    match ops.get(idx) {
        Some(Operand::Immediate(Expr::Symbol { name, .. })) => {
            let mut bits = 0_u16;
            for ch in name.to_ascii_lowercase().chars() {
                match ch {
                    'i' => bits |= 0b1000,
                    'o' => bits |= 0b0100,
                    'r' => bits |= 0b0010,
                    'w' => bits |= 0b0001,
                    _ => return Err(Error::new(ErrorKind::InvalidOperand)),
                }
            }
            Ok(bits)
        }
        Some(Operand::Immediate(expr)) => {
            let v = eval_const(expr)?;
            if (0..=15).contains(&v) {
                Ok(u16::try_from(v).unwrap_or(0))
            } else {
                Err(Error::new(ErrorKind::ImmediateOutOfRange))
            }
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_sfence_vma(ops: &[Operand], bytes: &mut Vec<u8>) -> Result<()> {
    let (rs1, rs2) = match ops.len() {
        0 => (0, 0),
        1 => (gpr_at(ops, 0)?.number(), 0),
        2 => (gpr_at(ops, 0)?.number(), gpr_at(ops, 1)?.number()),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    push_word(bytes, rtype(0x09, rs2, rs1, 0, 0, 0x73));
    Ok(())
}

fn encode_fp(
    def: &FpOp,
    ops: &[Operand],
    bytes: &mut Vec<u8>,
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<()> {
    let word = match def.kind {
        FpKind::Load => {
            expect_count(ops, 2)?;
            let fd = reg_at(ops, 0, RegClass::Fpr)?.number();
            let mem = mem_at(ops, 1)?;
            let imm = mem_offset_with_reloc(mem, RelocCtx::Lo12I, relocs)?;
            def.base
                | (u32::from(imm) << 20)
                | (u32::from(mem.base().number()) << 15)
                | (u32::from(fd) << 7)
        }
        FpKind::Store => {
            expect_count(ops, 2)?;
            let fs2 = reg_at(ops, 0, RegClass::Fpr)?.number();
            let mem = mem_at(ops, 1)?;
            let imm = mem_offset_with_reloc(mem, RelocCtx::Lo12S, relocs)?;
            let low = u32::from(imm & 0x1f);
            let high = u32::from((imm >> 5) & 0x7f);
            def.base
                | (high << 25)
                | (u32::from(fs2) << 20)
                | (u32::from(mem.base().number()) << 15)
                | (low << 7)
        }
        FpKind::R4 => {
            let rm = opt_rm(ops, 4)?;
            let fd = reg_at(ops, 0, RegClass::Fpr)?.number();
            let fs1 = reg_at(ops, 1, RegClass::Fpr)?.number();
            let fs2 = reg_at(ops, 2, RegClass::Fpr)?.number();
            let fs3 = reg_at(ops, 3, RegClass::Fpr)?.number();
            def.base
                | (u32::from(fs3) << 27)
                | (u32::from(fs2) << 20)
                | (u32::from(fs1) << 15)
                | (u32::from(rm) << 12)
                | (u32::from(fd) << 7)
        }
        FpKind::BinRm => {
            let rm = opt_rm(ops, 3)?;
            let fd = reg_at(ops, 0, RegClass::Fpr)?.number();
            let fs1 = reg_at(ops, 1, RegClass::Fpr)?.number();
            let fs2 = reg_at(ops, 2, RegClass::Fpr)?.number();
            def.base
                | (u32::from(fs2) << 20)
                | (u32::from(fs1) << 15)
                | (u32::from(rm) << 12)
                | (u32::from(fd) << 7)
        }
        FpKind::Bin | FpKind::Cmp => {
            expect_count(ops, 3)?;
            let d_cls = if matches!(def.kind, FpKind::Cmp) {
                RegClass::Gpr
            } else {
                RegClass::Fpr
            };
            let d = reg_at(ops, 0, d_cls)?.number();
            let fs1 = reg_at(ops, 1, RegClass::Fpr)?.number();
            let fs2 = reg_at(ops, 2, RegClass::Fpr)?.number();
            def.base | (u32::from(fs2) << 20) | (u32::from(fs1) << 15) | (u32::from(d) << 7)
        }
        FpKind::PseudoSgnj => {
            expect_count(ops, 2)?;
            let fd = reg_at(ops, 0, RegClass::Fpr)?.number();
            let fs = reg_at(ops, 1, RegClass::Fpr)?.number();
            def.base | (u32::from(fs) << 20) | (u32::from(fs) << 15) | (u32::from(fd) << 7)
        }
        FpKind::UnaryFfRm | FpKind::UnaryGfRm | FpKind::UnaryFgRm => {
            let rm = opt_rm(ops, 2)?;
            let (d_cls, s_cls) = match def.kind {
                FpKind::UnaryFfRm => (RegClass::Fpr, RegClass::Fpr),
                FpKind::UnaryGfRm => (RegClass::Gpr, RegClass::Fpr),
                _ => (RegClass::Fpr, RegClass::Gpr),
            };
            let d = reg_at(ops, 0, d_cls)?.number();
            let s = reg_at(ops, 1, s_cls)?.number();
            def.base | (u32::from(s) << 15) | (u32::from(rm) << 12) | (u32::from(d) << 7)
        }
        FpKind::UnaryGf | FpKind::UnaryFg => {
            expect_count(ops, 2)?;
            let (d_cls, s_cls) = if matches!(def.kind, FpKind::UnaryGf) {
                (RegClass::Gpr, RegClass::Fpr)
            } else {
                (RegClass::Fpr, RegClass::Gpr)
            };
            let d = reg_at(ops, 0, d_cls)?.number();
            let s = reg_at(ops, 1, s_cls)?.number();
            def.base | (u32::from(s) << 15) | (u32::from(d) << 7)
        }
    };
    push_word(bytes, word);
    Ok(())
}

fn opt_rm(ops: &[Operand], base_len: usize) -> Result<u8> {
    if ops.len() == base_len {
        return Ok(7); // dyn
    }
    if ops.len() != base_len + 1 {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    match ops.get(base_len) {
        Some(Operand::Immediate(Expr::Symbol { name, .. })) => {
            match name.to_ascii_lowercase().as_str() {
                "rne" => Ok(0),
                "rtz" => Ok(1),
                "rdn" => Ok(2),
                "rup" => Ok(3),
                "rmm" => Ok(4),
                "dyn" => Ok(7),
                _ => Err(Error::new(ErrorKind::InvalidOperand)),
            }
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn split_aqrl(name: &str) -> (&str, bool, bool) {
    if let Some(base) = name.strip_suffix(".aqrl") {
        (base, true, true)
    } else if let Some(base) = name.strip_suffix(".aq") {
        (base, true, false)
    } else if let Some(base) = name.strip_suffix(".rl") {
        (base, false, true)
    } else {
        (name, false, false)
    }
}

fn csr_at(ops: &[Operand], idx: usize) -> Result<u16> {
    match ops.get(idx) {
        Some(Operand::Immediate(Expr::Symbol { name, .. })) => {
            lookup_csr(name).ok_or(Error::new(ErrorKind::InvalidOperand))
        }
        Some(Operand::Immediate(expr)) => {
            let v = eval_const(expr)?;
            if (0..=0x0fff).contains(&v) {
                Ok(u16::try_from(v).unwrap_or(0))
            } else {
                Err(Error::new(ErrorKind::ImmediateOutOfRange))
            }
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn uimm5_at(ops: &[Operand], idx: usize) -> Result<u8> {
    let v = imm_at(ops, idx)?;
    if (0..=31).contains(&v) {
        Ok(u8::try_from(v).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[derive(Clone, Copy)]
enum RelocCtx {
    LuiHi20,
    AuipcHi20,
    Lo12I,
    Lo12S,
    TprelAdd,
}

fn resolve_modifier_kind(modifier: &str, ctx: RelocCtx) -> Option<ElfRelocKind> {
    match (ctx, modifier) {
        (RelocCtx::LuiHi20, "hi") => Some(ElfRelocKind::Hi20),
        (RelocCtx::LuiHi20, "tprel_hi") => Some(ElfRelocKind::TprelHi20),
        (RelocCtx::AuipcHi20, "pcrel_hi") => Some(ElfRelocKind::PcrelHi20),
        (RelocCtx::AuipcHi20, "got_pcrel_hi") => Some(ElfRelocKind::GotHi20),
        (RelocCtx::Lo12I, "lo") => Some(ElfRelocKind::Lo12I),
        (RelocCtx::Lo12I, "pcrel_lo") => Some(ElfRelocKind::PcrelLo12I),
        (RelocCtx::Lo12I, "tprel_lo") => Some(ElfRelocKind::TprelLo12I),
        (RelocCtx::Lo12S, "lo") => Some(ElfRelocKind::Lo12S),
        (RelocCtx::Lo12S, "pcrel_lo") => Some(ElfRelocKind::PcrelLo12S),
        (RelocCtx::Lo12S, "tprel_lo") => Some(ElfRelocKind::TprelLo12S),
        (RelocCtx::TprelAdd, "tprel_add") => Some(ElfRelocKind::TprelAdd),
        _ => None,
    }
}

fn extract_modifier_reloc(
    expr: &Expr,
    ctx: RelocCtx,
) -> Result<Option<(ElfRelocKind, String, i64)>> {
    let Expr::Reloc { modifier, expr, .. } = expr else {
        return Ok(None);
    };
    let kind =
        resolve_modifier_kind(modifier, ctx).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (symbol, addend) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(Some((kind, symbol, addend)))
}

fn try_modifier_reloc_at(
    ops: &[Operand],
    idx: usize,
    ctx: RelocCtx,
) -> Result<Option<(ElfRelocKind, String, i64)>> {
    match ops.get(idx) {
        Some(Operand::Immediate(expr)) => extract_modifier_reloc(expr, ctx),
        _ => Ok(None),
    }
}

fn modifier_reloc_at(
    ops: &[Operand],
    idx: usize,
    ctx: RelocCtx,
) -> Result<(ElfRelocKind, String, i64)> {
    try_modifier_reloc_at(ops, idx, ctx)?.ok_or(Error::new(ErrorKind::UnsupportedForm))
}

fn absolute_low(kind: ElfRelocKind, addend: i64) -> u16 {
    if matches!(kind, ElfRelocKind::Lo12I | ElfRelocKind::Lo12S) {
        lower_12(addend)
    } else {
        0
    }
}

fn mem_offset_with_reloc(mem: &Mem, ctx: RelocCtx, relocs: &mut Vec<ElfRelocReq>) -> Result<u16> {
    match mem.offset() {
        Some(expr) => {
            if let Some((kind, symbol, addend)) = extract_modifier_reloc(expr, ctx)? {
                relocs.push(ElfRelocReq {
                    offset: 0,
                    kind,
                    symbol,
                    addend,
                });
                Ok(absolute_low(kind, addend))
            } else {
                imm12(eval_const(expr)?)
            }
        }
        None => Ok(0),
    }
}

pub(crate) fn branch_sym_or_imm(
    ops: &[Operand],
    index: usize,
    reloc_kind: ElfRelocKind,
    relocs: &mut Vec<ElfRelocReq>,
    range: fn(i128) -> Result<u32>,
) -> Result<u32> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => {
            if let Some((symbol, addend)) = symbol_ref(expr) {
                relocs.push(ElfRelocReq {
                    offset: 0,
                    kind: reloc_kind,
                    symbol,
                    addend,
                });
                return Ok(0);
            }
            range(eval_target_const(expr)?)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn symbol_ref(expr: &Expr) -> Option<(String, i64)> {
    match expr {
        Expr::Symbol { name, .. } => Some((name.clone(), 0)),
        Expr::Reloc { expr, .. } => symbol_ref(expr),
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, 1).or_else(|| symbol_plus_const(rhs, lhs, 1)),
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, -1),
        _ => None,
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &no_symbols)?;
    let narrowed = i64::try_from(value).ok()?;
    Some((name, base.wrapping_add(sign.wrapping_mul(narrowed))))
}

fn encode_li(ops: &[Operand], bytes: &mut Vec<u8>, rv32: bool, rvc: bool) -> Result<()> {
    expect_count(ops, 2)?;
    let rd = gpr_at(ops, 0)?;
    let value = li_value(imm_at(ops, 1)?)?;
    if rv32 && (0xffff_f800..=0xffff_ffff).contains(&value) {
        push_word(bytes, itype(0x13, 0, rd.number(), 0, lower_12(value)));
        return Ok(());
    }
    emit_li(rd, value, bytes, false, rv32, rvc);
    Ok(())
}

fn emit_li(reg: Register, value: i64, bytes: &mut Vec<u8>, word_leaf: bool, rv32: bool, rvc: bool) {
    let rd = reg.number();
    let emit = |bytes: &mut Vec<u8>, name, imm: i64, word| {
        if !rvc || !compressed::emit_immediate(name, reg, i128::from(imm), bytes) {
            push_word(bytes, word);
        }
    };
    if rv32 || is_int(value, 32) {
        let hi20 = value.wrapping_add(0x800) >> 12;
        let lo12 = sign_extend(value, 12);
        if hi20 != 0 {
            emit(bytes, "c.lui", hi20, utype(0x37, rd, lower_20(hi20)));
        }
        if lo12 != 0 || hi20 == 0 {
            let word = !rv32 && (hi20 != 0 || word_leaf);
            let opcode = if word { 0x1b } else { 0x13 };
            let rs1 = if hi20 == 0 { 0 } else { rd };
            let instruction = itype(opcode, 0, rd, rs1, lower_12(lo12));
            if word && hi20 == 0 {
                push_word(bytes, instruction);
            } else {
                let name = if hi20 == 0 {
                    "c.li"
                } else if word {
                    "c.addiw"
                } else {
                    "c.addi"
                };
                emit(bytes, name, lo12, instruction);
            }
        }
    } else {
        let lo12 = sign_extend(value, 12);
        let hi52 = value.wrapping_add(0x800) >> 12;
        let shift = li_shift(hi52);
        let reduced = sign_extend(
            hi52 >> shift.saturating_sub(12),
            64_u32.saturating_sub(shift),
        );
        emit_li(reg, reduced, bytes, true, rv32, rvc);
        emit(
            bytes,
            "c.slli",
            i64::from(shift),
            itype(0x13, 0b001, rd, rd, lower_12(i64::from(shift))),
        );
        if lo12 != 0 {
            emit(
                bytes,
                "c.addi",
                lo12,
                itype(0x13, 0, rd, rd, lower_12(lo12)),
            );
        }
    }
}

fn li_shift(hi52: i64) -> u32 {
    12 + u64::from_le_bytes(hi52.to_le_bytes()).trailing_zeros()
}

fn li_value(value: i128) -> Result<i64> {
    if let Ok(signed) = i64::try_from(value) {
        Ok(signed)
    } else if (0..=i128::from(u64::MAX)).contains(&value) {
        let unsigned = u64::try_from(value).unwrap_or(0);
        Ok(i64::from_le_bytes(unsigned.to_le_bytes()))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn is_int(value: i64, bits: u32) -> bool {
    sign_extend(value, bits) == value
}

fn sign_extend(value: i64, bits: u32) -> i64 {
    if bits == 64 {
        value
    } else {
        let shift = 64_u32.saturating_sub(bits);
        (value << shift) >> shift
    }
}

fn expect_count(ops: &[Operand], count: usize) -> Result<()> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

pub(crate) fn gpr_at(ops: &[Operand], index: usize) -> Result<Register> {
    reg_at(ops, index, RegClass::Gpr)
}

pub(crate) fn reg_at(ops: &[Operand], index: usize, class: RegClass) -> Result<Register> {
    match ops.get(index) {
        Some(Operand::Register(register)) if register.class() == class => Ok(*register),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn imm_at(ops: &[Operand], index: usize) -> Result<i128> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => eval_const(expr),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn mem_at(ops: &[Operand], index: usize) -> Result<&Mem> {
    match ops.get(index) {
        Some(Operand::Memory(mem)) => Ok(mem),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn no_symbols(_: &str) -> Option<i128> {
    None
}

fn eval_const(expr: &Expr) -> Result<i128> {
    match eval(expr, &no_symbols) {
        Some(value) => Ok(value),
        None => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn eval_target_const(expr: &Expr) -> Result<i128> {
    if contains_dot(expr) {
        return eval_dot_relative(expr, &no_symbols)
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm));
    }
    eval_const(expr)
}

fn imm12(value: i128) -> Result<u16> {
    if (-2048..=2047).contains(&value) {
        Ok(u16::try_from(value & 0x0fff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm20_upper(value: i128) -> Result<u32> {
    if (0..=0x000f_ffff).contains(&value) {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn branch_target_short(value: i128) -> Result<u32> {
    if (-4096..=4094).contains(&value) && value % 2 == 0 {
        Ok(u32::try_from(value & 0x1fff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn branch_target(value: i128) -> Result<u32> {
    if (-1_048_576..=1_048_574).contains(&value) && value % 2 == 0 {
        Ok(u32::try_from(value & 0x001f_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn lower_12(value: i64) -> u16 {
    u16::try_from(i128::from(value) & 0x0fff).unwrap_or(0)
}

fn lower_20(value: i64) -> u32 {
    u32::try_from(i128::from(value) & 0x000f_ffff).unwrap_or(0)
}

fn rtype(funct7: u8, rs2: u8, rs1: u8, funct3: u8, rd: u8, opcode: u8) -> u32 {
    (u32::from(funct7) << 25)
        | (u32::from(rs2) << 20)
        | (u32::from(rs1) << 15)
        | (u32::from(funct3) << 12)
        | (u32::from(rd) << 7)
        | u32::from(opcode)
}

fn itype(opcode: u8, funct3: u8, rd: u8, rs1: u8, imm: u16) -> u32 {
    (u32::from(imm) << 20)
        | (u32::from(rs1) << 15)
        | (u32::from(funct3) << 12)
        | (u32::from(rd) << 7)
        | u32::from(opcode)
}

fn stype(funct3: u8, rs1: u8, rs2: u8, imm: u16) -> u32 {
    let low = imm & 0x1f;
    let high = (imm >> 5) & 0x7f;
    (u32::from(high) << 25)
        | (u32::from(rs2) << 20)
        | (u32::from(rs1) << 15)
        | (u32::from(funct3) << 12)
        | (u32::from(low) << 7)
        | 0x23
}

fn utype(opcode: u8, rd: u8, imm: u32) -> u32 {
    (imm << 12) | (u32::from(rd) << 7) | u32::from(opcode)
}

fn btype(funct3: u8, rs1: u8, rs2: u8, imm: u32) -> u32 {
    let bit_12 = (imm >> 12) & 0x1;
    let bit_11 = (imm >> 11) & 0x1;
    let bits_10_5 = (imm >> 5) & 0x3f;
    let bits_4_1 = (imm >> 1) & 0x0f;
    (bit_12 << 31)
        | (bits_10_5 << 25)
        | (u32::from(rs2) << 20)
        | (u32::from(rs1) << 15)
        | (u32::from(funct3) << 12)
        | (bits_4_1 << 8)
        | (bit_11 << 7)
        | 0x63
}

fn jtype(rd: u8, imm: u32) -> u32 {
    let bit_20 = (imm >> 20) & 0x1;
    let bits_19_12 = (imm >> 12) & 0xff;
    let bit_11 = (imm >> 11) & 0x1;
    let bits_10_1 = (imm >> 1) & 0x03ff;
    (bit_20 << 31)
        | (bits_10_1 << 21)
        | (bit_11 << 20)
        | (bits_19_12 << 12)
        | (u32::from(rd) << 7)
        | 0x6f
}

fn push_word(bytes: &mut Vec<u8>, word: u32) {
    bytes.extend_from_slice(&word.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::{branch_target, encode, encode_full, encode_with_relocs, imm12, li_shift};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::{ElfRelocKind, RelocKind};

    const FIXTURES: &str = include_str!("../../../../fixtures/gas/riscv/insn/core.txt");

    #[test]
    fn compressed_transfers_check_forms_before_modifying_bytes() {
        use super::{BranchForm, patch_compressed_branch, promote_branch};
        for (name, operands, form) in [
            ("nop", "", BranchForm::Far),
            ("beqz", "a0,0", BranchForm::Wide),
            ("c.nop", "", BranchForm::Wide),
            ("c.j", "0", BranchForm::Far),
            ("c.jal", "0", BranchForm::Original),
        ] {
            let mut bytes = encode(name, operands).unwrap();
            let original = bytes.clone();
            assert!(promote_branch(&mut bytes, form).is_err());
            assert_eq!(bytes, original);
            if matches!(name, "c.j" | "c.jal") {
                patch_compressed_branch(&mut bytes, 4).unwrap();
                assert_eq!(bytes, encode(name, "4").unwrap());
            } else {
                assert!(patch_compressed_branch(&mut bytes, 4).is_err());
                assert_eq!(bytes, original);
            }
        }
        for (name, operands, delta) in [("c.jal", "0", 2048), ("c.bnez", "s0,0", -258)] {
            let mut bytes = encode(name, operands).unwrap();
            assert!(patch_compressed_branch(&mut bytes, delta).is_err());
        }
    }

    #[test]
    fn compression_keeps_ineligible_and_unresolved_operands_wide() {
        for (mnemonic, operands) in [
            ("sext.w", "a1,a0"),
            ("beq", "a1,a2,target"),
            ("addi", "a1,a1,%lo(target)"),
            ("lui", "a1,%hi(target)"),
        ] {
            let original = encode_full(mnemonic, operands).unwrap();
            let selected = super::encode_for_target(mnemonic, operands, false, true).unwrap();
            assert_eq!(original, selected);
        }
        let mut bytes = vec![0; 4];
        let operands = crate::parse_operands("a0,a0,target").unwrap();
        super::compressed::shorten("addi", &operands, false, &mut bytes);
        assert_eq!(bytes, [0; 4]);
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = 0;
        while index + 2 <= hex.len() {
            let pair = hex.get(index..index + 2).unwrap_or("");
            out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
            index += 2;
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut text = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    #[test]
    fn byte_identical_against_core_fixtures() {
        let mut count = 0;
        for line in FIXTURES.lines() {
            let line = line.trim();
            let Some((expected_hex, instruction)) = line.split_once('\t') else {
                continue;
            };
            let expected = decode_hex(expected_hex);
            let (mnemonic, operands) = match instruction.split_once(' ') {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (instruction, ""),
            };
            let actual = encode(mnemonic, operands).unwrap();
            assert_eq!(hex(&actual), hex(&expected), "mismatch for {instruction:?}");
            count += 1;
        }
        assert!(count > 70, "expected >70 fixture entries, got {count}");
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive RV64GCBV encoding verification table"
    )]
    fn full_rv64gcbv_and_pseudos_encode_cleanly() {
        // RV64I, M, A, F, D, Q, B, Zicsr, Zifencei, Zicond, System, C, V, Pseudos
        let cases: &[(&str, &str, &str)] = &[
            ("ecall", "", "73000000"),
            ("ebreak", "", "73001000"),
            ("fence", "", "0f00f00f"),
            ("fence", "iorw, rw", "0f00300f"),
            ("fence", "15, 3", "0f00300f"),
            ("fence.tso", "", "0f003083"),
            ("fence.i", "", "0f100000"),
            ("pause", "", "0f000001"),
            ("sret", "", "73002010"),
            ("mret", "", "73002030"),
            ("wfi", "", "73005010"),
            ("dret", "", "7300207b"),
            ("sfence.vma", "", "73000012"),
            ("sfence.vma", "a0", "73000512"),
            ("sfence.vma", "a0, a1", "7300b512"),
            ("addw", "a0, a1, a2", "3b85c500"),
            ("addiw", "a0, a1, -1", "1b85f5ff"),
            ("slliw", "a0, a1, 5", "1b955500"),
            ("srliw", "a0, a1, 5", "1bd55500"),
            ("sraiw", "a0, a1, 5", "1bd55540"),
            ("mul", "a0, a1, a2", "3385c502"),
            ("divw", "a0, a1, a2", "3bc5c502"),
            ("remuw", "a0, a1, a2", "3bf5c502"),
            ("lr.w", "a0, (a1)", "2fa50510"),
            ("lr.w.aq", "a0, 0(a1)", "2fa50514"),
            ("sc.d.rl", "a0, a2, (a1)", "2fb5c51a"),
            ("amoadd.w.aqrl", "a0, a2, (a1)", "2fa5c506"),
            ("amoswap.d.aq", "a0, a2, (a1)", "2fb5c50c"),
            ("flw", "fa0, 8(sp)", "07258100"),
            ("fsw", "fa0, 8(sp)", "2724a100"),
            ("fld", "fa0, 16(sp)", "07350101"),
            ("fsd", "fa0, 16(sp)", "2738a100"),
            ("flq", "fa0, 0(sp)", "07450100"),
            ("fsq", "fa0, 0(sp)", "2740a100"),
            ("fadd.s", "fa0, fa1, fa2", "53f5c500"),
            ("fadd.s", "fa0, fa1, fa2, rne", "5385c500"),
            ("fsub.d", "fa0, fa1, fa2, rtz", "5395c50a"),
            ("fmul.q", "fa0, fa1, fa2, rdn", "53a5c516"),
            ("fdiv.d", "fa0, fa1, fa2, rup", "53b5c51a"),
            ("fsqrt.s", "fa0, fa1, rmm", "53c50558"),
            ("fsqrt.d", "fa0, fa1, dyn", "53f5055a"),
            ("fmadd.s", "fa0, fa1, fa2, fa3", "43f5c568"),
            ("fsgnj.s", "fa0, fa1, fa2", "5385c520"),
            ("fmin.d", "fa0, fa1, fa2", "5385c52a"),
            ("feq.s", "a0, fa1, fa2", "53a5c5a0"),
            ("flt.d", "a0, fa1, fa2", "5395c5a2"),
            ("fcvt.w.s", "a0, fa1, rtz", "539505c0"),
            ("fcvt.d.l", "fa0, a1", "53f525d2"),
            ("fmv.x.w", "a0, fa1", "538505e0"),
            ("fmv.w.x", "fa0, a1", "538505f0"),
            ("fmv.s", "fa0, fa1", "5385b520"),
            ("fabs.s", "fa0, fa1", "53a5b520"),
            ("fneg.s", "fa0, fa1", "5395b520"),
            ("fmv.d", "fa0, fa1", "5385b522"),
            ("fabs.d", "fa0, fa1", "53a5b522"),
            ("fneg.d", "fa0, fa1", "5395b522"),
            // Bitmanip (Zba, Zbb, Zbc, Zbs)
            ("sh1add", "a0, a1, a2", "33a5c520"),
            ("sh2add.uw", "a0, a1, a2", "3bc5c520"),
            ("slli.uw", "a0, a1, 4", "1b954508"),
            ("andn", "a0, a1, a2", "33f5c540"),
            ("clz", "a0, a1", "13950560"),
            ("ctzw", "a0, a1", "1b951560"),
            ("cpop", "a0, a1", "13952560"),
            ("max", "a0, a1, a2", "33e5c50a"),
            ("sext.b", "a0, a1", "13954560"),
            ("sext.h", "a0, a1", "13955560"),
            ("zext.h", "a0, a1", "3bc50508"),
            ("zext.w", "a0, a1", "3b850508"),
            ("orc.b", "a0, a1", "13d57528"),
            ("rev8", "a0, a1", "13d5856b"),
            ("rori", "a0, a1, 7", "13d57560"),
            ("roriw", "a0, a1, 7", "1bd57560"),
            ("clmul", "a0, a1, a2", "3395c50a"),
            ("bclr", "a0, a1, a2", "3395c548"),
            ("bseti", "a0, a1, 9", "13959528"),
            // Zicond
            ("czero.eqz", "a0, a1, a2", "33d5c50e"),
            ("czero.nez", "a0, a1, a2", "33f5c50e"),
            // Zicsr & CSR pseudos
            ("csrrw", "a0, mstatus, a1", "73950530"),
            ("csrrs", "a0, satp, a1", "73a50518"),
            ("csrrc", "a0, 0x305, a1", "73b55530"),
            ("csrrwi", "a0, fcsr, 3", "73d53100"),
            ("csrrsi", "a0, fflags, 1", "73e51000"),
            ("csrrci", "a0, frm, 7", "73f52300"),
            ("csrr", "a0, cycle", "732500c0"),
            ("csrw", "sepc, a0", "73101514"),
            ("csrs", "sstatus, a0", "73200510"),
            ("csrc", "sstatus, a0", "73300510"),
            ("csrwi", "fflags, 0", "73501000"),
            ("csrsi", "fflags, 1", "73e01000"),
            ("csrci", "fflags, 1", "73f01000"),
            ("rdcycle", "a0", "732500c0"),
            ("rdtime", "a0", "732510c0"),
            ("rdinstret", "a0", "732520c0"),
            ("frcsr", "a0", "73253000"),
            ("frrm", "a0", "73252000"),
            ("frflags", "a0", "73251000"),
            ("fscsr", "a0", "73103500"),
            ("fscsr", "a0, a1", "73953500"),
            ("fsrm", "a0", "73102500"),
            ("fsflags", "a0, a1", "73951500"),
            // Standard pseudos
            ("not", "a0, a1", "13c5f5ff"),
            ("neg", "a0, a1", "3305b040"),
            ("negw", "a0, a1", "3b05b040"),
            ("sext.w", "a0, a1", "1b850500"),
            ("zext.b", "a0, a1", "13f5f50f"),
            ("seqz", "a0, a1", "13b51500"),
            ("snez", "a0, a1", "3335b000"),
            ("sltz", "a0, a1", "33a50500"),
            ("sgtz", "a0, a1", "3325b000"),
            ("beqz", "a0, 8", "63040500"),
            ("bnez", "a0, 8", "63140500"),
            ("blez", "a0, 8", "6354a000"),
            ("bgez", "a0, 8", "63540500"),
            ("bltz", "a0, 8", "63440500"),
            ("bgtz", "a0, 8", "6344a000"),
            ("bgt", "a0, a1, 8", "63c4a500"),
            ("ble", "a0, a1, 8", "63d4a500"),
            ("bgtu", "a0, a1, 8", "63e4a500"),
            ("bleu", "a0, a1, 8", "63f4a500"),
            ("blt", "a0, a1, 8", "6344b500"),
            ("bge", "a0, a1, 8", "6354b500"),
            ("bltu", "a0, a1, 8", "6364b500"),
            ("bgeu", "a0, a1, 8", "6374b500"),
            ("j", "8", "6f008000"),
            ("jr", "ra", "67800000"),
            ("jalr", "ra", "e7800000"),
            ("jalr", "0(ra)", "e7800000"),
            ("jalr", "a0, ra", "67850000"),
            ("jalr", "a0, a1, 4", "67854500"),
            ("tail", "target", "1703000067000300"),
            ("call", "t0, target", "17030000e7020300"),
            // Compressed C + Zcb
            ("c.unimp", "", "0000"),
            ("c.nop", "", "0100"),
            ("c.ebreak", "", "0290"),
            ("c.addi4spn", "a0, sp, 16", "0808"),
            ("c.addi16sp", "sp, -32", "3d71"),
            ("c.lui", "a0, 5", "1565"),
            ("c.lui", "a0, 0xfffff", "7d75"),
            ("c.lui", "a0, -1", "7d75"),
            ("c.lw", "a0, 4(a1)", "c841"),
            ("c.lw", "a0, (a1)", "8841"),
            ("c.sw", "a0, 4(a1)", "c8c1"),
            ("c.ld", "a0, 8(a1)", "8865"),
            ("c.sd", "a0, 8(a1)", "88e5"),
            ("c.fld", "fa0, 8(a1)", "8825"),
            ("c.fsd", "fa0, 8(a1)", "88a5"),
            ("c.addi", "a0, 1", "0505"),
            ("c.addiw", "a0, 0", "0125"),
            ("c.li", "a0, -1", "7d55"),
            ("c.srli", "a0, 2", "0981"),
            ("c.srai", "a0, 2", "0985"),
            ("c.andi", "a0, 7", "1d89"),
            ("c.slli", "a0, 3", "0e05"),
            ("c.sub", "a0, a1", "0d8d"),
            ("c.xor", "a0, a1", "2d8d"),
            ("c.or", "a0, a1", "4d8d"),
            ("c.and", "a0, a1", "6d8d"),
            ("c.subw", "a0, a1", "0d9d"),
            ("c.addw", "a0, a1", "2d9d"),
            ("c.mul", "a0, a1", "4d9d"),
            ("c.j", "4", "11a0"),
            ("c.beqz", "a0, 4", "11c1"),
            ("c.bnez", "a0, 4", "11e1"),
            ("c.lwsp", "a0, 8(sp)", "2245"),
            ("c.ldsp", "a0, 16(sp)", "4265"),
            ("c.fldsp", "fa0, 16(sp)", "4225"),
            ("c.swsp", "a1, 8(sp)", "2ec4"),
            ("c.sdsp", "a1, 16(sp)", "2ee8"),
            ("c.fsdsp", "fa1, 16(sp)", "2ea8"),
            ("c.jr", "ra", "8280"),
            ("c.jalr", "a0", "0295"),
            ("c.mv", "a0, a1", "2e85"),
            ("c.add", "a0, a1", "2e95"),
            ("c.lbu", "s0, 1(s0)", "4080"),
            ("c.lhu", "s0, 2(s0)", "2084"),
            ("c.lh", "s0, 2(s0)", "6084"),
            ("c.sb", "s0, 2(s0)", "2088"),
            ("c.sh", "s0, 2(s0)", "208c"),
            ("c.zext.b", "a0", "619d"),
            ("c.sext.b", "a0", "659d"),
            ("c.zext.h", "a0", "699d"),
            ("c.sext.h", "a0", "6d9d"),
            ("c.zext.w", "a0", "719d"),
            ("c.not", "a0", "759d"),
            // Vector V
            ("vsetvli", "t0, a0, e32, m2, ta, ma", "d772150d"),
            ("vsetvli", "t0, a0, e8, m1, tu, mu", "d7720500"),
            ("vsetvli", "t0, a0, e64, m4", "d772a501"),
            ("vsetvli", "t0, a0, e32, m8", "d7723501"),
            ("vsetvli", "t0, a0, e32, mf8", "d7725501"),
            ("vsetvli", "t0, a0, e32, mf4", "d7726501"),
            ("vsetivli", "t0, 8, e16, mf2, tu, mu", "d772f4c0"),
            ("vsetvl", "t0, a0, a1", "d772b580"),
            ("vadd.vv", "v1, v2, v3, v0.t", "d7802100"),
            ("vadd.vv", "v1, v2, v3", "d7802102"),
            ("vadd.vx", "v1, v2, a0", "d7402502"),
            ("vadd.vi", "v1, v2, -1", "d7b02f02"),
            ("vsll.vi", "v1, v2, 3", "d7b02196"),
            ("vfadd.vf", "v1, v2, fa0", "d7502502"),
            ("vfsqrt.v", "v1, v2", "d710204e"),
            ("vcpop.m", "a0, v2", "57252842"),
            ("vmv.v.v", "v1, v2", "d700015e"),
            ("vmv.v.x", "v1, a0", "d740055e"),
            ("vmv.v.i", "v1, 5", "d7b0025e"),
            ("vfmv.v.f", "v1, fa0", "d750055e"),
            ("vmv.x.s", "a0, v2", "57252042"),
            ("vfmv.f.s", "fa0, v2", "57152042"),
            ("vid.v", "v1", "d7a00852"),
            ("vle32.v", "v1, (a0), v0.t", "87600500"),
            ("vle32.v", "v1, 0(a0)", "87600502"),
            ("vse32.v", "v1, (a0)", "a7600502"),
            ("vlse32.v", "v1, (a0), a1", "8760b50a"),
            ("vsse32.v", "v1, (a0), a1", "a760b50a"),
            ("vluxei32.v", "v1, (a0), v2", "87602506"),
            ("vsuxei32.v", "v1, (a0), v2", "a7602506"),
            ("vlm.v", "v1, (a0)", "8700b502"),
            ("vsm.v", "v1, (a0)", "a700b502"),
        ];
        for &(mn, ops, expected) in cases {
            let actual = encode(mn, ops);
            assert!(actual.is_ok(), "{mn} {ops}: {actual:?}");
            assert_eq!(hex(&actual.unwrap_or_default()), expected, "{mn} {ops}");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "relocation modifier test covers all RISC-V psABI ELF relocation kinds"
    )]
    fn relocation_modifiers_and_symbolic_targets_report_exact_relocs() {
        let cases: &[(&str, &str, &str, ElfRelocKind)] = &[
            ("lui", "a0, %hi(foo)", "37050000", ElfRelocKind::Hi20),
            ("addi", "a0, a0, %lo(foo)", "13050500", ElfRelocKind::Lo12I),
            ("lw", "a0, %lo(foo)(a1)", "03a50500", ElfRelocKind::Lo12I),
            ("sw", "a0, %lo(foo)(a1)", "23a0a500", ElfRelocKind::Lo12S),
            ("flw", "fa0, %lo(foo)(a1)", "07a50500", ElfRelocKind::Lo12I),
            ("fsw", "fa0, %lo(foo)(a1)", "27a0a500", ElfRelocKind::Lo12S),
            (
                "auipc",
                "a0, %pcrel_hi(foo)",
                "17050000",
                ElfRelocKind::PcrelHi20,
            ),
            (
                "addi",
                "a0, a0, %pcrel_lo(foo)",
                "13050500",
                ElfRelocKind::PcrelLo12I,
            ),
            (
                "sw",
                "a0, %pcrel_lo(foo)(a1)",
                "23a0a500",
                ElfRelocKind::PcrelLo12S,
            ),
            (
                "auipc",
                "a0, %got_pcrel_hi(foo)",
                "17050000",
                ElfRelocKind::GotHi20,
            ),
            (
                "lui",
                "a0, %tprel_hi(foo)",
                "37050000",
                ElfRelocKind::TprelHi20,
            ),
            (
                "add",
                "a0, a0, tp, %tprel_add(foo)",
                "33054500",
                ElfRelocKind::TprelAdd,
            ),
            (
                "addi",
                "a0, a0, %tprel_lo(foo)",
                "13050500",
                ElfRelocKind::TprelLo12I,
            ),
            (
                "sw",
                "a0, %tprel_lo(foo)(tp)",
                "2320a200",
                ElfRelocKind::TprelLo12S,
            ),
            ("jalr", "a0, a1, %lo(foo)", "67850500", ElfRelocKind::Lo12I),
            ("c.j", "target", "01a0", ElfRelocKind::RvcJump),
            ("c.beqz", "a0, target", "01c1", ElfRelocKind::RvcBranch),
        ];
        for &(mn, ops, expected_hex, expected_kind) in cases {
            let result = encode_full(mn, ops);
            assert!(result.is_ok(), "{mn} {ops}: {result:?}");
            let full = result.unwrap();
            assert_eq!(hex(&full.bytes), expected_hex, "{mn} {ops}");
            assert_eq!(full.relocations.len(), 1, "{mn} {ops}");
            assert_eq!(
                full.relocations.first().unwrap().kind,
                expected_kind,
                "{mn} {ops}"
            );
        }

        let la = encode_full("la", "a0, foo").unwrap();
        assert_eq!(hex(&la.bytes), "1705000013050500");
        assert_eq!(la.relocations.len(), 2);
        assert_eq!(
            la.relocations.first().unwrap().kind,
            ElfRelocKind::PcrelHi20
        );
        assert_eq!(
            la.relocations.get(1).unwrap().kind,
            ElfRelocKind::PcrelLo12I
        );
        assert_eq!(encode_full("lla", "a0, foo").unwrap(), la);

        // Legacy encode_with_relocs preserves core relocs
        let jal = encode_with_relocs("jal", "target+4").unwrap();
        assert_eq!(hex(&jal.bytes), "ef000000");
        assert_eq!(jal.relocations.first().unwrap().kind, RelocKind::Jal);
        assert_eq!(jal.relocations.first().unwrap().addend, 4);
        assert_eq!(
            encode_with_relocs("jal", ".+8").unwrap().relocations.len(),
            0
        );
        assert_eq!(
            encode_with_relocs("jal", "target@plt")
                .unwrap()
                .relocations
                .first()
                .unwrap()
                .symbol,
            "target"
        );
        let branch = encode_with_relocs("beq", "a0,a1,target-8").unwrap();
        assert_eq!(branch.relocations.first().unwrap().kind, RelocKind::Branch);
        assert_eq!(branch.relocations.first().unwrap().addend, -8);
        let call = encode_with_relocs("call", "target").unwrap();
        assert_eq!(hex(&call.bytes), "97000000e7800000");
        assert_eq!(call.relocations.first().unwrap().kind, RelocKind::Call);
        assert_eq!(
            encode_with_relocs("lui", "a0, %hi(foo)")
                .unwrap()
                .relocations
                .len(),
            0
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "boundary test covers scalar, compressed, and vector error paths"
    )]
    fn error_and_boundary_paths_are_covered() {
        // Unknown mnemonics across scalar, C, V
        assert_eq!(err("frobnicate", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("c.bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("vbogus.vv", ""), ErrorKind::UnknownMnemonic);

        // Operand counts & shapes
        assert_eq!(err("nop", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("ret", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("add", "a0,a1"), ErrorKind::OperandCount);
        assert_eq!(err("addi", "a0,a1"), ErrorKind::OperandCount);
        assert_eq!(err("lui", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("lw", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("sw", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("jal", "a0,a1,0"), ErrorKind::OperandCount);
        assert_eq!(err("jalr", ""), ErrorKind::OperandCount);
        assert_eq!(err("beq", "a0,a1"), ErrorKind::OperandCount);
        assert_eq!(err("call", ""), ErrorKind::OperandCount);
        assert_eq!(err("fence", "rw"), ErrorKind::OperandCount);
        assert_eq!(err("sfence.vma", "a0, a1, a2"), ErrorKind::OperandCount);
        assert_eq!(err("fscsr", ""), ErrorKind::OperandCount);
        assert_eq!(err("fadd.s", "fa0, fa1"), ErrorKind::OperandCount);
        assert_eq!(err("add", "a0,a1,1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addi", "a0,a1,a2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lw", "a0,a1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sw", "1,0(sp)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jal", "a0,a1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jalr", "1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jalr", "a0, 1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("beq", "a0,1,0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("call", "ra"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mv", "a0,1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("la", "a0, 5"), ErrorKind::UnsupportedForm);
        assert_eq!(err("la", "a0, a1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("fence", "a0, rw"), ErrorKind::UnsupportedForm);
        assert_eq!(err("fence", "z, rw"), ErrorKind::InvalidOperand);
        assert_eq!(err("fence", "16, 0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("fadd.s", "fa0, fa1, fa2, bogus"),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            err("fadd.s", "fa0, fa1, fa2, 0"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(err("csrrw", "a0, bogus, a1"), ErrorKind::InvalidOperand);
        assert_eq!(err("csrrw", "a0, 4096, a1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("csrrw", "a0, a1, a2"), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("csrrwi", "a0, fcsr, 32"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("amoadd.w", "a0, a1, 4(a2)"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("lui", "a0, %lo(foo)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lui", "a0, %hi(5)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("add", "a0, a1, a2, 5"), ErrorKind::UnsupportedForm);

        // Compressed errors
        assert_eq!(err("c.nop", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("c.addi4spn", "a0, a1, 4"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.addi4spn", "x1, sp, 4"), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("c.addi4spn", "a0, sp, 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("c.addi", "zero, 1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.addi", "a0, 0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.addi", "a0, 32"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.addi16sp", "a0, 16"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.addi16sp", "sp, 0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.lui", "sp, 1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.lui", "a0, 0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.srli", "a0, 0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.j", "3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.beqz", "a0, 3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.lwsp", "a0, 0(a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.swsp", "a0, 0(a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.lw", "a0, sym(a1)"), ErrorKind::UnsupportedForm);

        // Vector errors
        assert_eq!(err("vsetvli", "t0, a0"), ErrorKind::OperandCount);
        assert_eq!(err("vsetvli", "t0, a0, 1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("vsetvli", "t0, a0, bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("vsetvli", "t0, a0, m1"), ErrorKind::InvalidOperand);
        assert_eq!(err("vsetivli", "t0, 8"), ErrorKind::OperandCount);
        assert_eq!(err("vsetvl", "t0, a0"), ErrorKind::OperandCount);
        assert_eq!(err("vadd.vv", "v1, v2"), ErrorKind::OperandCount);
        assert_eq!(err("vadd.vi", "v1, v2, 16"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("vsll.vi", "v1, v2, 32"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("vmv.v.v", "v1"), ErrorKind::OperandCount);
        assert_eq!(err("vmv.v.i", "v1"), ErrorKind::OperandCount);
        assert_eq!(err("vmv.x.s", "a0"), ErrorKind::OperandCount);
        assert_eq!(err("vlm.v", "v1"), ErrorKind::OperandCount);
        assert_eq!(err("vle32.v", "v1, 4(a0)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("vle32.v", "v1, sym(a0)"), ErrorKind::UnsupportedForm);

        // Immediate range & edge helpers
        assert_eq!(err("addi", "a0,a1,2048"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("addi", "a0,a1,-2049"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("slli", "a0,a1,64"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lw", "a0,2048(sp)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lui", "a0,0x100000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("jal", "1048576"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("beq", "a0,a1,4096"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("beq", "a0,a1,3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("li", "a0,0x10000000000000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("addi", "a0,a1,sym"), ErrorKind::UnsupportedForm);
        assert_eq!(
            encode("addi", "a0,a1,1/0").unwrap(),
            encode("addi", "a0,a1,1").unwrap()
        );
        assert_eq!(err("jal", "1/0"), err("jal", "1"));
        assert_eq!(
            encode("li", "a0,-1").unwrap(),
            encode("addi", "a0,zero,-1").unwrap()
        );
        assert_eq!(
            encode("li", "a0,0xffffffffffffffff").unwrap(),
            encode("addi", "a0,zero,-1").unwrap()
        );
        assert_eq!(
            encode("ld", "a0,(sp)").unwrap(),
            encode("ld", "a0,0(sp)").unwrap()
        );
        assert_eq!(encode("jal", "-4").unwrap(), encode("jal", ".-4").unwrap());
        assert_eq!(encode("jal", "+4").unwrap(), encode("jal", ".+4").unwrap());
        assert_eq!(err("jal", "1-."), ErrorKind::UnsupportedForm);
        assert_eq!(err("jal", ".+."), ErrorKind::UnsupportedForm);
        assert_eq!(imm12(-1).unwrap(), 0x0fff);
        assert_eq!(branch_target(-2).unwrap(), 0x001f_fffe);
        assert_eq!(li_shift(0x0010), 16);
        assert_eq!(super::sign_extend(5, 64), 5);
    }

    #[test]
    fn fibonacci_exit_42_program_assembles_cleanly() {
        // Computes fib(9) = 34 using RV64I + C, adds 8 via sh1add (Zba), and exits with 42.
        let program = [
            ("c.li", "a0, 0"),        // offset 0  (2B): a0 = 0
            ("c.li", "a1, 1"),        // offset 2  (2B): a1 = 1
            ("c.li", "a2, 9"),        // offset 4  (2B): a2 = 9
            ("add", "t1, a0, a1"),    // offset 6  (4B): loop: t1 = a0 + a1
            ("c.mv", "a0, a1"),       // offset 10 (2B): a0 = a1
            ("c.mv", "a1, t1"),       // offset 12 (2B): a1 = t1
            ("c.addi", "a2, -1"),     // offset 14 (2B): a2 -= 1
            ("c.bnez", "a2, -10"),    // offset 16 (2B): if a2 != 0 goto offset 6
            ("c.li", "t0, 4"),        // offset 18 (2B): t0 = 4
            ("sh1add", "a0, t0, a0"), // offset 20 (4B): a0 = (4 << 1) + 34 = 42
            ("li", "a7, 93"),         // offset 24 (4B): SYS_exit (Linux riscv64)
            ("ecall", ""),            // offset 28 (4B): exit(42)
        ];
        let mut bytes = Vec::new();
        for (mn, ops) in program {
            bytes.extend_from_slice(&encode(mn, ops).unwrap());
        }
        assert_eq!(bytes.len(), 32);
        assert_eq!(
            hex(&bytes),
            "0145854525463303b5002e859a857d167dfa914233a5a2209308d00573000000"
        );
    }

    #[test]
    fn rejects_invalid_register_classes_negative_shifts_and_compressed_imm_bounds() {
        assert_eq!(err("jalr", "f0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jalr", "ra, f0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("slli", "a0, a1, -1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("add", "f0, a1, a2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("c.lw", "a0, 128(a1)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.lw", "a0, 2(a1)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.j", "2048"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.beqz", "a0, 256"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.addi16sp", "sp, 512"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.addi16sp", "sp, 8"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("c.lui", "zero, 1"), ErrorKind::UnsupportedForm);

        // RV64 profile validation (`rv32 == false`) and symbolic branch shortening edges.
        let ld64 = super::encode_for_target("ld", "a0, 0(sp)", false, true).unwrap();
        assert_eq!(ld64.bytes.len(), 2);
        let slli64 = super::encode_for_target("slli", "a0, a0, 33", false, true).unwrap();
        assert_eq!(slli64.bytes.len(), 2);
        let non_rvc_reg_br =
            super::encode_for_target("beq", "t0, zero, target", false, true).unwrap();
        assert_eq!(non_rvc_reg_br.bytes.len(), 4);
        let beqz_short = super::encode_for_target("beqz", "a0, target", false, true).unwrap();
        assert_eq!(beqz_short.bytes.len(), 2);
    }
}

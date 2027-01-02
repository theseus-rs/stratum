//! The byte-identical MIPS32 / MIPS64 GAS instruction encoder.

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{Mem, Operand, parse};
use crate::reg::{RegClass, Register};
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::string::String;
use alloc::vec::Vec;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, contains_location as contains_dot, eval, eval_dot_relative,
};

/// Encodes a single MIPS instruction (or pseudo-instruction expansion) into big-endian bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, an immediate or shift amount is out of range, or the operand
/// combination is unsupported.
#[cfg_attr(coverage, inline(never))]
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_with_relocs(mnemonic, operands)?.bytes)
}

/// Encodes a single MIPS instruction or pseudo-instruction expansion with ELF relocations.
///
/// Reports relocations required by symbolic operands (`R_MIPS_26`, `R_MIPS_HI16`, `R_MIPS_LO16`,
/// `R_MIPS_GOT16`, `R_MIPS_CALL16`, `R_MIPS_GPREL16`, `R_MIPS_HIGHER`, `R_MIPS_HIGHEST`,
/// `R_MIPS_PC16`).
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
#[cfg_attr(coverage, inline(never))]
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let base = Mnemonic::from_name(&mnemonic.to_ascii_lowercase())
        .ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let ops = parse(operands)?;
    let mut words = Vec::new();
    let mut relocations = Vec::new();
    base.encode(&ops, &mut words, &mut relocations)?;
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    Ok(Encoded { bytes, relocations })
}

#[cfg_attr(coverage, inline(never))]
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

#[cfg_attr(coverage, inline(never))]
fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &no_symbols)?;
    let narrowed = i64::try_from(value).ok()?;
    Some((name, base.wrapping_add(sign.wrapping_mul(narrowed))))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mnemonic {
    Nop,
    Fixed(u32),
    RegAlu(u8),
    Special2Three(u8),
    CountBits(u8),
    Special3Unary {
        sa: u8,
        funct: u8,
    },
    BitField {
        ins: bool,
    },
    VarShift {
        sa: u8,
        funct: u8,
    },
    Shift {
        rs: u8,
        funct: u8,
    },
    ImmSigned(u8),
    ImmUnsigned(u8),
    Lui,
    TwoReg {
        op: u8,
        funct: u8,
    },
    Div(u8),
    SingleRd(u8),
    SingleRs(u8),
    Jump(u8),
    Jr,
    Jalr,
    Ret,
    Branch(u8),
    BranchZero {
        op: u8,
        rt: u8,
    },
    BranchUncond,
    Bal,
    BranchEqZero(u8),
    PseudoCmpBranch {
        unsigned: bool,
        swap: bool,
        branch_ne: bool,
    },
    Mem(u8),
    FpMem(u8),
    CachePref(u8),
    Syscall,
    Break,
    Sync,
    TrapReg(u8),
    TrapImm(u8),
    Cop0Move(u8),
    Rdhwr,
    FpBin {
        fmt: u8,
        funct: u8,
    },
    FpUnary {
        fmt: u8,
        funct: u8,
    },
    FpMove(u8),
    Move,
    Neg {
        funct: u8,
    },
    Not,
    Li,
    La,
}

const FUNCT_OR: u8 = 0x25;
const FUNCT_JALR: u8 = 0x09;
const FUNCT_JR: u8 = 0x08;
const OP_ADDIU: u8 = 0x09;
const OP_ORI: u8 = 0x0d;
const AT: u8 = 1;
const RA: u8 = 31;
const ZERO: u8 = 0;

const MNEMONICS: &[(&str, Mnemonic)] = &[
    ("nop", Mnemonic::Nop),
    ("wait", Mnemonic::Fixed(0x4200_0020)),
    ("eret", Mnemonic::Fixed(0x4200_0018)),
    ("add", Mnemonic::RegAlu(0x20)),
    ("addu", Mnemonic::RegAlu(0x21)),
    ("sub", Mnemonic::RegAlu(0x22)),
    ("subu", Mnemonic::RegAlu(0x23)),
    ("and", Mnemonic::RegAlu(0x24)),
    ("or", Mnemonic::RegAlu(FUNCT_OR)),
    ("xor", Mnemonic::RegAlu(0x26)),
    ("nor", Mnemonic::RegAlu(0x27)),
    ("slt", Mnemonic::RegAlu(0x2a)),
    ("sltu", Mnemonic::RegAlu(0x2b)),
    ("dadd", Mnemonic::RegAlu(0x2c)),
    ("daddu", Mnemonic::RegAlu(0x2d)),
    ("dsub", Mnemonic::RegAlu(0x2e)),
    ("dsubu", Mnemonic::RegAlu(0x2f)),
    ("movz", Mnemonic::RegAlu(0x0a)),
    ("movn", Mnemonic::RegAlu(0x0b)),
    ("mul", Mnemonic::Special2Three(0x02)),
    ("clz", Mnemonic::CountBits(0x20)),
    ("clo", Mnemonic::CountBits(0x21)),
    ("dclz", Mnemonic::CountBits(0x24)),
    ("dclo", Mnemonic::CountBits(0x25)),
    (
        "seb",
        Mnemonic::Special3Unary {
            sa: 0x10,
            funct: 0x20,
        },
    ),
    (
        "seh",
        Mnemonic::Special3Unary {
            sa: 0x18,
            funct: 0x20,
        },
    ),
    (
        "wsbh",
        Mnemonic::Special3Unary {
            sa: 0x02,
            funct: 0x20,
        },
    ),
    ("ext", Mnemonic::BitField { ins: false }),
    ("ins", Mnemonic::BitField { ins: true }),
    ("sll", Mnemonic::Shift { rs: 0, funct: 0x00 }),
    ("srl", Mnemonic::Shift { rs: 0, funct: 0x02 }),
    ("sra", Mnemonic::Shift { rs: 0, funct: 0x03 }),
    ("rotr", Mnemonic::Shift { rs: 1, funct: 0x02 }),
    ("dsll", Mnemonic::Shift { rs: 0, funct: 0x38 }),
    ("dsrl", Mnemonic::Shift { rs: 0, funct: 0x3a }),
    ("dsra", Mnemonic::Shift { rs: 0, funct: 0x3b }),
    ("drotr", Mnemonic::Shift { rs: 1, funct: 0x3a }),
    ("dsll32", Mnemonic::Shift { rs: 0, funct: 0x3c }),
    ("dsrl32", Mnemonic::Shift { rs: 0, funct: 0x3e }),
    ("dsra32", Mnemonic::Shift { rs: 0, funct: 0x3f }),
    ("drotr32", Mnemonic::Shift { rs: 1, funct: 0x3e }),
    ("sllv", Mnemonic::VarShift { sa: 0, funct: 0x04 }),
    ("srlv", Mnemonic::VarShift { sa: 0, funct: 0x06 }),
    ("srav", Mnemonic::VarShift { sa: 0, funct: 0x07 }),
    ("rotrv", Mnemonic::VarShift { sa: 1, funct: 0x06 }),
    ("dsllv", Mnemonic::VarShift { sa: 0, funct: 0x14 }),
    ("dsrlv", Mnemonic::VarShift { sa: 0, funct: 0x16 }),
    ("dsrav", Mnemonic::VarShift { sa: 0, funct: 0x17 }),
    ("drotrv", Mnemonic::VarShift { sa: 1, funct: 0x16 }),
    (
        "mult",
        Mnemonic::TwoReg {
            op: 0x00,
            funct: 0x18,
        },
    ),
    (
        "multu",
        Mnemonic::TwoReg {
            op: 0x00,
            funct: 0x19,
        },
    ),
    (
        "dmult",
        Mnemonic::TwoReg {
            op: 0x00,
            funct: 0x1c,
        },
    ),
    (
        "dmultu",
        Mnemonic::TwoReg {
            op: 0x00,
            funct: 0x1d,
        },
    ),
    (
        "madd",
        Mnemonic::TwoReg {
            op: 0x1c,
            funct: 0x00,
        },
    ),
    (
        "maddu",
        Mnemonic::TwoReg {
            op: 0x1c,
            funct: 0x01,
        },
    ),
    (
        "msub",
        Mnemonic::TwoReg {
            op: 0x1c,
            funct: 0x04,
        },
    ),
    (
        "msubu",
        Mnemonic::TwoReg {
            op: 0x1c,
            funct: 0x05,
        },
    ),
    ("div", Mnemonic::Div(0x1a)),
    ("divu", Mnemonic::Div(0x1b)),
    ("ddiv", Mnemonic::Div(0x1e)),
    ("ddivu", Mnemonic::Div(0x1f)),
    ("mfhi", Mnemonic::SingleRd(0x10)),
    ("mflo", Mnemonic::SingleRd(0x12)),
    ("mthi", Mnemonic::SingleRs(0x11)),
    ("mtlo", Mnemonic::SingleRs(0x13)),
    ("addi", Mnemonic::ImmSigned(0x08)),
    ("addiu", Mnemonic::ImmSigned(OP_ADDIU)),
    ("slti", Mnemonic::ImmSigned(0x0a)),
    ("sltiu", Mnemonic::ImmSigned(0x0b)),
    ("daddi", Mnemonic::ImmSigned(0x18)),
    ("daddiu", Mnemonic::ImmSigned(0x19)),
    ("andi", Mnemonic::ImmUnsigned(0x0c)),
    ("ori", Mnemonic::ImmUnsigned(OP_ORI)),
    ("xori", Mnemonic::ImmUnsigned(0x0e)),
    ("lui", Mnemonic::Lui),
    ("j", Mnemonic::Jump(0x02)),
    ("jal", Mnemonic::Jump(0x03)),
    ("jr", Mnemonic::Jr),
    ("jalr", Mnemonic::Jalr),
    ("ret", Mnemonic::Ret),
    ("beq", Mnemonic::Branch(0x04)),
    ("bne", Mnemonic::Branch(0x05)),
    ("beql", Mnemonic::Branch(0x14)),
    ("bnel", Mnemonic::Branch(0x15)),
    ("bltz", Mnemonic::BranchZero { op: 0x01, rt: 0x00 }),
    ("bgez", Mnemonic::BranchZero { op: 0x01, rt: 0x01 }),
    ("bltzl", Mnemonic::BranchZero { op: 0x01, rt: 0x02 }),
    ("bgezl", Mnemonic::BranchZero { op: 0x01, rt: 0x03 }),
    ("bltzal", Mnemonic::BranchZero { op: 0x01, rt: 0x10 }),
    ("bgezal", Mnemonic::BranchZero { op: 0x01, rt: 0x11 }),
    ("bltzall", Mnemonic::BranchZero { op: 0x01, rt: 0x12 }),
    ("bgezall", Mnemonic::BranchZero { op: 0x01, rt: 0x13 }),
    ("blez", Mnemonic::BranchZero { op: 0x06, rt: 0x00 }),
    ("bgtz", Mnemonic::BranchZero { op: 0x07, rt: 0x00 }),
    ("blezl", Mnemonic::BranchZero { op: 0x16, rt: 0x00 }),
    ("bgtzl", Mnemonic::BranchZero { op: 0x17, rt: 0x00 }),
    ("b", Mnemonic::BranchUncond),
    ("bal", Mnemonic::Bal),
    ("beqz", Mnemonic::BranchEqZero(0x04)),
    ("bnez", Mnemonic::BranchEqZero(0x05)),
    (
        "blt",
        Mnemonic::PseudoCmpBranch {
            unsigned: false,
            swap: false,
            branch_ne: true,
        },
    ),
    (
        "bge",
        Mnemonic::PseudoCmpBranch {
            unsigned: false,
            swap: false,
            branch_ne: false,
        },
    ),
    (
        "ble",
        Mnemonic::PseudoCmpBranch {
            unsigned: false,
            swap: true,
            branch_ne: false,
        },
    ),
    (
        "bgt",
        Mnemonic::PseudoCmpBranch {
            unsigned: false,
            swap: true,
            branch_ne: true,
        },
    ),
    (
        "bltu",
        Mnemonic::PseudoCmpBranch {
            unsigned: true,
            swap: false,
            branch_ne: true,
        },
    ),
    (
        "bgeu",
        Mnemonic::PseudoCmpBranch {
            unsigned: true,
            swap: false,
            branch_ne: false,
        },
    ),
    (
        "bleu",
        Mnemonic::PseudoCmpBranch {
            unsigned: true,
            swap: true,
            branch_ne: false,
        },
    ),
    (
        "bgtu",
        Mnemonic::PseudoCmpBranch {
            unsigned: true,
            swap: true,
            branch_ne: true,
        },
    ),
    ("lb", Mnemonic::Mem(0x20)),
    ("lh", Mnemonic::Mem(0x21)),
    ("lwl", Mnemonic::Mem(0x22)),
    ("lw", Mnemonic::Mem(0x23)),
    ("lbu", Mnemonic::Mem(0x24)),
    ("lhu", Mnemonic::Mem(0x25)),
    ("lwr", Mnemonic::Mem(0x26)),
    ("lwu", Mnemonic::Mem(0x27)),
    ("sb", Mnemonic::Mem(0x28)),
    ("sh", Mnemonic::Mem(0x29)),
    ("swl", Mnemonic::Mem(0x2a)),
    ("sw", Mnemonic::Mem(0x2b)),
    ("sdl", Mnemonic::Mem(0x2c)),
    ("sdr", Mnemonic::Mem(0x2d)),
    ("swr", Mnemonic::Mem(0x2e)),
    ("ll", Mnemonic::Mem(0x30)),
    ("lld", Mnemonic::Mem(0x34)),
    ("ldl", Mnemonic::Mem(0x1a)),
    ("ldr", Mnemonic::Mem(0x1b)),
    ("ld", Mnemonic::Mem(0x37)),
    ("sc", Mnemonic::Mem(0x38)),
    ("scd", Mnemonic::Mem(0x3c)),
    ("sd", Mnemonic::Mem(0x3f)),
    ("lwc1", Mnemonic::FpMem(0x31)),
    ("ldc1", Mnemonic::FpMem(0x35)),
    ("swc1", Mnemonic::FpMem(0x39)),
    ("sdc1", Mnemonic::FpMem(0x3d)),
    ("cache", Mnemonic::CachePref(0x2f)),
    ("pref", Mnemonic::CachePref(0x33)),
    ("syscall", Mnemonic::Syscall),
    ("break", Mnemonic::Break),
    ("sync", Mnemonic::Sync),
    ("tge", Mnemonic::TrapReg(0x30)),
    ("tgeu", Mnemonic::TrapReg(0x31)),
    ("tlt", Mnemonic::TrapReg(0x32)),
    ("tltu", Mnemonic::TrapReg(0x33)),
    ("teq", Mnemonic::TrapReg(0x34)),
    ("tne", Mnemonic::TrapReg(0x36)),
    ("tgei", Mnemonic::TrapImm(0x08)),
    ("tgeiu", Mnemonic::TrapImm(0x09)),
    ("tlti", Mnemonic::TrapImm(0x0a)),
    ("tltiu", Mnemonic::TrapImm(0x0b)),
    ("teqi", Mnemonic::TrapImm(0x0c)),
    ("tnei", Mnemonic::TrapImm(0x0e)),
    ("mfc0", Mnemonic::Cop0Move(0x00)),
    ("dmfc0", Mnemonic::Cop0Move(0x01)),
    ("mtc0", Mnemonic::Cop0Move(0x04)),
    ("dmtc0", Mnemonic::Cop0Move(0x05)),
    ("rdhwr", Mnemonic::Rdhwr),
    (
        "add.s",
        Mnemonic::FpBin {
            fmt: 16,
            funct: 0x00,
        },
    ),
    (
        "sub.s",
        Mnemonic::FpBin {
            fmt: 16,
            funct: 0x01,
        },
    ),
    (
        "mul.s",
        Mnemonic::FpBin {
            fmt: 16,
            funct: 0x02,
        },
    ),
    (
        "div.s",
        Mnemonic::FpBin {
            fmt: 16,
            funct: 0x03,
        },
    ),
    (
        "add.d",
        Mnemonic::FpBin {
            fmt: 17,
            funct: 0x00,
        },
    ),
    (
        "sub.d",
        Mnemonic::FpBin {
            fmt: 17,
            funct: 0x01,
        },
    ),
    (
        "mul.d",
        Mnemonic::FpBin {
            fmt: 17,
            funct: 0x02,
        },
    ),
    (
        "div.d",
        Mnemonic::FpBin {
            fmt: 17,
            funct: 0x03,
        },
    ),
    (
        "sqrt.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x04,
        },
    ),
    (
        "abs.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x05,
        },
    ),
    (
        "mov.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x06,
        },
    ),
    (
        "neg.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x07,
        },
    ),
    (
        "sqrt.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x04,
        },
    ),
    (
        "abs.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x05,
        },
    ),
    (
        "mov.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x06,
        },
    ),
    (
        "neg.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x07,
        },
    ),
    (
        "cvt.d.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x21,
        },
    ),
    (
        "cvt.w.s",
        Mnemonic::FpUnary {
            fmt: 16,
            funct: 0x24,
        },
    ),
    (
        "cvt.s.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x20,
        },
    ),
    (
        "cvt.w.d",
        Mnemonic::FpUnary {
            fmt: 17,
            funct: 0x24,
        },
    ),
    (
        "cvt.s.w",
        Mnemonic::FpUnary {
            fmt: 20,
            funct: 0x20,
        },
    ),
    (
        "cvt.d.w",
        Mnemonic::FpUnary {
            fmt: 20,
            funct: 0x21,
        },
    ),
    ("mfc1", Mnemonic::FpMove(0x00)),
    ("dmfc1", Mnemonic::FpMove(0x01)),
    ("mtc1", Mnemonic::FpMove(0x04)),
    ("dmtc1", Mnemonic::FpMove(0x05)),
    ("move", Mnemonic::Move),
    ("neg", Mnemonic::Neg { funct: 0x22 }),
    ("negu", Mnemonic::Neg { funct: 0x23 }),
    ("not", Mnemonic::Not),
    ("li", Mnemonic::Li),
    ("la", Mnemonic::La),
];

impl Mnemonic {
    #[cfg_attr(coverage, inline(never))]
    fn from_name(name: &str) -> Option<Self> {
        MNEMONICS
            .iter()
            .find(|&&(spelling, _)| spelling == name)
            .map(|&(_, mnemonic)| mnemonic)
    }

    #[cfg_attr(coverage, inline(never))]
    fn encode(
        self,
        ops: &[Operand],
        words: &mut Vec<u32>,
        relocs: &mut Vec<RelocReq>,
    ) -> Result<()> {
        match self {
            Self::Nop
            | Self::Fixed(_)
            | Self::RegAlu(_)
            | Self::Special2Three(_)
            | Self::CountBits(_)
            | Self::Special3Unary { .. }
            | Self::BitField { .. }
            | Self::VarShift { .. }
            | Self::Shift { .. }
            | Self::ImmSigned(_)
            | Self::ImmUnsigned(_)
            | Self::Lui
            | Self::TwoReg { .. }
            | Self::Div(_)
            | Self::SingleRd(_)
            | Self::SingleRs(_) => self.encode_alu(ops, words, relocs),
            Self::Jump(_)
            | Self::Jr
            | Self::Jalr
            | Self::Ret
            | Self::Branch(_)
            | Self::BranchZero { .. }
            | Self::BranchUncond
            | Self::Bal
            | Self::BranchEqZero(_)
            | Self::PseudoCmpBranch { .. }
            | Self::Move
            | Self::Neg { .. }
            | Self::Not
            | Self::Li
            | Self::La => self.encode_control_pseudo(ops, words, relocs),
            _ => self.encode_mem_sys_fp(ops, words, relocs),
        }
    }

    #[cfg_attr(coverage, inline(never))]
    #[expect(
        clippy::too_many_lines,
        reason = "flat MIPS ALU/shift/mul-div dispatch table"
    )]
    fn encode_alu(
        self,
        ops: &[Operand],
        words: &mut Vec<u32>,
        relocs: &mut Vec<RelocReq>,
    ) -> Result<()> {
        match self {
            Self::Nop => {
                expect_count(ops, 0)?;
                words.push(0);
            }
            Self::Fixed(word) => {
                expect_count(ops, 0)?;
                words.push(word);
            }
            Self::RegAlu(funct) => {
                expect_count(ops, 3)?;
                words.push(rtype(
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 2)?.number(),
                    gpr_at(ops, 0)?.number(),
                    0,
                    funct,
                ));
            }
            Self::Special2Three(funct) => {
                expect_count(ops, 3)?;
                words.push(
                    (0x1c << 26)
                        | rtype(
                            gpr_at(ops, 1)?.number(),
                            gpr_at(ops, 2)?.number(),
                            gpr_at(ops, 0)?.number(),
                            0,
                            funct,
                        ),
                );
            }
            Self::CountBits(funct) => {
                expect_count(ops, 2)?;
                let rd = gpr_at(ops, 0)?.number();
                words.push((0x1c << 26) | rtype(gpr_at(ops, 1)?.number(), rd, rd, 0, funct));
            }
            Self::Special3Unary { sa, funct } => {
                expect_count(ops, 2)?;
                words.push(
                    (0x1f << 26)
                        | rtype(
                            ZERO,
                            gpr_at(ops, 1)?.number(),
                            gpr_at(ops, 0)?.number(),
                            sa,
                            funct,
                        ),
                );
            }
            Self::BitField { ins } => {
                expect_count(ops, 4)?;
                let rt = gpr_at(ops, 0)?.number();
                let rs = gpr_at(ops, 1)?.number();
                let pos = shift_amount(imm_at(ops, 2)?)?;
                let size = imm_at(ops, 3)?;
                if !(1..=32).contains(&size) || i128::from(pos) + size > 32 {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                }
                let size_u8 = u8::try_from(size).unwrap_or(1);
                let rd_field = if ins { pos + size_u8 - 1 } else { size_u8 - 1 };
                let funct = if ins { 0x04 } else { 0x00 };
                words.push((0x1f << 26) | rtype(rs, rt, rd_field, pos, funct));
            }
            Self::VarShift { sa, funct } => {
                expect_count(ops, 3)?;
                words.push(rtype(
                    gpr_at(ops, 2)?.number(),
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 0)?.number(),
                    sa,
                    funct,
                ));
            }
            Self::Shift { rs, funct } => {
                expect_count(ops, 3)?;
                let sa = shift_amount(imm_at(ops, 2)?)?;
                words.push(rtype(
                    rs,
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 0)?.number(),
                    sa,
                    funct,
                ));
            }
            Self::ImmSigned(op) => {
                expect_count(ops, 3)?;
                let imm = eval_imm16_expr(target_at(ops, 2)?, true, 0, relocs)?;
                words.push(itype(
                    op,
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 0)?.number(),
                    imm,
                ));
            }
            Self::ImmUnsigned(op) => {
                expect_count(ops, 3)?;
                let imm = eval_imm16_expr(target_at(ops, 2)?, false, 0, relocs)?;
                words.push(itype(
                    op,
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 0)?.number(),
                    imm,
                ));
            }
            Self::Lui => {
                expect_count(ops, 2)?;
                let imm = eval_imm16_expr(target_at(ops, 1)?, false, 0, relocs)?;
                words.push(itype(0x0f, ZERO, gpr_at(ops, 0)?.number(), imm));
            }
            Self::TwoReg { op, funct } => {
                expect_count(ops, 2)?;
                words.push(
                    (u32::from(op) << 26)
                        | rtype(
                            gpr_at(ops, 0)?.number(),
                            gpr_at(ops, 1)?.number(),
                            ZERO,
                            0,
                            funct,
                        ),
                );
            }
            Self::Div(funct) => {
                let (rs, rt) = match ops.len() {
                    2 => (gpr_at(ops, 0)?, gpr_at(ops, 1)?),
                    3 if gpr_at(ops, 0)?.number() == 0 => (gpr_at(ops, 1)?, gpr_at(ops, 2)?),
                    3 => return Err(Error::new(ErrorKind::UnsupportedForm)),
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push(rtype(rs.number(), rt.number(), ZERO, 0, funct));
            }
            Self::SingleRd(funct) => {
                expect_count(ops, 1)?;
                words.push(rtype(ZERO, ZERO, gpr_at(ops, 0)?.number(), 0, funct));
            }
            Self::SingleRs(funct) => {
                expect_count(ops, 1)?;
                words.push(rtype(gpr_at(ops, 0)?.number(), ZERO, ZERO, 0, funct));
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
        Ok(())
    }

    #[cfg_attr(coverage, inline(never))]
    #[expect(
        clippy::too_many_lines,
        reason = "flat MIPS control-flow and pseudo dispatch table"
    )]
    fn encode_control_pseudo(
        self,
        ops: &[Operand],
        words: &mut Vec<u32>,
        relocs: &mut Vec<RelocReq>,
    ) -> Result<()> {
        match self {
            Self::Jump(op) => {
                expect_count(ops, 1)?;
                words.push(jtype(op, jump_target(target_at(ops, 0)?, relocs)?));
            }
            Self::Jr => {
                expect_count(ops, 1)?;
                words.push(rtype(gpr_at(ops, 0)?.number(), ZERO, ZERO, 0, FUNCT_JR));
            }
            Self::Jalr => words.push(Self::encode_jalr(ops)?),
            Self::Ret => {
                expect_count(ops, 0)?;
                words.push(rtype(RA, ZERO, ZERO, 0, FUNCT_JR));
            }
            Self::Branch(op) => {
                expect_count(ops, 3)?;
                let imm = branch_expr_target(target_at(ops, 2)?, relocs)?;
                words.push(itype(
                    op,
                    gpr_at(ops, 0)?.number(),
                    gpr_at(ops, 1)?.number(),
                    imm,
                ));
            }
            Self::BranchZero { op, rt } => {
                expect_count(ops, 2)?;
                let imm = branch_expr_target(target_at(ops, 1)?, relocs)?;
                words.push(itype(op, gpr_at(ops, 0)?.number(), rt, imm));
            }
            Self::BranchUncond => {
                expect_count(ops, 1)?;
                words.push(itype(
                    0x04,
                    ZERO,
                    ZERO,
                    branch_expr_target(target_at(ops, 0)?, relocs)?,
                ));
            }
            Self::Bal => {
                expect_count(ops, 1)?;
                words.push(itype(
                    0x01,
                    ZERO,
                    0x11,
                    branch_expr_target(target_at(ops, 0)?, relocs)?,
                ));
            }
            Self::BranchEqZero(op) => {
                expect_count(ops, 2)?;
                let imm = branch_expr_target(target_at(ops, 1)?, relocs)?;
                words.push(itype(op, gpr_at(ops, 0)?.number(), ZERO, imm));
            }
            Self::PseudoCmpBranch {
                unsigned,
                swap,
                branch_ne,
            } => {
                expect_count(ops, 3)?;
                let a = gpr_at(ops, 0)?;
                let b = gpr_at(ops, 1)?;
                let (lhs, rhs) = if swap { (b, a) } else { (a, b) };
                let slt_funct = if unsigned { 0x2b } else { 0x2a };
                let imm = pseudo_branch_expr_target(target_at(ops, 2)?, relocs)?;
                let br_op = if branch_ne { 0x05 } else { 0x04 };
                words.push(rtype(lhs.number(), rhs.number(), AT, 0, slt_funct));
                words.push(itype(br_op, AT, ZERO, imm));
            }
            Self::Move => {
                expect_count(ops, 2)?;
                words.push(rtype(
                    gpr_at(ops, 1)?.number(),
                    ZERO,
                    gpr_at(ops, 0)?.number(),
                    0,
                    FUNCT_OR,
                ));
            }
            Self::Neg { funct } => {
                expect_count(ops, 2)?;
                words.push(rtype(
                    ZERO,
                    gpr_at(ops, 1)?.number(),
                    gpr_at(ops, 0)?.number(),
                    0,
                    funct,
                ));
            }
            Self::Not => {
                expect_count(ops, 2)?;
                words.push(rtype(
                    gpr_at(ops, 1)?.number(),
                    ZERO,
                    gpr_at(ops, 0)?.number(),
                    0,
                    0x27,
                ));
            }
            Self::Li => Self::encode_li(ops, words)?,
            Self::La => Self::encode_la(ops, words, relocs)?,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
        Ok(())
    }

    #[cfg_attr(coverage, inline(never))]
    #[expect(
        clippy::too_many_lines,
        reason = "flat MIPS memory/system/FP dispatch table"
    )]
    fn encode_mem_sys_fp(
        self,
        ops: &[Operand],
        words: &mut Vec<u32>,
        relocs: &mut Vec<RelocReq>,
    ) -> Result<()> {
        match self {
            Self::Mem(op) => {
                expect_count(ops, 2)?;
                let rt = gpr_at(ops, 0)?;
                let mem = mem_at(ops, 1)?;
                let imm = mem_offset_imm16(mem, 0, relocs)?;
                words.push(itype(op, mem.base().number(), rt.number(), imm));
            }
            Self::FpMem(op) => {
                expect_count(ops, 2)?;
                let ft = fpr_at(ops, 0)?;
                let mem = mem_at(ops, 1)?;
                let imm = mem_offset_imm16(mem, 0, relocs)?;
                words.push(itype(op, mem.base().number(), ft.number(), imm));
            }
            Self::CachePref(op) => {
                expect_count(ops, 2)?;
                let code = shift_amount(imm_at(ops, 0)?)?;
                let mem = mem_at(ops, 1)?;
                let imm = mem_offset_imm16(mem, 0, relocs)?;
                words.push(itype(op, mem.base().number(), code, imm));
            }
            Self::Syscall => {
                let code = match ops {
                    [] => 0_u32,
                    [_] => imm_range(imm_at(ops, 0)?, 0x000f_ffff)?,
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push((code << 6) | 0x0c);
            }
            Self::Break => {
                let (c1, c2) = match ops {
                    [] => (0_u32, 0_u32),
                    [_] => (imm_range(imm_at(ops, 0)?, 0x3ff)?, 0),
                    [_, _] => (
                        imm_range(imm_at(ops, 0)?, 0x3ff)?,
                        imm_range(imm_at(ops, 1)?, 0x3ff)?,
                    ),
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push((c1 << 16) | (c2 << 6) | 0x0d);
            }
            Self::Sync => {
                let stype = match ops {
                    [] => 0_u8,
                    [_] => shift_amount(imm_at(ops, 0)?)?,
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push(rtype(ZERO, ZERO, ZERO, stype, 0x0f));
            }
            Self::TrapReg(funct) => {
                let (rs, rt, code) = match ops {
                    [_, _] => (gpr_at(ops, 0)?, gpr_at(ops, 1)?, 0_u32),
                    [_, _, _] => (
                        gpr_at(ops, 0)?,
                        gpr_at(ops, 1)?,
                        imm_range(imm_at(ops, 2)?, 0x3ff)?,
                    ),
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push(
                    (u32::from(rs.number()) << 21)
                        | (u32::from(rt.number()) << 16)
                        | (code << 6)
                        | u32::from(funct),
                );
            }
            Self::TrapImm(rt_code) => {
                expect_count(ops, 2)?;
                let rs = gpr_at(ops, 0)?;
                let imm = imm16_offset(imm_at(ops, 1)?)?;
                words.push(itype(0x01, rs.number(), rt_code, imm));
            }
            Self::Cop0Move(rs_code) => {
                let (rt, rd, sel) = match ops {
                    [_, _] => (gpr_at(ops, 0)?, gpr_at(ops, 1)?, 0_u32),
                    [_, _, _] => (
                        gpr_at(ops, 0)?,
                        gpr_at(ops, 1)?,
                        imm_range(imm_at(ops, 2)?, 7)?,
                    ),
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                words.push(
                    (0x10 << 26)
                        | (u32::from(rs_code) << 21)
                        | (u32::from(rt.number()) << 16)
                        | (u32::from(rd.number()) << 11)
                        | sel,
                );
            }
            Self::Rdhwr => {
                expect_count(ops, 2)?;
                words.push(
                    (0x1f << 26)
                        | rtype(
                            ZERO,
                            gpr_at(ops, 0)?.number(),
                            gpr_at(ops, 1)?.number(),
                            0,
                            0x3b,
                        ),
                );
            }
            Self::FpBin { fmt, funct } => {
                expect_count(ops, 3)?;
                words.push(
                    (0x11 << 26)
                        | rtype(
                            fmt,
                            fpr_at(ops, 2)?.number(),
                            fpr_at(ops, 1)?.number(),
                            fpr_at(ops, 0)?.number(),
                            funct,
                        ),
                );
            }
            Self::FpUnary { fmt, funct } => {
                expect_count(ops, 2)?;
                words.push(
                    (0x11 << 26)
                        | rtype(
                            fmt,
                            ZERO,
                            fpr_at(ops, 1)?.number(),
                            fpr_at(ops, 0)?.number(),
                            funct,
                        ),
                );
            }
            Self::FpMove(rs_code) => {
                expect_count(ops, 2)?;
                words.push(
                    (0x11 << 26)
                        | rtype(
                            rs_code,
                            gpr_at(ops, 0)?.number(),
                            fpr_at(ops, 1)?.number(),
                            0,
                            0,
                        ),
                );
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
        Ok(())
    }

    #[cfg_attr(coverage, inline(never))]
    fn encode_jalr(ops: &[Operand]) -> Result<u32> {
        let (rd, rs) = match ops.len() {
            1 => (RA, gpr_at(ops, 0)?.number()),
            2 => (gpr_at(ops, 0)?.number(), gpr_at(ops, 1)?.number()),
            _ => return Err(Error::new(ErrorKind::OperandCount)),
        };
        if rd == rs {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        Ok(rtype(rs, ZERO, rd, 0, FUNCT_JALR))
    }

    #[cfg_attr(coverage, inline(never))]
    fn encode_li(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
        expect_count(ops, 2)?;
        let rt = gpr_at(ops, 0)?;
        let value = imm_at(ops, 1)?;
        emit_const_load(rt.number(), value, words)
    }

    #[cfg_attr(coverage, inline(never))]
    fn encode_la(ops: &[Operand], words: &mut Vec<u32>, relocs: &mut Vec<RelocReq>) -> Result<()> {
        expect_count(ops, 2)?;
        let rt = gpr_at(ops, 0)?;
        let expr = target_at(ops, 1)?;
        if let Some(value) = eval(expr, &no_symbols) {
            return emit_const_load(rt.number(), value, words);
        }
        let (symbol, addend) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        words.push(itype(0x0f, ZERO, rt.number(), 0));
        words.push(itype(OP_ADDIU, rt.number(), rt.number(), 0));
        relocs.push(RelocReq {
            offset: 0,
            kind: RelocKind::Hi16,
            symbol: symbol.clone(),
            addend,
        });
        relocs.push(RelocReq {
            offset: 4,
            kind: RelocKind::Lo16,
            symbol,
            addend,
        });
        Ok(())
    }
}

#[cfg_attr(coverage, inline(never))]
fn emit_const_load(rt: u8, value: i128, words: &mut Vec<u32>) -> Result<()> {
    if (-32768..=32767).contains(&value) {
        words.push(itype(OP_ADDIU, ZERO, rt, low16(value)));
    } else if (32768..=65535).contains(&value) {
        words.push(itype(OP_ORI, ZERO, rt, low16(value)));
    } else if (-2_147_483_648_i128..=4_294_967_295_i128).contains(&value) {
        let hi = low16(value >> 16);
        let lo = low16(value);
        words.push(itype(0x0f, ZERO, rt, hi));
        if lo != 0 {
            words.push(itype(OP_ORI, rt, rt, lo));
        }
    } else {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(())
}

#[cfg_attr(coverage, inline(never))]
fn eval_imm16_expr(
    expr: &Expr,
    signed: bool,
    offset: usize,
    relocs: &mut Vec<RelocReq>,
) -> Result<u16> {
    if let Expr::Reloc {
        modifier,
        expr: inner,
        ..
    } = expr
    {
        if let Some(const_val) = eval(inner, &no_symbols) {
            return apply_const_mips_reloc(modifier, const_val);
        }
        let kind = mips_reloc_kind(modifier)?;
        let (symbol, addend) = symbol_ref(inner).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        relocs.push(RelocReq {
            offset,
            kind,
            symbol,
            addend,
        });
        return Ok(0);
    }
    let val = eval_const(expr)?;
    if signed {
        imm16_signed(val)
    } else {
        imm16_unsigned(val)
    }
}

#[cfg_attr(coverage, inline(never))]
fn mem_offset_imm16(mem: &Mem, offset: usize, relocs: &mut Vec<RelocReq>) -> Result<u16> {
    let Some(expr) = mem.offset() else {
        return Ok(0);
    };
    if let Expr::Reloc {
        modifier,
        expr: inner,
        ..
    } = expr
    {
        if let Some(const_val) = eval(inner, &no_symbols) {
            return apply_const_mips_reloc(modifier, const_val);
        }
        let kind = mips_reloc_kind(modifier)?;
        let (symbol, addend) = symbol_ref(inner).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        relocs.push(RelocReq {
            offset,
            kind,
            symbol,
            addend,
        });
        return Ok(0);
    }
    imm16_offset(eval_const(expr)?)
}

fn apply_const_mips_reloc(modifier: &str, value: i128) -> Result<u16> {
    match modifier.to_ascii_lowercase().as_str() {
        "hi" => Ok(low16((value + 0x8000) >> 16)),
        "lo" => Ok(low16(value)),
        "higher" => Ok(low16((value + 0x8000_8000) >> 32)),
        "highest" => Ok(low16((value + 0x8000_8000_8000) >> 48)),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn mips_reloc_kind(modifier: &str) -> Result<RelocKind> {
    match modifier.to_ascii_lowercase().as_str() {
        "hi" => Ok(RelocKind::Hi16),
        "lo" => Ok(RelocKind::Lo16),
        "got" => Ok(RelocKind::Got16),
        "call16" => Ok(RelocKind::Call16),
        "gp_rel" => Ok(RelocKind::GpRel16),
        "higher" => Ok(RelocKind::Higher),
        "highest" => Ok(RelocKind::Highest),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn expect_count(ops: &[Operand], count: usize) -> Result<()> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

#[cfg_attr(coverage, inline(never))]
fn gpr_at(ops: &[Operand], index: usize) -> Result<Register> {
    match ops.get(index) {
        Some(Operand::Register(register)) if register.class() == RegClass::Gpr => Ok(*register),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn fpr_at(ops: &[Operand], index: usize) -> Result<Register> {
    match ops.get(index) {
        Some(Operand::Register(register)) if register.class() == RegClass::Fpr => Ok(*register),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn imm_at(ops: &[Operand], index: usize) -> Result<i128> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => eval_const(expr),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn target_at(ops: &[Operand], index: usize) -> Result<&Expr> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => Ok(expr),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn mem_at(ops: &[Operand], index: usize) -> Result<&Mem> {
    match ops.get(index) {
        Some(Operand::Memory(mem)) => Ok(mem),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

#[cfg_attr(coverage, inline(never))]
fn no_symbols(_: &str) -> Option<i128> {
    None
}

#[cfg_attr(coverage, inline(never))]
fn eval_const(expr: &Expr) -> Result<i128> {
    match eval(expr, &no_symbols) {
        Some(value) => Ok(value),
        None => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn dot_relative_offset(expr: &Expr) -> Option<i128> {
    eval_dot_relative(expr, &no_symbols)
}

fn symbolic_branch(
    symbol: String,
    addend: i64,
    offset: usize,
    relocs: &mut Vec<RelocReq>,
) -> Result<u16> {
    // PC16 is relative to the instruction after the branch. For a pseudo
    // compare-and-branch the relocation belongs to its second word.
    if addend % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let field = imm16_offset(i128::from(addend) / 4 - 1)?;
    relocs.push(RelocReq {
        offset,
        kind: RelocKind::Pc16,
        symbol,
        addend,
    });
    Ok(field)
}

fn branch_expr_target(expr: &Expr, relocs: &mut Vec<RelocReq>) -> Result<u16> {
    if let Some((name, addend)) = symbol_ref(expr) {
        return symbolic_branch(name, addend, 0, relocs);
    }
    if !contains_dot(expr) {
        return branch_target(eval_const(expr)?);
    }
    let target_from_instruction =
        dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let displacement = target_from_instruction
        .checked_sub(4)
        .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    if displacement % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    imm16_offset(displacement / 4)
}

fn pseudo_branch_expr_target(expr: &Expr, relocs: &mut Vec<RelocReq>) -> Result<u16> {
    if let Some((name, addend)) = symbol_ref(expr) {
        return symbolic_branch(name, addend, 4, relocs);
    }
    if !contains_dot(expr) {
        let value = eval_const(expr)?;
        if value % 4 != 0 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        return imm16_offset(value / 4);
    }
    let target_from_instruction =
        dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let displacement = target_from_instruction
        .checked_sub(8)
        .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    if displacement % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    imm16_offset(displacement / 4)
}

#[cfg_attr(coverage, inline(never))]
fn jump_target(expr: &Expr, relocs: &mut Vec<RelocReq>) -> Result<u32> {
    let value = if let Some(value) = eval(expr, &no_symbols) {
        value
    } else {
        let (symbol, addend) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        relocs.push(RelocReq {
            offset: 0,
            kind: RelocKind::Mips26,
            symbol,
            addend,
        });
        i128::from(addend)
    };
    if value.trailing_zeros() >= 2 {
        Ok(u32::try_from((value >> 2) & 0x03ff_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg_attr(coverage, inline(never))]
fn branch_target(value: i128) -> Result<u16> {
    if value.trailing_zeros() < 2 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    imm16_offset((value / 2) - 1)
}

#[cfg_attr(coverage, inline(never))]
fn shift_amount(value: i128) -> Result<u8> {
    if (0..=31).contains(&value) {
        Ok(u8::try_from(value).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg_attr(coverage, inline(never))]
fn imm_range(value: i128, max: u32) -> Result<u32> {
    u32::try_from(value)
        .ok()
        .filter(|v| *v <= max)
        .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))
}

#[cfg_attr(coverage, inline(never))]
fn imm16_signed(value: i128) -> Result<u16> {
    if (-32768..=65535).contains(&value) {
        Ok(low16(value))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg_attr(coverage, inline(never))]
fn imm16_unsigned(value: i128) -> Result<u16> {
    if (0..=65535).contains(&value) {
        Ok(low16(value))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg_attr(coverage, inline(never))]
fn imm16_offset(value: i128) -> Result<u16> {
    if (-32768..=32767).contains(&value) {
        Ok(low16(value))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg_attr(coverage, inline(never))]
fn low16(value: i128) -> u16 {
    u16::try_from(value & 0xffff).unwrap_or(0)
}

#[cfg_attr(coverage, inline(never))]
fn rtype(rs: u8, rt: u8, rd: u8, sa: u8, funct: u8) -> u32 {
    (u32::from(rs) << 21)
        | (u32::from(rt) << 16)
        | (u32::from(rd) << 11)
        | (u32::from(sa) << 6)
        | u32::from(funct)
}

#[cfg_attr(coverage, inline(never))]
fn itype(op: u8, rs: u8, rt: u8, imm: u16) -> u32 {
    (u32::from(op) << 26) | (u32::from(rs) << 21) | (u32::from(rt) << 16) | u32::from(imm)
}

#[cfg_attr(coverage, inline(never))]
fn jtype(op: u8, target: u32) -> u32 {
    (u32::from(op) << 26) | (target & 0x03ff_ffff)
}

#[cfg(test)]
mod tests {
    use super::{Mnemonic, eval_const, imm16_signed, low16, shift_amount};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::RelocKind;
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_expr::Expr;

    const FIXTURES: &str = include_str!("../../../../fixtures/gas/mips/insn/core.txt");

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

    fn enc(mnemonic: &str, operands: &str) -> String {
        hex(&super::encode(mnemonic, operands).unwrap())
    }

    fn first_reloc(mnemonic: &str, operands: &str) -> crate::reloc::RelocReq {
        super::encode_with_relocs(mnemonic, operands)
            .unwrap()
            .relocations
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn byte_identical_against_gnu_as() {
        let mut count = 0;
        for line in FIXTURES.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, instruction) = line.split_once('\t').unwrap();
            let expected = decode_hex(expected_hex);
            let (mnemonic, operands) = match instruction.split_once(' ') {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (instruction, ""),
            };
            let result = super::encode(mnemonic, operands);
            assert!(result.is_ok(), "encode {instruction:?} failed: {result:?}");
            let actual = result.unwrap_or_default();
            assert_eq!(actual.len(), 4, "{instruction:?} is not a word");
            assert_eq!(hex(&actual), hex(&expected), "mismatch for {instruction:?}");
            count += 1;
        }
        assert!(count > 100, "expected a substantial corpus, got {count}");
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        super::encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    fn extended_alu_mem_sys_and_fp_encode() {
        assert_eq!(enc("ret", ""), "03e00008");
        assert_eq!(enc("wait", ""), "42000020");
        assert_eq!(enc("eret", ""), "42000018");
        assert_eq!(enc("syscall", ""), "0000000c");
        assert_eq!(enc("syscall", "0x1234"), "00048d0c");
        assert_eq!(enc("break", ""), "0000000d");
        assert_eq!(enc("break", "7"), "0007000d");
        assert_eq!(enc("break", "7,3"), "000700cd");
        assert_eq!(enc("sync", ""), "0000000f");
        assert_eq!(enc("sync", "16"), "0000040f");
        assert_eq!(enc("mfhi", "$t0"), "00004010");
        assert_eq!(enc("mflo", "$t1"), "00004812");
        assert_eq!(enc("mthi", "$t2"), "01400011");
        assert_eq!(enc("mtlo", "$t3"), "01600013");
        assert_eq!(enc("mult", "$t0,$t1"), "01090018");
        assert_eq!(enc("multu", "$t0,$t1"), "01090019");
        assert_eq!(enc("dmult", "$t0,$t1"), "0109001c");
        assert_eq!(enc("dmultu", "$t0,$t1"), "0109001d");
        assert_eq!(enc("madd", "$t0,$t1"), "71090000");
        assert_eq!(enc("div", "$t0,$t1"), "0109001a");
        assert_eq!(enc("div", "$zero,$t0,$t1"), "0109001a");
        assert_eq!(enc("divu", "$zero,$t0,$t1"), "0109001b");
        assert_eq!(enc("ddiv", "$t0,$t1"), "0109001e");
        assert_eq!(enc("ddivu", "$t0,$t1"), "0109001f");
        assert_eq!(enc("mul", "$t0,$t1,$t2"), "712a4002");
        assert_eq!(enc("clz", "$t0,$t1"), "71284020");
        assert_eq!(enc("seb", "$t0,$t1"), "7c094420");
        assert_eq!(enc("seh", "$t0,$t1"), "7c094620");
        assert_eq!(enc("wsbh", "$t0,$t1"), "7c0940a0");
        assert_eq!(enc("ext", "$t0,$t1,4,8"), "7d283900");
        assert_eq!(enc("ins", "$t0,$t1,4,8"), "7d285904");
        assert_eq!(enc("sllv", "$t0,$t1,$t2"), "01494004");
        assert_eq!(enc("srlv", "$t0,$t1,$t2"), "01494006");
        assert_eq!(enc("srav", "$t0,$t1,$t2"), "01494007");
        assert_eq!(enc("dsll", "$t0,$t1,4"), "00094138");
        assert_eq!(enc("dsll32", "$t0,$t1,4"), "0009413c");
        assert_eq!(enc("dsrl", "$t0,$t1,4"), "0009413a");
        assert_eq!(enc("dsra", "$t0,$t1,4"), "0009413b");
        assert_eq!(enc("dadd", "$t0,$t1,$t2"), "012a402c");
        assert_eq!(enc("daddu", "$t0,$t1,$t2"), "012a402d");
        assert_eq!(enc("dsub", "$t0,$t1,$t2"), "012a402e");
        assert_eq!(enc("dsubu", "$t0,$t1,$t2"), "012a402f");
        assert_eq!(enc("daddi", "$t0,$t1,-4"), "6128fffc");
        assert_eq!(enc("daddiu", "$t0,$t1,8"), "65280008");
        assert_eq!(enc("lbu", "$t0,4($sp)"), "93a80004");
        assert_eq!(enc("lhu", "$t0,4($sp)"), "97a80004");
        assert_eq!(enc("lwu", "$t0,4($sp)"), "9fa80004");
        assert_eq!(enc("ld", "$t0,8($sp)"), "dfa80008");
        assert_eq!(enc("sd", "$t0,8($sp)"), "ffa80008");
        assert_eq!(enc("cache", "1,4($sp)"), "bfa10004");
        assert_eq!(enc("pref", "0,8($sp)"), "cfa00008");
        assert_eq!(enc("tge", "$t0,$t1"), "01090030");
        assert_eq!(enc("teq", "$t0,$t1,7"), "010901f4");
        assert_eq!(enc("teqi", "$t0,5"), "050c0005");
        assert_eq!(enc("mfc0", "$t0,$12"), "40086000");
        assert_eq!(enc("mtc0", "$t0,$12,1"), "40886001");
        assert_eq!(enc("rdhwr", "$v1,$29"), "7c03e83b");
        assert_eq!(enc("lwc1", "$f0,8($sp)"), "c7a00008");
        assert_eq!(enc("swc1", "$f2,12($sp)"), "e7a2000c");
        assert_eq!(enc("add.s", "$f0,$f2,$f4"), "46041000");
        assert_eq!(enc("mul.d", "$f0,$f2,$f4"), "46241002");
        assert_eq!(enc("neg.s", "$f0,$f2"), "46001007");
        assert_eq!(enc("cvt.d.s", "$f0,$f2"), "46001021");
        assert_eq!(enc("mfc1", "$t0,$f2"), "44081000");
        assert_eq!(enc("mtc1", "$t0,$f2"), "44881000");
        assert_eq!(enc("neg", "$t0,$t1"), "00094022");
        assert_eq!(enc("negu", "$t0,$t1"), "00094023");
        assert_eq!(enc("not", "$t0,$t1"), "01204027");
    }

    #[test]
    fn pseudo_branches_li_la_and_relocs_encode() {
        assert_eq!(enc("b", "8"), "10000003");
        assert_eq!(enc("bal", ".+8"), "04110001");
        assert_eq!(enc("beqz", "$t0,8"), "11000003");
        assert_eq!(enc("bnez", "$t0,8"), "15000003");
        assert_eq!(enc("bltz", "$t0,.+8"), "05000001");
        assert_eq!(enc("bgez", "$t0,.+8"), "05010001");
        assert_eq!(enc("blez", "$t0,.+8"), "19000001");
        assert_eq!(enc("bgtz", "$t0,.+8"), "1d000001");
        assert_eq!(enc("blt", "$t0,$t1,.+12"), "0109082a14200001");
        assert_eq!(enc("blt", "$t0,$t1,16"), "0109082a14200004");
        assert_eq!(enc("bge", "$t0,$t1,.+12"), "0109082a10200001");
        assert_eq!(enc("ble", "$t0,$t1,.+12"), "0128082a10200001");
        assert_eq!(enc("bgt", "$t0,$t1,.+12"), "0128082a14200001");
        assert_eq!(enc("bltu", "$t0,$t1,.+12"), "0109082b14200001");
        assert_eq!(enc("bgeu", "$t0,$t1,.+12"), "0109082b10200001");
        assert_eq!(enc("bleu", "$t0,$t1,.+12"), "0128082b10200001");
        assert_eq!(enc("bgtu", "$t0,$t1,.+12"), "0128082b14200001");
        assert_eq!(enc("li", "$t0,0x12345678"), "3c08123435085678");
        assert_eq!(enc("li", "$t0,0x12340000"), "3c081234");
        assert_eq!(enc("li", "$t0,-32769"), "3c08ffff35087fff");
        assert_eq!(enc("la", "$t0,0x12345678"), "3c08123435085678");
        let la_sym = super::encode_with_relocs("la", "$t0,msg+4").unwrap();
        assert_eq!(hex(&la_sym.bytes), "3c08000025080000");
        assert_eq!(la_sym.relocations.len(), 2);
        let first = la_sym.relocations.first().unwrap();
        let second = la_sym.relocations.get(1).unwrap();
        assert_eq!(first.kind, RelocKind::Hi16);
        assert_eq!(first.offset, 0);
        assert_eq!(first.addend, 4);
        assert_eq!(second.kind, RelocKind::Lo16);
        assert_eq!(second.offset, 4);
        assert_eq!(enc("lui", "$t0,%hi(0x12348000)"), "3c081235");
        assert_eq!(enc("addiu", "$t0,$t0,%lo(0x12348000)"), "25088000");
        assert_eq!(enc("lui", "$t0,%higher(0x1122334455667788)"), "3c083344");
        assert_eq!(enc("lui", "$t0,%highest(0x1122334455667788)"), "3c081122");
        assert_eq!(enc("lw", "$t0,%lo(0x12340010)($t1)"), "8d280010");
        assert_eq!(first_reloc("lui", "$t0,%hi(sym)").kind, RelocKind::Hi16);
        assert_eq!(
            first_reloc("addiu", "$t0,$t0,%lo(sym)").kind,
            RelocKind::Lo16
        );
        assert_eq!(
            first_reloc("lw", "$t0,%got(sym)($gp)").kind,
            RelocKind::Got16
        );
        assert_eq!(
            first_reloc("lw", "$t9,%call16(fn)($gp)").kind,
            RelocKind::Call16
        );
        assert_eq!(
            first_reloc("lw", "$t0,%gp_rel(sym)($gp)").kind,
            RelocKind::GpRel16
        );
        assert_eq!(
            first_reloc("lui", "$t0,%higher(sym)").kind,
            RelocKind::Higher
        );
        assert_eq!(
            first_reloc("lui", "$t0,%highest(sym)").kind,
            RelocKind::Highest
        );
    }

    #[test]
    fn unknown_mnemonic_and_case_folding() {
        assert_eq!(err("frob", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(super::encode("NOP", "").unwrap(), vec![0, 0, 0, 0]);
        assert_eq!(
            super::encode("ADD", "$t0,$t1,$t2").unwrap(),
            vec![0x01, 0x2a, 0x40, 0x20]
        );
    }

    #[test]
    fn operand_count_and_shape_and_range_errors() {
        assert_eq!(err("nop", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("add", "$t0,$t1"), ErrorKind::OperandCount);
        assert_eq!(err("sll", "$t0,$t1"), ErrorKind::OperandCount);
        assert_eq!(err("addiu", "$t0,$t1"), ErrorKind::OperandCount);
        assert_eq!(err("andi", "$t0,$t1"), ErrorKind::OperandCount);
        assert_eq!(err("lui", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("lw", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("jr", "$t0,$t1"), ErrorKind::OperandCount);
        assert_eq!(err("jalr", "$t0,$t1,$t2"), ErrorKind::OperandCount);
        assert_eq!(err("move", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("li", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("div", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("div", "$t0,$t1,$t2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("syscall", "1,2"), ErrorKind::OperandCount);
        assert_eq!(err("break", "1,2,3"), ErrorKind::OperandCount);
        assert_eq!(err("sync", "1,2"), ErrorKind::OperandCount);
        assert_eq!(err("teq", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("mfc0", "$t0"), ErrorKind::OperandCount);
        assert_eq!(err("ext", "$t0,$t1,28,8"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ext", "$t0,$t1,0,0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ext", "$t0,$t1,0,33"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("li", "$t0,0x100000000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("la", "$t0,a-b"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lui", "$t0,%bogus(4)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lui", "$t0,%bogus(sym)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("add.s", "$t0,$f0,$f2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("add", "$f0,$t1,$t2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("add", "$t0,$t1,5"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sll", "$t0,$t1,$t2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lw", "$t0,$t1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jr", "5"), ErrorKind::UnsupportedForm);
        assert_eq!(err("j", "$t0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("j", "target-other"), ErrorKind::UnsupportedForm);
        assert_eq!(err("j", "."), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("beq", "$t0,$t1,target-other"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            err("beq", "$t0,$t1,target+2"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("b", "target+131076"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("li", "$t0,$t1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sll", "$t0,$t1,32"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("sll", "$t0,$t1,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("addiu", "$t0,$t1,0x10000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("addiu", "$t0,$t1,-32769"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("andi", "$t0,$t1,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("andi", "$t0,$t1,0x10000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("lui", "$t0,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lw", "$t0,32768($sp)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lw", "$t0,-32769($sp)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("j", "2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("beq", "$t0,$t1,2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("beq", "$t0,$t1,0x1fffc"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("blt", "$t0,$t1,2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("blt", "$t0,$t1,.+2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("blt", "$t0,$t1,1-."), ErrorKind::UnsupportedForm);
        assert_eq!(
            Mnemonic::Syscall
                .encode_alu(&[], &mut Vec::new(), &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            Mnemonic::Nop
                .encode_control_pseudo(&[], &mut Vec::new(), &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            Mnemonic::Nop
                .encode_mem_sys_fp(&[], &mut Vec::new(), &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn symbolic_branches_relocate_the_branch_word() {
        let branch = super::encode_with_relocs("beq", "$t0,$t1,target").unwrap();
        assert_eq!(branch.bytes, [0x11, 0x09, 0xff, 0xff]);
        let relocation = branch.relocations.first().unwrap();
        assert_eq!(
            (relocation.kind, relocation.offset, relocation.addend),
            (RelocKind::Pc16, 0, 0)
        );
        let pseudo = super::encode_with_relocs("bge", "$t0,$t1,target-4").unwrap();
        assert_eq!(pseudo.bytes, [1, 9, 8, 0x2a, 0x10, 0x20, 0xff, 0xfe]);
        let relocation = pseudo.relocations.first().unwrap();
        assert_eq!(
            (relocation.kind, relocation.offset, relocation.addend),
            (RelocKind::Pc16, 4, -4)
        );
    }

    #[test]
    fn jumps_branches_rotr_relocs_and_helpers() {
        assert_eq!(super::encode("j", "4").unwrap(), vec![0x08, 0, 0, 1]);
        assert_eq!(
            super::encode("j", "-4").unwrap(),
            vec![0x0b, 0xff, 0xff, 0xff]
        );
        assert_eq!(super::encode("jal", "4").unwrap(), vec![0x0c, 0, 0, 1]);
        assert_eq!(
            super::encode("beq", "$t0,$t1,0").unwrap(),
            vec![0x11, 0x09, 0xff, 0xff]
        );
        assert_eq!(
            super::encode("beq", "$t0,$t1,8").unwrap(),
            vec![0x11, 0x09, 0, 3]
        );
        assert_eq!(
            super::encode("bne", "$s0,$s1,16").unwrap(),
            vec![0x16, 0x11, 0, 7]
        );
        assert_eq!(
            super::encode("rotr", "$2,$3,1").unwrap(),
            [0x00, 0x23, 0x10, 0x42]
        );
        assert_eq!(
            super::encode("beq", "$t0,$t1,.").unwrap(),
            [0x11, 0x09, 0xff, 0xff]
        );
        assert_eq!(
            super::encode("beq", "$t0,$t1,.+8").unwrap(),
            [0x11, 0x09, 0x00, 0x01]
        );
        assert_eq!(
            super::encode("beq", "$t0,$t1,4+.").unwrap(),
            [0x11, 0x09, 0x00, 0x00]
        );
        assert_eq!(err("beq", "$t0,$t1,1-."), ErrorKind::UnsupportedForm);
        assert_eq!(err("beq", "$t0,$t1,.+."), ErrorKind::UnsupportedForm);
        assert_eq!(err("beq", "$t0,$t1,.+2"), ErrorKind::ImmediateOutOfRange);

        let encoded = super::encode_with_relocs("j", "target+4").unwrap();
        assert_eq!(encoded.bytes, vec![0x08, 0, 0, 1]);
        let req = encoded.relocations.first().unwrap();
        assert_eq!(req.kind, RelocKind::Mips26);
        assert_eq!(req.symbol, "target");
        assert_eq!(req.addend, 4);
        assert_eq!(first_reloc("j", "4+target").addend, 4);
        let jal = super::encode_with_relocs("jal", "target-4").unwrap();
        assert_eq!(jal.bytes, vec![0x0f, 0xff, 0xff, 0xff]);
        assert_eq!(jal.relocations.first().unwrap().addend, -4);
        assert_eq!(super::encode_with_relocs("j", "4").unwrap().relocations, []);
        assert_eq!(
            super::encode_with_relocs("nop", "").unwrap().relocations,
            []
        );

        assert_eq!(
            super::encode("jalr", "$t9").unwrap(),
            vec![0x03, 0x20, 0xf8, 0x09]
        );
        assert_eq!(err("jalr", "$ra"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jalr", "$t0,$t0"), ErrorKind::UnsupportedForm);

        assert_eq!(
            super::encode("li", "$t0,-1").unwrap(),
            vec![0x24, 0x08, 0xff, 0xff]
        );
        assert_eq!(
            super::encode("li", "$t0,0x8000").unwrap(),
            vec![0x34, 0x08, 0x80, 0x00]
        );
        assert_eq!(err("addiu", "$t0,$t1,sym"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lw", "$t0,sym($sp)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("li", "$t0,sym"), ErrorKind::UnsupportedForm);
        assert_eq!(
            super::encode("addiu", "$t0,$t1,1/0").unwrap(),
            super::encode("addiu", "$t0,$t1,1").unwrap()
        );
        assert_eq!(
            super::encode("lw", "$t0,($sp)").unwrap(),
            super::encode("lw", "$t0,0($sp)").unwrap()
        );

        assert_eq!(Mnemonic::from_name("nop"), Some(Mnemonic::Nop));
        assert!(Mnemonic::from_name("frob").is_none());
        assert_eq!(shift_amount(0).unwrap(), 0);
        assert_eq!(shift_amount(31).unwrap(), 31);
        assert_eq!(imm16_signed(-1).unwrap(), 0xffff);
        assert_eq!(low16(-1), 0xffff);
        assert_eq!(eval_const(&Expr::Integer(7)).unwrap(), 7);
        let span = Span::new(FileId::from_raw(0), 0, 1);
        let expr = Expr::reloc(
            String::from("mips26"),
            Expr::Symbol {
                name: String::from("callee"),
                span,
            },
            span,
        );
        assert_eq!(super::symbol_ref(&expr).unwrap().0, "callee");
    }
}

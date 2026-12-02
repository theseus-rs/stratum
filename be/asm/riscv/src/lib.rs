#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod codec16;
mod codec32;
mod tables;

use alloc::string::String;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, TableProvenance, TargetBackend,
};
use stratum_oir::Architecture;

use crate::alloc_prelude::{Vec, vec};
pub use crate::tables::INSTRUCTIONS;
use crate::tables::UNIQUE_REGULAR_NAMES;

const RM_DYN: u8 = 7;

/// Total number of instruction forms exposed by the RISC-V backend.
pub const INSTRUCTION_FORMS: usize = UNIQUE_REGULAR_NAMES + codec32::ALIAS_NAMES.len() + 2;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "RISC-V International Instruction Set Manual (public-specification)",
        license: "Copyrighted official specification (RISC-V International; CC-BY-4.0; bare hardware encoding facts only)",
        baseline: "riscv-isa-release-4c5188d-2026-12-04 (2026-12-04; https://github.com/riscv/riscv-isa-manual/releases/download/riscv-isa-release-4c5188d-2026-12-04/riscv-spec.pdf; PDF SHA-256 ad2d0f0ad9c8864f4a1d7277883fad5782336b540aa6bd6047a50a13b32ce801); 909 ratified RV32/RV64/C/V/Z* instruction assignments",
    },
    TableProvenance {
        source: "Stratum first-party RISC-V backend and encoding tables",
        license: "Apache-2.0 OR MIT",
        baseline: "Clean-room first-party RISC-V ISA table selectors, legality filtering, operand validation, and raw 16/32/48+-bit preservation",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "vector_lane",
    "predicate",
    "mask",
    "condition_code",
    "target_specific",
    "opaque",
];

/// Family metadata (aliases, modes, features, and provenance) for RISC-V.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Riscv,
    aliases: &["riscv32", "riscv64", "riscv64gc", "riscv64gcv"],
    modes: &["rv32", "rv64"],
    features: &[
        "i",
        "m",
        "a",
        "f",
        "d",
        "q",
        "c",
        "v",
        "zba",
        "zbb",
        "zbc",
        "zbs",
        "zbkb",
        "zbkc",
        "zbkx",
        "zknd",
        "zkne",
        "zknh",
        "zksed",
        "zksh",
        "zvbb",
        "zvbc",
        "zvkb",
        "zvkg",
        "zvkned",
        "zvknha",
        "zvknhb",
        "zvksed",
        "zvksh",
        "zfh",
        "zfhmin",
        "zfbfmin",
        "zvfbfmin",
        "zvfbfwma",
        "zfa",
        "zcb",
        "zcmp",
        "zcmt",
        "zicond",
        "zicbo",
        "zicsr",
        "zifencei",
        "zihintpause",
        "zihintntl",
        "zacas",
        "zabha",
        "zalasr",
        "zawrs",
        "zicfiss",
        "system",
        "s",
        "h",
        "svinval",
        "sdext",
        "smrnmi",
        "ssctr",
        "raw",
    ],
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized RISC-V assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Riscv
    }

    /// Returns the number of modeled instruction forms in this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the static `FamilyMetadata` for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new RISC-V [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Xlen {
    X32,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XlenReq {
    Any,
    X32,
    X64,
}

impl XlenReq {
    pub(crate) const fn accepts(self, xlen: Xlen) -> bool {
        match self {
            Self::Any => true,
            Self::X32 => matches!(xlen, Xlen::X32),
            Self::X64 => matches!(xlen, Xlen::X64),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterClass {
    Gpr,
    Fpr,
    Vpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form32 {
    Zero,
    Fence,
    U,
    Jal,
    Jalr,
    Branch,
    Load,
    Store,
    Imm12,
    Shift5,
    Shift6,
    Reg3,
    Reg2,
    CsrReg,
    CsrImm,
    SysFenceOpt,
    SysFenceReq,
    HLoad,
    HStore,
    Cbo,
    Lr,
    Amo,
    ZalasrLoad,
    ZalasrStore,
    CryptoBs,
    CryptoRnum,
    FpLoad,
    FpStore,
    FpR4,
    FpBinRm,
    FpBin,
    FpCmp,
    FpUnaryFfRm,
    FpUnaryGfRm,
    FpUnaryFgRm,
    FpUnaryGf,
    FpUnaryFg,
    FpFli,
    FpPair,
    VecVsetvli,
    VecVsetivli,
    VecVsetvl,
    VecVv,
    VecVvNoVm,
    VecVx,
    VecVxNoVm,
    VecVf,
    VecVfNoVm,
    VecViSimm,
    VecViSimmNoVm,
    VecViZimm,
    VecViZimmNoVm,
    VecViZimm6,
    VecUnary,
    VecUnaryNoVm,
    VecMvVv,
    VecMvVx,
    VecMvVf,
    VecMvVi,
    VecMvXv,
    VecMvFv,
    VecMaskRd,
    VecVid,
    VecUnitLoad,
    VecUnitStore,
    VecWholeLoad,
    VecWholeStore,
    VecStrideLoad,
    VecStrideStore,
    VecIdxLoad,
    VecIdxStore,
    ZicfissPush,
    ZicfissPopchk,
    ZicfissRdp,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OpDef32 {
    pub(crate) mnemonic: &'static str,
    pub(crate) xlen: XlenReq,
    pub(crate) match_bits: u32,
    pub(crate) mask: u32,
    pub(crate) form: Form32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form16 {
    CZero,
    CAddi4spn,
    CLw,
    CFlw,
    CLd,
    CFld,
    CSw,
    CFsw,
    CSd,
    CFsd,
    CLbu,
    CLh,
    CSb,
    CSh,
    CAddi,
    CAddiw,
    CLi,
    CAddi16sp,
    CLui,
    CShiftPrime5,
    CShiftPrime6,
    CSlli5,
    CSlli6,
    CAndi,
    CAluPrime,
    CUnaryPrime,
    CJump,
    CBranch,
    CLwsp,
    CFlwsp,
    CLdsp,
    CFldsp,
    CSwsp,
    CFswsp,
    CSdsp,
    CFsdsp,
    CJr,
    CMvAdd,
    CZcmpPushPop,
    CZcmpMv,
    CZcmtJalt,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OpDef16 {
    pub(crate) mnemonic: &'static str,
    pub(crate) xlen: XlenReq,
    pub(crate) match_bits: u16,
    pub(crate) mask: u16,
    pub(crate) form: Form16,
    pub(crate) zcmp_zcmt: bool,
}

/// # Errors
/// Returns an error if the instruction cannot be encoded for the target RISC-V mode.
pub fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    if let Some(encoding) = &instruction.encoding {
        return Ok(encoding.bytes.clone());
    }
    let mnemonic = module.resolve(instruction.mnemonic)?;
    if mnemonic == "c.insn" {
        return Ok(raw_u16(module, &instruction.operands, "riscv c.insn")?
            .to_le_bytes()
            .to_vec());
    }
    if mnemonic == "insn" {
        if let [Operand::TargetSpecific { kind, fields }] = instruction.operands.as_slice()
            && module.resolve(*kind)? == "bytes"
        {
            return raw_instruction_bytes(module, fields);
        }
        return Ok(raw_u32(module, &instruction.operands, "riscv insn")?
            .to_le_bytes()
            .to_vec());
    }
    let xlen = xlen(module)?;
    if (mnemonic.starts_with("c.") || mnemonic.starts_with("cm."))
        && let Some(halfword) =
            codec16::encode_halfword(module, xlen, mnemonic, &instruction.operands)?
    {
        return Ok(halfword.to_le_bytes().to_vec());
    }
    let word = codec32::encode_word(module, xlen, mnemonic, &instruction.operands)?;
    Ok(word.to_le_bytes().to_vec())
}

/// # Errors
/// Returns an error if the RISC-V target or symbol table fails while decoding.
pub fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(first) = bytes.get(..2) else {
        return Ok(None);
    };
    let halfword = u16::from_le_bytes(
        first
            .try_into()
            .ok()
            .ok_or(Error::Malformed("riscv instruction parcel"))?,
    );
    let len = instruction_length(halfword);
    let Some(slice) = bytes.get(..len) else {
        return Ok(None);
    };
    if len == 2 {
        if let Ok(xlen) = xlen(module)
            && let Some(decoded) = codec16::decode_halfword(module, xlen, halfword)?
        {
            return Ok(Some(decoded));
        }
        return decoded_raw16(module, halfword);
    }
    if len == 4 {
        let word = u32::from_le_bytes(
            slice
                .try_into()
                .ok()
                .ok_or(Error::Malformed("riscv instruction word"))?,
        );
        if let Ok(xlen) = xlen(module)
            && let Some(decoded) = codec32::decode_word(module, xlen, word)?
        {
            return Ok(Some(decoded));
        }
        return decoded_raw32(module, word);
    }
    decoded_raw(module, slice, len)
}

const fn instruction_length(first_halfword: u16) -> usize {
    if (first_halfword & 0b11) != 0b11 {
        return 2;
    }
    if (first_halfword & 0b1_1100) != 0b1_1100 {
        return 4;
    }
    if (first_halfword & 0b10_0000) == 0 {
        return 6;
    }
    if (first_halfword & 0b100_0000) == 0 {
        return 8;
    }
    let nnn = ((first_halfword >> 12) & 0b111) as usize;
    10 + (nnn * 2)
}

pub(crate) fn decoded(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    word: u32,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: word.to_le_bytes().to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, 4)))
}

pub(crate) fn decoded16(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    halfword: u16,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: halfword.to_le_bytes().to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, 2)))
}

fn decoded_raw16(module: &mut AsmModule, halfword: u16) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern("c.insn")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(halfword))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: halfword.to_le_bytes().to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, 2)))
}

fn decoded_raw32(module: &mut AsmModule, word: u32) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern("insn")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: word.to_le_bytes().to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, 4)))
}

fn decoded_raw(
    module: &mut AsmModule,
    bytes: &[u8],
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern("insn")?;
    let kind = module.intern("bytes")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands.push(Operand::TargetSpecific {
        kind,
        fields: bytes
            .iter()
            .map(|byte| Operand::Immediate(Expr::Integer(i128::from(*byte))))
            .collect(),
    });
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes.to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, len)))
}

pub(crate) fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Unsupported("missing instruction operand"))
}

pub(crate) fn expect_operands(
    operands: &[Operand],
    expected: usize,
    context: &'static str,
) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Unsupported(context))
    }
}

pub(crate) fn expect_operands_between(
    operands: &[Operand],
    min: usize,
    max: usize,
    context: &'static str,
) -> Result<()> {
    if operands.len() >= min && operands.len() <= max {
        Ok(())
    } else {
        Err(Error::Unsupported(context))
    }
}

pub(crate) fn register_operand(
    module: &AsmModule,
    operand: &Operand,
    class: RegisterClass,
) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("expected register operand"));
    };
    register_number(module, register, class)
}

fn register_number(module: &AsmModule, register: &Register, class: RegisterClass) -> Result<u8> {
    if let Some(actual_class) = register.class {
        let expected_class = match class {
            RegisterClass::Gpr => "gpr",
            RegisterClass::Fpr => "fpr",
            RegisterClass::Vpr => "vpr",
        };
        if module.resolve(actual_class)? != expected_class {
            return Err(Error::Unsupported("riscv register class"));
        }
    }
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("register"))?;
        if index >= 32 {
            return Err(Error::ValueOutOfRange("register"));
        }
        return Ok(index);
    }
    let name = module.resolve(register.name)?;
    let number = match class {
        RegisterClass::Gpr => gpr_number(name),
        RegisterClass::Fpr => fpr_number(name),
        RegisterClass::Vpr => numbered_register(name, 'v'),
    };
    number.ok_or(Error::Unsupported("register name"))
}

fn gpr_number(name: &str) -> Option<u8> {
    match name {
        "zero" => Some(0),
        "ra" => Some(1),
        "sp" => Some(2),
        "gp" => Some(3),
        "tp" => Some(4),
        "t0" => Some(5),
        "t1" => Some(6),
        "t2" => Some(7),
        "s0" | "fp" => Some(8),
        "s1" => Some(9),
        "a0" => Some(10),
        "a1" => Some(11),
        "a2" => Some(12),
        "a3" => Some(13),
        "a4" => Some(14),
        "a5" => Some(15),
        "a6" => Some(16),
        "a7" => Some(17),
        "s2" => Some(18),
        "s3" => Some(19),
        "s4" => Some(20),
        "s5" => Some(21),
        "s6" => Some(22),
        "s7" => Some(23),
        "s8" => Some(24),
        "s9" => Some(25),
        "s10" => Some(26),
        "s11" => Some(27),
        "t3" => Some(28),
        "t4" => Some(29),
        "t5" => Some(30),
        "t6" => Some(31),
        _ => numbered_register(name, 'x').or_else(|| numbered_register(name, 'r')),
    }
}

fn fpr_number(name: &str) -> Option<u8> {
    match name {
        "ft0" => Some(0),
        "ft1" => Some(1),
        "ft2" => Some(2),
        "ft3" => Some(3),
        "ft4" => Some(4),
        "ft5" => Some(5),
        "ft6" => Some(6),
        "ft7" => Some(7),
        "fs0" => Some(8),
        "fs1" => Some(9),
        "fa0" => Some(10),
        "fa1" => Some(11),
        "fa2" => Some(12),
        "fa3" => Some(13),
        "fa4" => Some(14),
        "fa5" => Some(15),
        "fa6" => Some(16),
        "fa7" => Some(17),
        "fs2" => Some(18),
        "fs3" => Some(19),
        "fs4" => Some(20),
        "fs5" => Some(21),
        "fs6" => Some(22),
        "fs7" => Some(23),
        "fs8" => Some(24),
        "fs9" => Some(25),
        "fs10" => Some(26),
        "fs11" => Some(27),
        "ft8" => Some(28),
        "ft9" => Some(29),
        "ft10" => Some(30),
        "ft11" => Some(31),
        _ => numbered_register(name, 'f'),
    }
}

fn numbered_register(name: &str, prefix: char) -> Option<u8> {
    let rest = name.strip_prefix(prefix)?;
    let value = rest.parse::<u8>().ok()?;
    if value < 32 { Some(value) } else { None }
}

pub(crate) fn register(module: &mut AsmModule, index: u8, class: RegisterClass) -> Result<Operand> {
    Ok(Operand::Register(register_value(module, index, class)?))
}

fn register_value(module: &mut AsmModule, index: u8, class: RegisterClass) -> Result<Register> {
    let (prefix, class_name) = match class {
        RegisterClass::Gpr => ("x", "gpr"),
        RegisterClass::Fpr => ("f", "fpr"),
        RegisterClass::Vpr => ("v", "vpr"),
    };
    let mut name = String::from(prefix);
    push_u8_decimal(&mut name, index);
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class_name)?),
        index: Some(u16::from(index)),
    })
}

pub(crate) fn memory(
    module: &mut AsmModule,
    base: u8,
    displacement: i128,
    class: RegisterClass,
) -> Result<Operand> {
    let base = register_value(module, base, class)?;
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(displacement)),
    }))
}

pub(crate) fn memory_operand(
    module: &AsmModule,
    operand: &Operand,
    base_class: RegisterClass,
) -> Result<(u8, i128)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("expected memory operand"));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("riscv indexed memory"));
    }
    let base = memory
        .base
        .as_ref()
        .ok_or(Error::Unsupported("riscv memory without base"))?;
    let base = register_number(module, base, base_class)?;
    let displacement = match &memory.displacement {
        Some(expr) => eval_absolute(expr)?,
        None => 0,
    };
    Ok((base, displacement))
}

pub(crate) fn signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    signed_field(immediate_value(module, operand)?, bits, what)
}

pub(crate) fn unsigned_immediate(
    module: &AsmModule,
    operand: &Operand,
    max: u32,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand)?;
    let value = u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))?;
    if value <= max {
        Ok(value)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn raw_u16(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u16> {
    expect_operands(operands, 1, what)?;
    let value = immediate_value(module, operand(operands, 0)?)?;
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn raw_u32(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let value = immediate_value(module, operand(operands, 0)?)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn raw_instruction_bytes(module: &AsmModule, fields: &[Operand]) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(fields.len());
    for field in fields {
        let value = immediate_value(module, field)?;
        bytes.push(
            u8::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("riscv raw instruction byte"))?,
        );
    }
    let first = bytes
        .get(..2)
        .ok_or(Error::Malformed("riscv raw instruction width"))?;
    let halfword = u16::from_le_bytes(
        first
            .try_into()
            .ok()
            .ok_or(Error::Malformed("riscv raw instruction width"))?,
    );
    if instruction_length(halfword) != bytes.len() || bytes.len() <= 4 {
        return Err(Error::Malformed("riscv raw instruction width"));
    }
    Ok(bytes)
}

pub(crate) fn u_immediate(module: &AsmModule, operand: &Operand) -> Result<u32> {
    unsigned_immediate(module, operand, 0x000f_ffff, "u immediate")
}

pub(crate) fn branch_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand)?;
    if value % 2 != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    signed_field(value, bits, what)
}

pub(crate) fn immediate_value(_module: &AsmModule, operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_absolute(expr),
        _ => Err(Error::Unsupported("expected immediate operand")),
    }
}

pub(crate) fn signed_field(value: i128, bits: u8, what: &'static str) -> Result<u32> {
    let min = -(1_i128 << (u32::from(bits) - 1));
    let max = (1_i128 << (u32::from(bits) - 1)) - 1;
    if value < min || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << u32::from(bits)) - 1;
    u32::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn eval_absolute(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = eval_absolute(expr)?;
            match op {
                stratum_asm::UnaryOp::Neg => value
                    .checked_neg()
                    .ok_or(Error::ValueOutOfRange("riscv expression negation")),
                stratum_asm::UnaryOp::BitNot => Ok(!value),
                stratum_asm::UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = eval_absolute(lhs)?;
            let rhs = eval_absolute(rhs)?;
            match op {
                stratum_asm::BinaryOp::Add => lhs
                    .checked_add(rhs)
                    .ok_or(Error::ValueOutOfRange("riscv expression addition")),
                stratum_asm::BinaryOp::Sub => lhs
                    .checked_sub(rhs)
                    .ok_or(Error::ValueOutOfRange("riscv expression subtraction")),
                stratum_asm::BinaryOp::Mul => lhs
                    .checked_mul(rhs)
                    .ok_or(Error::ValueOutOfRange("riscv expression multiplication")),
                stratum_asm::BinaryOp::Div => lhs
                    .checked_div(rhs)
                    .ok_or(Error::Malformed("division by zero")),
                stratum_asm::BinaryOp::Rem => lhs
                    .checked_rem(rhs)
                    .ok_or(Error::Malformed("remainder by zero")),
                stratum_asm::BinaryOp::BitAnd => Ok(lhs & rhs),
                stratum_asm::BinaryOp::BitOr => Ok(lhs | rhs),
                stratum_asm::BinaryOp::BitXor => Ok(lhs ^ rhs),
                stratum_asm::BinaryOp::Shl => checked_shift(lhs, rhs, true),
                stratum_asm::BinaryOp::Shr => checked_shift(lhs, rhs, false),
                stratum_asm::BinaryOp::Eq => Ok(if lhs == rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Ne => Ok(if lhs == rhs { 0 } else { -1 }),
                stratum_asm::BinaryOp::Lt => Ok(if lhs < rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Gt => Ok(if lhs > rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Le => Ok(if lhs <= rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Ge => Ok(if lhs >= rhs { -1 } else { 0 }),
            }
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("non-absolute riscv expression"))
        }
    }
}

fn checked_shift(value: i128, shift: i128, left: bool) -> Result<i128> {
    let shift = u32::try_from(shift).map_err(|_| Error::ValueOutOfRange("shift"))?;
    if left {
        value
            .checked_shl(shift)
            .ok_or(Error::ValueOutOfRange("left shift"))
    } else {
        value
            .checked_shr(shift)
            .ok_or(Error::ValueOutOfRange("right shift"))
    }
}

fn xlen(module: &AsmModule) -> Result<Xlen> {
    if let Some(spec) = module.target().spec {
        return match spec.arch {
            Architecture::Riscv32 => Ok(Xlen::X32),
            Architecture::Riscv64 => Ok(Xlen::X64),
            _ => Err(Error::Unsupported("riscv target spec")),
        };
    }
    if let Some(mode) = module.target().mode {
        return match module.resolve(mode)? {
            "rv32" | "riscv32" => Ok(Xlen::X32),
            "rv64" | "riscv64" => Ok(Xlen::X64),
            _ => Err(Error::Unsupported("riscv mode")),
        };
    }
    Err(Error::Unsupported("riscv target width"))
}

pub(crate) fn require_xlen(required: XlenReq, xlen: Xlen, _mnemonic: &str) -> Result<()> {
    if required.accepts(xlen) {
        Ok(())
    } else {
        Err(Error::Unsupported("riscv xlen"))
    }
}

pub(crate) fn split_aqrl(mnemonic: &str) -> (&str, bool, bool) {
    if let Some(base) = mnemonic.strip_suffix(".aqrl") {
        (base, true, true)
    } else if let Some(base) = mnemonic.strip_suffix(".aq") {
        (base, true, false)
    } else if let Some(base) = mnemonic.strip_suffix(".rl") {
        (base, false, true)
    } else {
        (mnemonic, false, false)
    }
}

pub(crate) fn aqrl_name(base: &str, aq: bool, rl: bool) -> String {
    let mut out = String::from(base);
    match (aq, rl) {
        (true, true) => out.push_str(".aqrl"),
        (true, false) => out.push_str(".aq"),
        (false, true) => out.push_str(".rl"),
        (false, false) => {}
    }
    out
}

pub(crate) fn rounding_mode(
    module: &AsmModule,
    operands: &[Operand],
    base_len: usize,
) -> Result<u8> {
    if operands.len() == base_len {
        return Ok(RM_DYN);
    }
    let operand = operand(operands, base_len)?;
    let rm = match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => u8::try_from(eval_absolute(expr)?)
            .map_err(|_| Error::ValueOutOfRange("rounding mode"))?,
        Operand::Opaque(symbol) | Operand::ConditionCode(symbol) => {
            rm_from_name(module.resolve(*symbol)?).ok_or(Error::Unsupported("rounding mode"))?
        }
        Operand::TargetSpecific { kind, fields } if module.resolve(*kind)? == "rm" => {
            let field = fields
                .first()
                .ok_or(Error::Unsupported("rounding mode operand"))?;
            return rounding_mode(module, core::slice::from_ref(field), 0);
        }
        _ => return Err(Error::Unsupported("rounding mode operand")),
    };
    if valid_rm(rm) {
        Ok(rm)
    } else {
        Err(Error::ValueOutOfRange("rounding mode"))
    }
}

pub(crate) const fn valid_rm(rm: u8) -> bool {
    matches!(rm, 0..=4 | 7)
}

fn rm_from_name(name: &str) -> Option<u8> {
    match name {
        "rne" => Some(0),
        "rtz" => Some(1),
        "rdn" => Some(2),
        "rup" => Some(3),
        "rmm" => Some(4),
        "dyn" => Some(7),
        _ => None,
    }
}

const fn rm_name(rm: u8) -> Option<&'static str> {
    match rm {
        0 => Some("rne"),
        1 => Some("rtz"),
        2 => Some("rdn"),
        3 => Some("rup"),
        4 => Some("rmm"),
        _ => None,
    }
}

pub(crate) fn push_rm_operand(
    module: &mut AsmModule,
    operands: &mut Vec<Operand>,
    rm: u8,
) -> Result<()> {
    if rm == RM_DYN {
        return Ok(());
    }
    let name = rm_name(rm).ok_or(Error::ValueOutOfRange("rounding mode"))?;
    operands.push(Operand::TargetSpecific {
        kind: module.intern("rm")?,
        fields: vec![Operand::Opaque(module.intern(name)?)],
    });
    Ok(())
}

pub(crate) fn fence_mask(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let value = u8::try_from(eval_absolute(expr)?)
                .map_err(|_| Error::ValueOutOfRange("fence mask"))?;
            if value <= 0x0f {
                Ok(value)
            } else {
                Err(Error::ValueOutOfRange("fence mask"))
            }
        }
        Operand::Opaque(symbol) | Operand::ConditionCode(symbol) => {
            fence_mask_name(module.resolve(*symbol)?).ok_or(Error::Unsupported("fence mask"))
        }
        Operand::TargetSpecific { kind, fields }
            if module.resolve(*kind)? == "pred" || module.resolve(*kind)? == "succ" =>
        {
            let field = fields.first().ok_or(Error::Unsupported("fence mask"))?;
            fence_mask(module, field)
        }
        _ => Err(Error::Unsupported("fence mask")),
    }
}

fn fence_mask_name(name: &str) -> Option<u8> {
    let mut mask = 0_u8;
    for ch in name.chars() {
        match ch {
            'i' => mask |= 0b1000,
            'o' => mask |= 0b0100,
            'r' => mask |= 0b0010,
            'w' => mask |= 0b0001,
            _ => return None,
        }
    }
    Some(mask)
}

fn push_u8_decimal(out: &mut String, value: u8) {
    if value >= 10 {
        out.push(char::from(b'0' + (value / 10)));
    }
    out.push(char::from(b'0' + (value % 10)));
}

pub(crate) const fn rd(word: u32) -> u8 {
    ((word >> 7) & 0x1f) as u8
}

pub(crate) const fn rs1(word: u32) -> u8 {
    ((word >> 15) & 0x1f) as u8
}

pub(crate) const fn rs2(word: u32) -> u8 {
    ((word >> 20) & 0x1f) as u8
}

pub(crate) fn sign_extend(value: u32, bits: u8) -> i128 {
    let sign = 1_i128 << (u32::from(bits) - 1);
    let mask = (1_i128 << u32::from(bits)) - 1;
    let value = i128::from(value) & mask;
    if value & sign == 0 {
        value
    } else {
        value - (1_i128 << u32::from(bits))
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_lines,
    reason = "RISC-V exhaustive table and boundary tests are comprehensive"
)]
mod tests {
    use super::*;
    use crate::tables::{
        ASSIGNMENTS_16_COUNT, ASSIGNMENTS_32_COUNT, OPS_16, OPS_32, SPEC_RELEASE_TAG, SPEC_SHA256,
    };
    use alloc::boxed::Box;
    use alloc::collections::{BTreeMap, BTreeSet};
    use stratum_asm::{AsmTarget, BinaryOp, UnaryOp};
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr $(,)?) => {
            $result.expect("test helper expected Ok")
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            $option.expect("test helper expected Some")
        };
    }

    fn module32() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::riscv32())
    }

    fn module64() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::riscv64())
    }

    fn module64_zcmp() -> AsmModule {
        let mut module = module64();
        let zcmp = must!(module.intern("zcmp"));
        module.target_mut().features.push(zcmp);
        module
    }

    fn reg_value(module: &mut AsmModule, name: &str, index: u16) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: Some(must!(module.intern("gpr"))),
            index: Some(index),
        }
    }

    fn reg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(reg_value(module, name, index))
    }

    fn freg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: Some(must!(module.intern("fpr"))),
            index: Some(index),
        })
    }

    fn vreg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: Some(must!(module.intern("vpr"))),
            index: Some(index),
        })
    }

    fn named_reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: None,
            index: None,
        }
    }

    fn mem(module: &mut AsmModule, base: &str, index: u16, displacement: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(reg_value(module, base, index)),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(displacement)),
        })
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn opaque(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Opaque(must!(module.intern(name)))
    }

    fn mask_op(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Mask(must!(module.intern(name)))
    }

    fn condition(module: &mut AsmModule, name: &str) -> Operand {
        Operand::ConditionCode(must!(module.intern(name)))
    }

    fn target_operand(module: &mut AsmModule, kind: &str, field: Operand) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(kind)),
            fields: vec![field],
        }
    }

    fn encode_bytes(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        must!(encode_instruction(module, &instruction))
    }

    fn enc(
        module: &mut AsmModule,
        mnemonic: &str,
        build: impl FnOnce(&mut AsmModule) -> Vec<Operand>,
    ) -> Vec<u8> {
        let operands = build(module);
        encode_bytes(module, mnemonic, operands)
    }

    fn try_encode_bytes(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> Result<Vec<u8>> {
        let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
        instruction.operands = operands;
        encode_instruction(module, &instruction)
    }

    fn try_enc(
        module: &mut AsmModule,
        mnemonic: &str,
        build: impl FnOnce(&mut AsmModule) -> Vec<Operand>,
    ) -> Result<Vec<u8>> {
        let operands = build(module);
        try_encode_bytes(module, mnemonic, operands)
    }

    fn assert_decode_encode_round_trip(module: &mut AsmModule, bytes: &[u8], expected_len: usize) {
        let (mut instruction, len) = some!(must!(decode_instruction(module, bytes)));
        assert_eq!(len, expected_len);
        assert_eq!(must!(encode_instruction(module, &instruction)), bytes);
        let encoding = some!(instruction.encoding.take());
        assert!(encoding.canonical);
        assert_eq!(encoding.bytes, bytes);
        assert_eq!(must!(encode_instruction(module, &instruction)), bytes);
    }

    #[test]
    fn clean_tables_are_completely_implemented_and_cache_free() {
        assert_eq!(SPEC_RELEASE_TAG, "riscv-isa-release-4c5188d-2026-12-04");
        assert_eq!(SPEC_SHA256.len(), 64);
        assert_eq!(OPS_32.len(), ASSIGNMENTS_32_COUNT);
        assert_eq!(OPS_16.len(), ASSIGNMENTS_16_COUNT);
        assert!(OPS_32.len() >= 835);
        assert!(OPS_16.len() >= 68);
        assert!(OPS_32.len() + OPS_16.len() >= 903);
        assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);

        let mut m32 = module32();
        let mut m64 = module64();
        let mut m64_zcmp = module64_zcmp();
        let mut names = BTreeSet::new();

        // Verify pairwise disjointness of all 32-bit definitions within each XLEN.
        for (i, a) in OPS_32.iter().enumerate() {
            assert_eq!(a.match_bits & a.mask, a.match_bits, "{}", a.mnemonic);
            if a.mnemonic.strip_suffix(".aq").is_some() {
                assert_eq!(a.form, Form32::ZalasrLoad, "{}", a.mnemonic);
            }
            if a.mnemonic.strip_suffix(".rl").is_some() {
                assert_eq!(a.form, Form32::ZalasrStore, "{}", a.mnemonic);
            }
            if a.mnemonic == "fcvtmod.w.d" {
                assert_eq!(a.mask & 0x0000_7000, 0x0000_7000);
                assert_eq!(a.match_bits & 0x0000_7000, 0x0000_1000);
            }
            names.insert(a.mnemonic);
            for b in OPS_32.get(i + 1..).unwrap_or(&[]) {
                let xlen_overlap = a.xlen == b.xlen
                    || matches!(a.xlen, XlenReq::Any)
                    || matches!(b.xlen, XlenReq::Any);
                if xlen_overlap && (a.mnemonic, b.mnemonic) != ("sspopchk", "ssrdp") {
                    let common = a.mask & b.mask;
                    assert_ne!(
                        a.match_bits & common,
                        b.match_bits & common,
                        "overlapping 32-bit forms: {} and {}",
                        a.mnemonic,
                        b.mnemonic
                    );
                }
            }
        }

        for def in OPS_32 {
            let widths: &[Xlen] = match def.xlen {
                XlenReq::Any => &[Xlen::X32, Xlen::X64],
                XlenReq::X32 => &[Xlen::X32],
                XlenReq::X64 => &[Xlen::X64],
            };
            // Choose a legal non-zero fill for variable bits (rm=0, rnum=3, aq=0, rl=0, nf=0, vm=1)
            let fill = (1_u32 << 7) | (2_u32 << 15) | (3_u32 << 20) | (1_u32 << 25);
            let word = match def.form {
                Form32::Fence => def.match_bits,
                Form32::Zero if def.mnemonic == "fence.i" => def.match_bits,
                Form32::ZicfissPush => def.match_bits | (1_u32 << 20),
                Form32::ZicfissPopchk => def.match_bits | (1_u32 << 15),
                Form32::ZicfissRdp => def.match_bits | (1_u32 << 7),
                _ => {
                    let mut w = def.match_bits | (fill & !def.mask);
                    if matches!(
                        def.form,
                        Form32::Lr | Form32::Amo | Form32::ZalasrLoad | Form32::ZalasrStore
                    ) {
                        w &= !((1 << 26) | (1 << 25));
                        w |= def.match_bits & ((1 << 26) | (1 << 25));
                    }
                    if matches!(
                        def.form,
                        Form32::VecUnitLoad
                            | Form32::VecUnitStore
                            | Form32::VecStrideLoad
                            | Form32::VecStrideStore
                            | Form32::VecIdxLoad
                            | Form32::VecIdxStore
                    ) {
                        w &= !(0x7 << 29);
                    }
                    w
                }
            };
            for x in widths {
                let module = if matches!(x, Xlen::X32) {
                    &mut m32
                } else {
                    &mut m64
                };
                let (mut inst, len) = some!(must!(decode_instruction(module, &word.to_le_bytes())));
                assert_eq!(len, 4, "{}", def.mnemonic);
                assert_eq!(must!(module.resolve(inst.mnemonic)), def.mnemonic);
                inst.encoding = None;
                assert_eq!(
                    must!(encode_instruction(module, &inst)),
                    word.to_le_bytes(),
                    "{}",
                    def.mnemonic
                );
            }
        }

        for def in OPS_16 {
            assert_eq!(
                def.match_bits & def.mask,
                def.match_bits,
                "{}",
                def.mnemonic
            );
            names.insert(def.mnemonic);
            let widths: &[Xlen] = match def.xlen {
                XlenReq::Any => &[Xlen::X32, Xlen::X64],
                XlenReq::X32 => &[Xlen::X32],
                XlenReq::X64 => &[Xlen::X64],
            };
            let hw = match def.mnemonic {
                "c.addi4spn" => def.match_bits | (1_u16 << 5) | (1_u16 << 2),
                "c.addi16sp" => def.match_bits | (1_u16 << 2),
                "c.lui" => def.match_bits | (3_u16 << 7) | (1_u16 << 2),
                "cm.push" | "cm.pop" | "cm.popretz" | "cm.popret" => {
                    def.match_bits | (4_u16 << 4) | (1_u16 << 2)
                }
                "cm.mvsa01" => def.match_bits | (1_u16 << 7) | (2_u16 << 2),
                "cm.jt" => def.match_bits | (5_u16 << 2),
                "cm.jalt" => def.match_bits | (33_u16 << 2),
                _ => def.match_bits | (((1_u16 << 7) | (2_u16 << 2)) & !def.mask),
            };
            for x in widths {
                let module = if def.zcmp_zcmt {
                    &mut m64_zcmp
                } else if matches!(x, Xlen::X32) {
                    &mut m32
                } else {
                    &mut m64
                };
                let (mut inst, len) = some!(must!(decode_instruction(module, &hw.to_le_bytes())));
                assert_eq!(len, 2, "{}", def.mnemonic);
                assert_eq!(must!(module.resolve(inst.mnemonic)), def.mnemonic);
                inst.encoding = None;
                assert_eq!(
                    must!(encode_instruction(module, &inst)),
                    hw.to_le_bytes(),
                    "{}",
                    def.mnemonic
                );
            }
        }

        assert_eq!(names.len(), UNIQUE_REGULAR_NAMES);
        assert_eq!(
            INSTRUCTION_FORMS,
            UNIQUE_REGULAR_NAMES + codec32::ALIAS_NAMES.len() + 2
        );
    }

    #[test]
    fn total_first_parcel_and_32bit_selector_spaces_round_trip_cache_free() {
        let mut m32 = module32();
        let mut m64 = module64();
        let mut m64_zcmp = module64_zcmp();
        let mut length_counts = BTreeMap::new();

        for halfword in 0_u16..=u16::MAX {
            let length = instruction_length(halfword);
            let mut bytes = halfword.to_le_bytes().to_vec();
            while bytes.len() < length {
                bytes.push(0xa5);
            }
            assert_decode_encode_round_trip(&mut m64, &bytes, length);
            if length == 2 {
                assert_decode_encode_round_trip(&mut m32, &bytes, 2);
                if (halfword & 0xe003) == 0xa002 {
                    assert_decode_encode_round_trip(&mut m64_zcmp, &bytes, 2);
                }
            }
            *length_counts.entry(length).or_insert(0_usize) += 1;
        }
        assert_eq!(length_counts.get(&2), Some(&49_152));
        assert_eq!(length_counts.get(&4), Some(&14_336));
        assert_eq!(length_counts.get(&6), Some(&1_024));
        assert_eq!(length_counts.get(&8), Some(&512));
        for length in (10_usize..=24).step_by(2) {
            assert_eq!(length_counts.get(&length), Some(&64), "{length}");
        }

        let mut checked = 0_usize;
        for major in 0_u32..32 {
            if (major & 0b111) == 0b111 {
                continue;
            }
            let opcode = (major << 2) | 0b11;
            for funct3 in 0_u32..8 {
                for funct7 in 0_u32..128 {
                    let word = (funct7 << 25)
                        | (3_u32 << 20)
                        | (2_u32 << 15)
                        | (funct3 << 12)
                        | (1_u32 << 7)
                        | opcode;
                    assert_decode_encode_round_trip(&mut m32, &word.to_le_bytes(), 4);
                    assert_decode_encode_round_trip(&mut m64, &word.to_le_bytes(), 4);
                    checked += 2;
                }
            }
        }
        assert_eq!(checked, 57_344);
    }

    #[test]
    fn metadata_aliases_special_forms_and_vector_segments_work() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Riscv);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);

        let mut m64 = module64();
        let mut m32 = module32();
        let nop = Instruction::new(0, must!(m64.intern("nop")));
        assert_eq!(must!(b.encode_instruction(&m64, &nop)), [0x13, 0, 0, 0]);
        let (dec_nop, dec_len) = some!(must!(b.decode_instruction(&mut m64, &[0x13, 0, 0, 0])));
        assert_eq!(dec_len, 4);
        assert_eq!(must!(m64.resolve(dec_nop.mnemonic)), "nop");

        // Aliases and hints
        for alias in [
            "nop",
            "fence.tso",
            "pause",
            "ntl.p1",
            "ntl.pall",
            "ntl.s1",
            "ntl.all",
        ] {
            let bytes = encode_bytes(&mut m64, alias, Vec::new());
            assert_eq!(bytes.len(), 4);
            assert_decode_encode_round_trip(&mut m64, &bytes, 4);
        }
        for pf in ["prefetch.i", "prefetch.r", "prefetch.w"] {
            let op = mem(&mut m64, "x1", 1, 64);
            let bytes = encode_bytes(&mut m64, pf, vec![op]);
            assert_eq!(bytes.len(), 4);
            let bad = mem(&mut m64, "x1", 1, 7);
            assert!(try_encode_bytes(&mut m64, pf, vec![bad]).is_err());
        }
        let zext_h_64 = enc(&mut m64, "zext.h", |m| {
            vec![reg(m, "a0", 10), reg(m, "a1", 11)]
        });
        assert_eq!(zext_h_64, 0x0805_c53b_u32.to_le_bytes());
        let zext_h_32 = enc(&mut m32, "zext.h", |m| {
            vec![reg(m, "a0", 10), reg(m, "a1", 11)]
        });
        assert_eq!(zext_h_32, 0x0805_c533_u32.to_le_bytes());
        let zext_w = enc(&mut m64, "zext.w", |m| {
            vec![reg(m, "a0", 10), reg(m, "a1", 11)]
        });
        assert_eq!(zext_w, 0x0805_853b_u32.to_le_bytes());
        assert!(
            try_enc(&mut m32, "zext.w", |m| vec![
                reg(m, "a0", 10),
                reg(m, "a1", 11)
            ])
            .is_err()
        );

        // Fence forms
        assert_eq!(
            encode_bytes(&mut m64, "fence", Vec::new()),
            0x0ff0_000f_u32.to_le_bytes()
        );
        assert_decode_encode_round_trip(&mut m64, &0x0ff0_000f_u32.to_le_bytes(), 4);
        let fb = enc(&mut m64, "fence", |m| {
            let p = opaque(m, "iorw");
            let sf = condition(m, "rw");
            let s = target_operand(m, "succ", sf);
            vec![p, s]
        });
        assert_decode_encode_round_trip(&mut m64, &fb, 4);
        assert_decode_encode_round_trip(&mut m64, &0x0010_000f_u32.to_le_bytes(), 4);
        assert_decode_encode_round_trip(&mut m64, &0x1000_000f_u32.to_le_bytes(), 4);
        assert_decode_encode_round_trip(&mut m64, &0x0010_100f_u32.to_le_bytes(), 4);

        // JAL / JALR variants
        let b = encode_bytes(&mut m64, "jal", vec![imm(4)]);
        assert_decode_encode_round_trip(&mut m64, &b, 4);
        let b = enc(&mut m64, "jal", |m| vec![reg(m, "x5", 5), imm(-4)]);
        assert_decode_encode_round_trip(&mut m64, &b, 4);
        assert!(try_encode_bytes(&mut m64, "jal", Vec::new()).is_err());
        let b = enc(&mut m64, "jalr", |m| vec![mem(m, "x1", 1, 0)]);
        assert_decode_encode_round_trip(&mut m64, &b, 4);
        let b = enc(&mut m64, "jalr", |m| {
            vec![reg(m, "x5", 5), mem(m, "x1", 1, 4)]
        });
        assert_decode_encode_round_trip(&mut m64, &b, 4);
        let b = enc(&mut m64, "jalr", |m| {
            vec![reg(m, "x5", 5), reg(m, "x1", 1), imm(8)]
        });
        assert_decode_encode_round_trip(&mut m64, &b, 4);
        assert!(try_encode_bytes(&mut m64, "jalr", Vec::new()).is_err());

        // System fence optional vs required
        let sf0 = encode_bytes(&mut m64, "sfence.vma", Vec::new());
        assert_decode_encode_round_trip(&mut m64, &sf0, 4);
        let sf2 = enc(&mut m64, "sfence.vma", |m| {
            vec![reg(m, "x1", 1), reg(m, "x2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &sf2, 4);
        assert!(try_encode_bytes(&mut m64, "sinval.vma", Vec::new()).is_err());

        // AMO / LR / Zalasr suffixes
        for suffix in ["", ".aq", ".rl", ".aqrl"] {
            let mut n1 = String::from("lr.w");
            n1.push_str(suffix);
            let b1 = enc(&mut m64, &n1, |m| vec![reg(m, "x1", 1), mem(m, "x2", 2, 0)]);
            assert_decode_encode_round_trip(&mut m64, &b1, 4);

            let mut n2 = String::from("amoadd.d");
            n2.push_str(suffix);
            let b2 = enc(&mut m64, &n2, |m| {
                vec![reg(m, "x1", 1), reg(m, "x3", 3), mem(m, "x2", 2, 0)]
            });
            assert_decode_encode_round_trip(&mut m64, &b2, 4);
        }
        for name in ["lb.aq", "lb.aqrl", "sb.rl", "sb.aqrl"] {
            let b = enc(&mut m64, name, |m| {
                vec![reg(m, "x1", 1), mem(m, "x2", 2, 0)]
            });
            assert_decode_encode_round_trip(&mut m64, &b, 4);
        }

        // Vector mask & segmented loads/stores
        let vmasked = enc(&mut m64, "vadd.vv", |m| {
            vec![
                vreg(m, "v1", 1),
                vreg(m, "v2", 2),
                vreg(m, "v3", 3),
                mask_op(m, "v0.t"),
            ]
        });
        assert_decode_encode_round_trip(&mut m64, &vmasked, 4);
        let vror = enc(&mut m64, "vror.vi", |m| {
            vec![vreg(m, "v1", 1), vreg(m, "v2", 2), imm(45), opaque(m, "v0")]
        });
        assert_decode_encode_round_trip(&mut m64, &vror, 4);
        for name in ["vlseg3e8.v", "vsseg4e16.v"] {
            let b = enc(&mut m64, name, |m| {
                vec![vreg(m, "v1", 1), mem(m, "x2", 2, 0), mask_op(m, "v0.t")]
            });
            assert_decode_encode_round_trip(&mut m64, &b, 4);
        }
        for name in ["vlsseg2e32.v", "vssseg2e64.v"] {
            let b = enc(&mut m64, name, |m| {
                vec![vreg(m, "v1", 1), mem(m, "x2", 2, 0), reg(m, "x3", 3)]
            });
            assert_decode_encode_round_trip(&mut m64, &b, 4);
        }
        for name in [
            "vluxseg2ei8.v",
            "vsuxseg2ei8.v",
            "vloxseg5ei16.v",
            "vsoxseg5ei16.v",
        ] {
            let b = enc(&mut m64, name, |m| {
                vec![vreg(m, "v1", 1), mem(m, "x2", 2, 0), vreg(m, "v3", 3)]
            });
            assert_decode_encode_round_trip(&mut m64, &b, 4);
        }
        let vno = enc(&mut m64, "vadc.vvm", |m| {
            vec![vreg(m, "v1", 1), vreg(m, "v2", 2), vreg(m, "v3", 3)]
        });
        assert_decode_encode_round_trip(&mut m64, &vno, 4);
        let vsimm = enc(&mut m64, "vadc.vim", |m| {
            vec![vreg(m, "v1", 1), vreg(m, "v2", 2), imm(-5)]
        });
        assert_decode_encode_round_trip(&mut m64, &vsimm, 4);
        let vun = enc(&mut m64, "vmv1r.v", |m| {
            vec![vreg(m, "v1", 1), vreg(m, "v2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &vun, 4);
        let vmv = enc(&mut m64, "vfmv.v.f", |m| {
            vec![vreg(m, "v1", 1), freg(m, "f2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &vmv, 4);
        let vmf = enc(&mut m64, "vfmv.f.s", |m| {
            vec![freg(m, "f1", 1), vreg(m, "v2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &vmf, 4);
        let vcpop = enc(&mut m64, "vcpop.m", |m| {
            vec![reg(m, "x1", 1), vreg(m, "v2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &vcpop, 4);
        let vid = enc(&mut m64, "vid.v", |m| {
            vec![vreg(m, "v1", 1), mask_op(m, "v0.t")]
        });
        assert_decode_encode_round_trip(&mut m64, &vid, 4);

        // FP rounding modes & reserved rm
        for rm_name in ["rne", "rtz", "rdn", "rup", "rmm", "dyn"] {
            let b = enc(&mut m64, "fadd.s", |m| {
                let rm_inner = opaque(m, rm_name);
                let rm = target_operand(m, "rm", rm_inner);
                vec![freg(m, "f1", 1), freg(m, "f2", 2), freg(m, "f3", 3), rm]
            });
            assert_decode_encode_round_trip(&mut m64, &b, 4);
        }
        // Reserved rm=5 on FpR4, FpBinRm, FpUnaryFfRm
        assert_decode_encode_round_trip(&mut m64, &0x0020_d0c3_u32.to_le_bytes(), 4);
        assert_decode_encode_round_trip(&mut m64, &0x0020_d0d3_u32.to_le_bytes(), 4);
        assert_decode_encode_round_trip(&mut m64, &0x5800_d0d3_u32.to_le_bytes(), 4);
        // Reserved rnum=11 on aes64ks1i
        assert_decode_encode_round_trip(&mut m64, &0x31b1_1093_u32.to_le_bytes(), 4);
    }

    #[test]
    fn compressed_boundaries_and_error_paths_are_covered() {
        let mut m32 = module32();
        let mut m64 = module64();
        let mut m64_zcmp = module64_zcmp();

        // Widthless / mode / invalid target paths
        assert!(must!(decode_instruction(&mut m64, &[])).is_none());
        assert!(must!(decode_instruction(&mut m64, &[0x03, 0x00])).is_none());
        let mut widthless = AsmModule::new(AsmTarget::new(IsaFamily::Riscv));
        assert_decode_encode_round_trip(&mut widthless, &[0x01, 0x00], 2);
        assert_decode_encode_round_trip(&mut widthless, &[0x0b, 0x00, 0x00, 0x00], 4);
        assert!(try_encode_bytes(&mut widthless, "nop", Vec::new()).is_err());

        let mut mode32 = AsmModule::new(AsmTarget::new(IsaFamily::Riscv));
        mode32.target_mut().mode = Some(must!(mode32.intern("rv32")));
        assert_eq!(
            encode_bytes(&mut mode32, "nop", Vec::new()),
            [0x13, 0, 0, 0]
        );
        let mut mode64 = AsmModule::new(AsmTarget::new(IsaFamily::Riscv));
        mode64.target_mut().mode = Some(must!(mode64.intern("rv64")));
        assert_eq!(
            encode_bytes(&mut mode64, "nop", Vec::new()),
            [0x13, 0, 0, 0]
        );
        let mut bad_mode = AsmModule::new(AsmTarget::new(IsaFamily::Riscv));
        bad_mode.target_mut().mode = Some(must!(bad_mode.intern("rv128")));
        assert!(try_encode_bytes(&mut bad_mode, "nop", Vec::new()).is_err());
        let mut wrong_arch = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert!(try_encode_bytes(&mut wrong_arch, "nop", Vec::new()).is_err());

        // Raw c.insn / insn edge cases
        assert_eq!(
            encode_bytes(&mut m64, "c.insn", vec![imm(0x0001)]),
            [0x01, 0x00]
        );
        assert_eq!(
            encode_bytes(&mut m64, "insn", vec![imm(0x0000_000b)]),
            [0x0b, 0, 0, 0]
        );
        assert!(try_encode_bytes(&mut m64, "c.insn", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode_bytes(&mut m64, "insn", vec![imm(0x1_0000_0000)]).is_err());
        assert!(
            try_enc(&mut m64, "insn", |m| vec![target_operand(
                m,
                "bytes",
                imm(0x01)
            )])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "insn", |m| vec![Operand::TargetSpecific {
                kind: must!(m.intern("bytes")),
                fields: vec![imm(0x1f), imm(0x00), imm(0x01), imm(0x02)],
            }])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "insn", |m| vec![target_operand(
                m,
                "other",
                imm(0)
            )])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "insn", |m| vec![target_operand(
                m,
                "bytes",
                imm(256)
            )])
            .is_err()
        );

        // XLEN mismatches (both 16-bit and 32-bit)
        assert!(
            try_enc(&mut m32, "addw", |m| vec![
                reg(m, "x1", 1),
                reg(m, "x2", 2),
                reg(m, "x3", 3)
            ])
            .is_err()
        );
        assert!(try_encode_bytes(&mut m64, "c.jal", vec![imm(4)]).is_err());
        assert!(
            try_enc(&mut m32, "c.ld", |m| vec![
                reg(m, "x8", 8),
                mem(m, "x9", 9, 0)
            ])
            .is_err()
        );
        assert!(try_encode_bytes(&mut m64, "unknown.op", Vec::new()).is_err());
        assert!(try_encode_bytes(&mut m64, "c.unknown", Vec::new()).is_err());
        assert!(try_encode_bytes(&mut m64, "vlseg9e8.v", Vec::new()).is_err());
        assert!(try_encode_bytes(&mut m64, "vlseg2m.v", Vec::new()).is_err());

        // 16-bit error boundaries
        assert!(try_enc(&mut m64, "c.addi4spn", |m| vec![reg(m, "x1", 1), imm(4)]).is_err());
        assert!(try_enc(&mut m64, "c.addi4spn", |m| vec![reg(m, "x8", 8), imm(0)]).is_err());
        assert!(try_enc(&mut m64, "c.addi4spn", |m| vec![reg(m, "x8", 8), imm(3)]).is_err());
        assert!(try_enc(&mut m64, "c.addi", |m| vec![reg(m, "x0", 0), imm(1)]).is_err());
        assert!(try_enc(&mut m64, "c.addi", |m| vec![reg(m, "x1", 1), imm(0)]).is_err());
        assert!(try_encode_bytes(&mut m64, "c.addi16sp", vec![imm(0)]).is_err());
        assert!(try_encode_bytes(&mut m64, "c.addi16sp", vec![imm(4)]).is_err());
        assert!(try_enc(&mut m64, "c.lui", |m| vec![reg(m, "x2", 2), imm(1)]).is_err());
        assert!(try_enc(&mut m64, "c.lui", |m| vec![reg(m, "x1", 1), imm(0)]).is_err());
        assert!(try_enc(&mut m64, "c.srli", |m| vec![reg(m, "x8", 8), imm(0)]).is_err());
        assert!(try_enc(&mut m32, "c.srli", |m| vec![reg(m, "x8", 8), imm(32)]).is_err());
        assert!(try_enc(&mut m64, "c.slli", |m| vec![reg(m, "x1", 1), imm(0)]).is_err());
        assert!(try_enc(&mut m32, "c.slli", |m| vec![reg(m, "x1", 1), imm(32)]).is_err());
        assert!(try_encode_bytes(&mut m64, "c.j", vec![imm(3)]).is_err());
        assert!(try_enc(&mut m64, "c.beqz", |m| vec![reg(m, "x8", 8), imm(3)]).is_err());
        assert!(
            try_enc(&mut m64, "c.lwsp", |m| vec![
                reg(m, "x1", 1),
                mem(m, "x3", 3, 0)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "c.ldsp", |m| vec![
                reg(m, "x0", 0),
                mem(m, "x2", 2, 0)
            ])
            .is_err()
        );
        assert!(try_encode_bytes(&mut m64_zcmp, "cm.push", vec![imm(3), imm(0)]).is_err());
        assert!(try_encode_bytes(&mut m64_zcmp, "cm.mvsa01", vec![imm(1), imm(1)]).is_err());

        // 32-bit error boundaries
        assert!(
            try_enc(&mut m64, "hlv.w", |m| vec![
                reg(m, "x1", 1),
                mem(m, "x2", 2, 4)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "beq", |m| vec![
                reg(m, "x1", 1),
                reg(m, "x2", 2),
                imm(3)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "addi", |m| vec![
                reg(m, "x1", 1),
                reg(m, "x2", 2),
                imm(2048)
            ])
            .is_err()
        );
        assert!(try_enc(&mut m64, "lui", |m| vec![reg(m, "x1", 1), imm(-1)]).is_err());
        assert!(try_enc(&mut m64, "lui", |m| vec![reg(m, "x1", 1), imm(0x10_0000)]).is_err());
        assert!(
            try_enc(&mut m64, "vadd.vv", |m| vec![
                vreg(m, "v1", 1),
                vreg(m, "v2", 2),
                vreg(m, "v3", 3),
                mask_op(m, "v1.t")
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "vadd.vv", |m| vec![
                vreg(m, "v1", 1),
                vreg(m, "v2", 2),
                vreg(m, "v3", 3),
                imm(0)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "fadd.s", |m| vec![
                freg(m, "f1", 1),
                freg(m, "f2", 2),
                freg(m, "f3", 3),
                imm(5)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "fadd.s", |m| vec![
                freg(m, "f1", 1),
                freg(m, "f2", 2),
                freg(m, "f3", 3),
                opaque(m, "bad")
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "fadd.s", |m| vec![
                freg(m, "f1", 1),
                freg(m, "f2", 2),
                freg(m, "f3", 3),
                reg(m, "x1", 1)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "fadd.s", |m| {
                let empty_rm = Operand::TargetSpecific {
                    kind: must!(m.intern("rm")),
                    fields: Vec::new(),
                };
                vec![
                    freg(m, "f1", 1),
                    freg(m, "f2", 2),
                    freg(m, "f3", 3),
                    empty_rm,
                ]
            })
            .is_err()
        );
        assert!(try_enc(&mut m64, "fadd.s", |m| vec![freg(m, "f1", 1)]).is_err());
        assert!(try_encode_bytes(&mut m64, "fence", vec![imm(16), imm(0)]).is_err());
        assert!(try_enc(&mut m64, "fence", |m| vec![opaque(m, "z"), imm(0)]).is_err());
        assert!(try_enc(&mut m64, "fence", |m| vec![reg(m, "x1", 1), imm(0)]).is_err());
        assert!(
            try_enc(&mut m64, "fence", |m| {
                let empty_pred = Operand::TargetSpecific {
                    kind: must!(m.intern("pred")),
                    fields: Vec::new(),
                };
                vec![empty_pred, imm(0)]
            })
            .is_err()
        );
        assert!(try_encode_bytes(&mut m64, "fence", vec![imm(1)]).is_err());

        // Register / memory / expression helpers
        for name in [
            "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "fp", "s1", "a0", "a1", "a2",
            "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10",
            "s11", "t3", "t4", "t5", "t6", "x0", "x31", "r5",
        ] {
            assert!(gpr_number(name).is_some(), "{name}");
        }
        assert!(gpr_number("x32").is_none());
        for name in [
            "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1",
            "fa2", "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7",
            "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11", "f0", "f31",
        ] {
            assert!(fpr_number(name).is_some(), "{name}");
        }
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                Operand::Register(named_reg(m, "a0")),
                Operand::Register(named_reg(m, "a1")),
                Operand::Register(named_reg(m, "a2")),
            ])
            .is_ok()
        );
        assert!(
            try_enc(&mut m64, "fadd.s", |m| vec![
                Operand::Register(named_reg(m, "fa0")),
                Operand::Register(named_reg(m, "fa1")),
                Operand::Register(named_reg(m, "fa2")),
            ])
            .is_ok()
        );
        assert!(
            try_enc(&mut m64, "vadd.vv", |m| vec![
                Operand::Register(named_reg(m, "v0")),
                Operand::Register(named_reg(m, "v1")),
                Operand::Register(named_reg(m, "v2")),
            ])
            .is_ok()
        );
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                Operand::Register(named_reg(m, "nope")),
                reg(m, "x1", 1),
                reg(m, "x2", 2)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                freg(m, "f1", 1),
                reg(m, "x1", 1),
                reg(m, "x2", 2)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                imm(1),
                reg(m, "x1", 1),
                reg(m, "x2", 2)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                reg(m, "x32", 32),
                reg(m, "x1", 1),
                reg(m, "x2", 2)
            ])
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "add", |m| vec![
                reg(m, "x300", 300),
                reg(m, "x1", 1),
                reg(m, "x2", 2)
            ])
            .is_err()
        );
        assert!(try_enc(&mut m64, "lw", |m| vec![reg(m, "x1", 1), imm(0)]).is_err());
        assert!(
            try_enc(&mut m64, "lw", |m| {
                let indexed_mem = Operand::Memory(MemoryOperand {
                    base: Some(reg_value(m, "x1", 1)),
                    index: Some(reg_value(m, "x2", 2)),
                    scale: 1,
                    displacement: None,
                });
                vec![reg(m, "x1", 1), indexed_mem]
            })
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "lw", |m| {
                let baseless_mem = Operand::Memory(MemoryOperand {
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: None,
                });
                vec![reg(m, "x1", 1), baseless_mem]
            })
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "lw", |m| {
                let nodisp_mem = Operand::Memory(MemoryOperand {
                    base: Some(reg_value(m, "x1", 1)),
                    index: None,
                    scale: 1,
                    displacement: None,
                });
                vec![reg(m, "x1", 1), nodisp_mem]
            })
            .is_ok()
        );

        // Expression evaluator coverage
        let exprs = [
            Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::Integer(5)),
            },
            Expr::Unary {
                op: UnaryOp::BitNot,
                expr: Box::new(Expr::Integer(5)),
            },
            Expr::Unary {
                op: UnaryOp::LogicalNot,
                expr: Box::new(Expr::Integer(0)),
            },
            Expr::Binary {
                op: BinaryOp::Add,
                lhs: Box::new(Expr::Integer(3)),
                rhs: Box::new(Expr::Integer(4)),
            },
            Expr::Binary {
                op: BinaryOp::Sub,
                lhs: Box::new(Expr::Integer(7)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Mul,
                lhs: Box::new(Expr::Integer(3)),
                rhs: Box::new(Expr::Integer(4)),
            },
            Expr::Binary {
                op: BinaryOp::Div,
                lhs: Box::new(Expr::Integer(9)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Rem,
                lhs: Box::new(Expr::Integer(9)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::BitAnd,
                lhs: Box::new(Expr::Integer(7)),
                rhs: Box::new(Expr::Integer(3)),
            },
            Expr::Binary {
                op: BinaryOp::BitOr,
                lhs: Box::new(Expr::Integer(4)),
                rhs: Box::new(Expr::Integer(1)),
            },
            Expr::Binary {
                op: BinaryOp::BitXor,
                lhs: Box::new(Expr::Integer(5)),
                rhs: Box::new(Expr::Integer(3)),
            },
            Expr::Binary {
                op: BinaryOp::Shl,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(3)),
            },
            Expr::Binary {
                op: BinaryOp::Shr,
                lhs: Box::new(Expr::Integer(8)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Eq,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Eq,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(3)),
            },
            Expr::Binary {
                op: BinaryOp::Ne,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Ne,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(3)),
            },
            Expr::Binary {
                op: BinaryOp::Lt,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Lt,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(1)),
            },
            Expr::Binary {
                op: BinaryOp::Gt,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(1)),
            },
            Expr::Binary {
                op: BinaryOp::Gt,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Le,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Le,
                lhs: Box::new(Expr::Integer(3)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Ge,
                lhs: Box::new(Expr::Integer(2)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Ge,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(2)),
            },
        ];
        for e in exprs {
            assert!(eval_absolute(&e).is_ok());
        }
        let err_exprs = [
            Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::Integer(i128::MIN)),
            },
            Expr::Binary {
                op: BinaryOp::Add,
                lhs: Box::new(Expr::Integer(i128::MAX)),
                rhs: Box::new(Expr::Integer(1)),
            },
            Expr::Binary {
                op: BinaryOp::Sub,
                lhs: Box::new(Expr::Integer(i128::MIN)),
                rhs: Box::new(Expr::Integer(1)),
            },
            Expr::Binary {
                op: BinaryOp::Mul,
                lhs: Box::new(Expr::Integer(i128::MAX)),
                rhs: Box::new(Expr::Integer(2)),
            },
            Expr::Binary {
                op: BinaryOp::Div,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(0)),
            },
            Expr::Binary {
                op: BinaryOp::Rem,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(0)),
            },
            Expr::Binary {
                op: BinaryOp::Shl,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(-1)),
            },
            Expr::Binary {
                op: BinaryOp::Shl,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(128)),
            },
            Expr::Binary {
                op: BinaryOp::Shr,
                lhs: Box::new(Expr::Integer(1)),
                rhs: Box::new(Expr::Integer(128)),
            },
            Expr::Symbol(must!(m64.intern("sym"))),
        ];
        for e in err_exprs {
            assert!(eval_absolute(&e).is_err());
        }
        assert!(operand(&[], 0).is_err());
        let r_op = reg(&mut m64, "x1", 1);
        assert!(immediate_value(&m64, &r_op).is_err());
        assert!(rm_name(5).is_none());
        assert!(rounding_mode(&m64, &[Operand::Immediate(Expr::Integer(256))], 0).is_err());
        assert!(fence_mask(&m64, &Operand::Immediate(Expr::Integer(256))).is_err());
        let mut dummy = Vec::new();
        assert!(push_rm_operand(&mut m64, &mut dummy, 5).is_err());
        assert!(require_xlen(XlenReq::X64, Xlen::X32, "addw").is_err());
        assert_eq!(codec32::ALIAS_NAMES.len(), 12);
    }

    #[test]
    fn zicfiss_zcmt_fcvtmod_and_remaining_branch_boundaries_are_covered() {
        let mut m64 = module64();
        let mut m64_zcmp = module64_zcmp();

        // codec16: scaled_uimm above-max and misaligned-in-range
        assert!(try_enc(&mut m64, "c.addi4spn", |m| vec![reg(m, "x8", 8), imm(1024)]).is_err());
        assert!(try_enc(&mut m64, "c.addi4spn", |m| vec![reg(m, "x8", 8), imm(5)]).is_err());

        // codec16: c.sspush / c.sspopchk explicit 1-operand register validation
        assert_eq!(
            enc(&mut m64, "c.sspush", |m| vec![reg(m, "ra", 1)]),
            0x6081_u16.to_le_bytes()
        );
        assert!(try_enc(&mut m64, "c.sspush", |m| vec![reg(m, "x2", 2)]).is_err());
        assert_eq!(
            enc(&mut m64, "c.sspopchk", |m| vec![reg(m, "t0", 5)]),
            0x6281_u16.to_le_bytes()
        );
        assert!(try_enc(&mut m64, "c.sspopchk", |m| vec![reg(m, "x1", 1)]).is_err());

        // codec16: c.lui with rd == 0
        assert!(try_enc(&mut m64, "c.lui", |m| vec![reg(m, "x0", 0), imm(1)]).is_err());

        // codec16: cm.jt / cm.jalt index boundaries
        assert!(try_encode_bytes(&mut m64_zcmp, "cm.jt", vec![imm(32)]).is_err());
        assert!(try_encode_bytes(&mut m64_zcmp, "cm.jalt", vec![imm(31)]).is_err());

        // codec16: decode non-zcmp non-c.fsdsp halfword when zcmp feature is enabled
        assert_decode_encode_round_trip(&mut m64_zcmp, &0x0001_u16.to_le_bytes(), 2);

        // codec32: unknown .aq / non-AMO .aq / unknown segmented vector base
        assert!(try_encode_bytes(&mut m64, "unknown.aq", Vec::new()).is_err());
        assert!(
            try_enc(&mut m64, "add.aq", |m| vec![
                reg(m, "x1", 1),
                reg(m, "x2", 2),
                reg(m, "x3", 3),
            ])
            .is_err()
        );
        assert!(try_encode_bytes(&mut m64, "vlseg2bogus.v", Vec::new()).is_err());

        // codec32: fcvtmod.w.d rounding mode enforcement (rtz required; non-rtz rejected on encode and raw on decode)
        let fcvtmod_ok = enc(&mut m64, "fcvtmod.w.d", |m| {
            vec![reg(m, "x1", 1), freg(m, "f2", 2), opaque(m, "rtz")]
        });
        assert_decode_encode_round_trip(&mut m64, &fcvtmod_ok, 4);
        assert!(
            try_enc(&mut m64, "fcvtmod.w.d", |m| vec![
                reg(m, "x1", 1),
                freg(m, "f2", 2),
                opaque(m, "rne"),
            ])
            .is_err()
        );
        assert_decode_encode_round_trip(&mut m64, &0xc280_0053_u32.to_le_bytes(), 4);

        // codec32: Zicfiss sspush / sspopchk / ssrdp encode & decode boundaries
        let sspush_t0 = enc(&mut m64, "sspush", |m| vec![reg(m, "t0", 5)]);
        assert_eq!(sspush_t0, 0xce50_4073_u32.to_le_bytes());
        assert_decode_encode_round_trip(&mut m64, &sspush_t0, 4);
        assert!(try_enc(&mut m64, "sspush", |m| vec![reg(m, "x2", 2)]).is_err());
        assert_decode_encode_round_trip(&mut m64, &0xce20_4073_u32.to_le_bytes(), 4);

        let sspopchk_t0 = enc(&mut m64, "sspopchk", |m| vec![reg(m, "t0", 5)]);
        assert_eq!(sspopchk_t0, 0xcdc2_c073_u32.to_le_bytes());
        assert_decode_encode_round_trip(&mut m64, &sspopchk_t0, 4);
        assert!(try_enc(&mut m64, "sspopchk", |m| vec![reg(m, "x2", 2)]).is_err());
        // rs1 == 0 and rd == 0 exercises both sspopchk (invalid rs1) and ssrdp (rd == 0) fallback to raw insn.
        assert_decode_encode_round_trip(&mut m64, &0xcdc0_4073_u32.to_le_bytes(), 4);

        assert!(try_enc(&mut m64, "ssrdp", |m| vec![reg(m, "x0", 0)]).is_err());

        // codec32: SysFenceOpt with rs1 == 0 and rs2 != 0
        let sf02 = enc(&mut m64, "sfence.vma", |m| {
            vec![reg(m, "x0", 0), reg(m, "x2", 2)]
        });
        assert_decode_encode_round_trip(&mut m64, &sf02, 4);

        // lib: expect_operands_between > max
        assert!(
            try_enc(&mut m64, "fadd.s", |m| vec![
                freg(m, "f1", 1),
                freg(m, "f2", 2),
                freg(m, "f3", 3),
                opaque(m, "rne"),
                imm(0),
            ])
            .is_err()
        );

        // lib: memory_operand with index == None and scale != 1
        assert!(
            try_enc(&mut m64, "lw", |m| {
                let scaled_mem = Operand::Memory(MemoryOperand {
                    base: Some(reg_value(m, "x1", 1)),
                    index: None,
                    scale: 2,
                    displacement: None,
                });
                vec![reg(m, "x1", 1), scaled_mem]
            })
            .is_err()
        );

        // lib: raw_instruction_bytes with matching length <= 4
        assert!(
            try_enc(&mut m64, "insn", |m| vec![Operand::TargetSpecific {
                kind: must!(m.intern("bytes")),
                fields: vec![imm(0x01), imm(0x00)],
            }])
            .is_err()
        );

        // lib: signed_field below min
        assert!(
            try_enc(&mut m64, "addi", |m| vec![
                reg(m, "x1", 1),
                reg(m, "x2", 2),
                imm(-2049),
            ])
            .is_err()
        );

        // lib: rounding_mode and fence_mask with unexpected TargetSpecific kind
        assert!(
            try_enc(&mut m64, "fadd.s", |m| {
                let inner = opaque(m, "rne");
                let bad_rm = target_operand(m, "other", inner);
                vec![freg(m, "f1", 1), freg(m, "f2", 2), freg(m, "f3", 3), bad_rm]
            })
            .is_err()
        );
        assert!(
            try_enc(&mut m64, "fence", |m| {
                let inner = opaque(m, "rw");
                let bad_mask = target_operand(m, "other", inner);
                vec![bad_mask, imm(0)]
            })
            .is_err()
        );
    }
}

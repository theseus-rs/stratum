#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 10;
const DOCUMENTED_FORMS: usize = 246;

/// Total number of instruction forms exposed by the Intel 8085 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_FORMS + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Intel 8085 neutral architecture facts; see docs/provenance/cleanroom/i8085.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room little-endian Intel 8085 ISA specification covering 246 structured opcode forms (including RIM and SIM) plus 10 raw preservation byte slots",
    },
    TableProvenance {
        source: "Stratum first-party Intel 8085 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/i8085.toml and docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &["base", "io", "interrupt", "raw"];

/// Representative fixed forms for callers that inspect checked-in smoke entries directly.
///
/// Completeness is supplied by the algorithmic codec, not by this small public smoke table.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xc9,
        mnemonic: "ret",
        operands: &[],
        little: &[0xc9],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x76,
        mnemonic: "hlt",
        operands: &[],
        little: &[0x76],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Intel 8085.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::I8085,
    aliases: &["i8085", "8085", "intel8085", "intel-8085"],
    modes: &["i8085", "8085"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Intel 8085 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::I8085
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
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        encode_instruction(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new Intel 8085 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reg8 {
    B,
    C,
    D,
    E,
    H,
    L,
    M,
    A,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pair {
    B,
    D,
    H,
    Sp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackPair {
    B,
    D,
    H,
    Psw,
}

#[derive(Debug, Clone, Copy)]
enum Pattern {
    None,
    Reg8(Reg8),
    Pair(Pair),
    StackPair(StackPair),
    Reg8Imm(Reg8),
    PairImm(Pair),
    Mov(Reg8, Reg8),
    AluReg(Reg8),
    AluImm,
    Addr16,
    Port,
    Rst(u8),
}

impl Pattern {
    const fn len(self) -> usize {
        match self {
            Self::None
            | Self::Reg8(_)
            | Self::Pair(_)
            | Self::StackPair(_)
            | Self::Mov(_, _)
            | Self::AluReg(_)
            | Self::Rst(_) => 1,
            Self::Reg8Imm(_) | Self::AluImm | Self::Port => 2,
            Self::PairImm(_) | Self::Addr16 => 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    opcode: u8,
    mnemonic: &'static str,
    pattern: Pattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    Yes,
    No,
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }
    for opcode in u8::MIN..=u8::MAX {
        let Some(def) = def_for_opcode(opcode) else {
            continue;
        };
        if !def.mnemonic.eq_ignore_ascii_case(mnemonic) {
            continue;
        }
        if let Some(bytes) = encode_with_def(module, def, operands)? {
            return Ok(bytes);
        }
    }
    Err(Error::Unsupported("i8085 instruction encoding"))
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    let Some(def) = def_for_opcode(opcode) else {
        return raw_instruction(module, opcode).map(Some);
    };
    let len = def.pattern.len();
    if bytes.len() < len {
        return Ok(None);
    }
    let operands = decode_operands(module, def, bytes)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

const fn def_for_opcode(opcode: u8) -> Option<OpDef> {
    let dst = reg8_from_bits((opcode >> 3) & 0x07);
    let src = reg8_from_bits(opcode & 0x07);
    let pair = pair_from_bits((opcode >> 4) & 0x03);
    let stack_pair = stack_pair_from_bits((opcode >> 4) & 0x03);
    let def = match opcode {
        0x00 => op(opcode, "nop", Pattern::None),
        value if value & 0xcf == 0x01 => op(opcode, "lxi", Pattern::PairImm(pair)),
        0x02 => op(opcode, "stax", Pattern::Pair(Pair::B)),
        0x12 => op(opcode, "stax", Pattern::Pair(Pair::D)),
        value if value & 0xcf == 0x03 => op(opcode, "inx", Pattern::Pair(pair)),
        value if value & 0xc7 == 0x04 => op(opcode, "inr", Pattern::Reg8(dst)),
        value if value & 0xc7 == 0x05 => op(opcode, "dcr", Pattern::Reg8(dst)),
        value if value & 0xc7 == 0x06 => op(opcode, "mvi", Pattern::Reg8Imm(dst)),
        0x07 => op(opcode, "rlc", Pattern::None),
        value if value & 0xcf == 0x09 => op(opcode, "dad", Pattern::Pair(pair)),
        0x0a => op(opcode, "ldax", Pattern::Pair(Pair::B)),
        0x1a => op(opcode, "ldax", Pattern::Pair(Pair::D)),
        value if value & 0xcf == 0x0b => op(opcode, "dcx", Pattern::Pair(pair)),
        0x0f => op(opcode, "rrc", Pattern::None),
        0x17 => op(opcode, "ral", Pattern::None),
        0x1f => op(opcode, "rar", Pattern::None),
        0x20 => op(opcode, "rim", Pattern::None),
        0x22 => op(opcode, "shld", Pattern::Addr16),
        0x27 => op(opcode, "daa", Pattern::None),
        0x2a => op(opcode, "lhld", Pattern::Addr16),
        0x2f => op(opcode, "cma", Pattern::None),
        0x30 => op(opcode, "sim", Pattern::None),
        0x32 => op(opcode, "sta", Pattern::Addr16),
        0x37 => op(opcode, "stc", Pattern::None),
        0x3a => op(opcode, "lda", Pattern::Addr16),
        0x3f => op(opcode, "cmc", Pattern::None),
        0x40..=0x7f => {
            if opcode == 0x76 {
                op(opcode, "hlt", Pattern::None)
            } else {
                op(opcode, "mov", Pattern::Mov(dst, src))
            }
        }
        0x80..=0x87 => op(opcode, "add", Pattern::AluReg(src)),
        0x88..=0x8f => op(opcode, "adc", Pattern::AluReg(src)),
        0x90..=0x97 => op(opcode, "sub", Pattern::AluReg(src)),
        0x98..=0x9f => op(opcode, "sbb", Pattern::AluReg(src)),
        0xa0..=0xa7 => op(opcode, "ana", Pattern::AluReg(src)),
        0xa8..=0xaf => op(opcode, "xra", Pattern::AluReg(src)),
        0xb0..=0xb7 => op(opcode, "ora", Pattern::AluReg(src)),
        0xb8..=0xbf => op(opcode, "cmp", Pattern::AluReg(src)),
        0xc0 => op(opcode, "rnz", Pattern::None),
        value if value & 0xcf == 0xc1 => op(opcode, "pop", Pattern::StackPair(stack_pair)),
        0xc2 => op(opcode, "jnz", Pattern::Addr16),
        0xc3 => op(opcode, "jmp", Pattern::Addr16),
        0xc4 => op(opcode, "cnz", Pattern::Addr16),
        value if value & 0xcf == 0xc5 => op(opcode, "push", Pattern::StackPair(stack_pair)),
        0xc6 => op(opcode, "adi", Pattern::AluImm),
        value if value & 0xc7 == 0xc7 => op(opcode, "rst", Pattern::Rst((opcode >> 3) & 0x07)),
        0xc8 => op(opcode, "rz", Pattern::None),
        0xc9 => op(opcode, "ret", Pattern::None),
        0xca => op(opcode, "jz", Pattern::Addr16),
        0xcc => op(opcode, "cz", Pattern::Addr16),
        0xcd => op(opcode, "call", Pattern::Addr16),
        0xce => op(opcode, "aci", Pattern::AluImm),
        0xd0 => op(opcode, "rnc", Pattern::None),
        0xd2 => op(opcode, "jnc", Pattern::Addr16),
        0xd3 => op(opcode, "out", Pattern::Port),
        0xd4 => op(opcode, "cnc", Pattern::Addr16),
        0xd6 => op(opcode, "sui", Pattern::AluImm),
        0xd8 => op(opcode, "rc", Pattern::None),
        0xda => op(opcode, "jc", Pattern::Addr16),
        0xdb => op(opcode, "in", Pattern::Port),
        0xdc => op(opcode, "cc", Pattern::Addr16),
        0xde => op(opcode, "sbi", Pattern::AluImm),
        0xe0 => op(opcode, "rpo", Pattern::None),
        0xe2 => op(opcode, "jpo", Pattern::Addr16),
        0xe3 => op(opcode, "xthl", Pattern::None),
        0xe4 => op(opcode, "cpo", Pattern::Addr16),
        0xe6 => op(opcode, "ani", Pattern::AluImm),
        0xe8 => op(opcode, "rpe", Pattern::None),
        0xe9 => op(opcode, "pchl", Pattern::None),
        0xea => op(opcode, "jpe", Pattern::Addr16),
        0xeb => op(opcode, "xchg", Pattern::None),
        0xec => op(opcode, "cpe", Pattern::Addr16),
        0xee => op(opcode, "xri", Pattern::AluImm),
        0xf0 => op(opcode, "rp", Pattern::None),
        0xf2 => op(opcode, "jp", Pattern::Addr16),
        0xf3 => op(opcode, "di", Pattern::None),
        0xf4 => op(opcode, "cp", Pattern::Addr16),
        0xf6 => op(opcode, "ori", Pattern::AluImm),
        0xf8 => op(opcode, "rm", Pattern::None),
        0xf9 => op(opcode, "sphl", Pattern::None),
        0xfa => op(opcode, "jm", Pattern::Addr16),
        0xfb => op(opcode, "ei", Pattern::None),
        0xfc => op(opcode, "cm", Pattern::Addr16),
        0xfe => op(opcode, "cpi", Pattern::AluImm),
        _ => return None,
    };
    Some(def)
}

const fn op(opcode: u8, mnemonic: &'static str, pattern: Pattern) -> OpDef {
    OpDef {
        opcode,
        mnemonic,
        pattern,
    }
}

fn encode_with_def(
    module: &AsmModule,
    def: OpDef,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    match def.pattern {
        Pattern::None => Ok(encode_no_operand(def.opcode, operands)),
        Pattern::Reg8(reg) => encode_unary_reg8(module, def.opcode, operands, reg),
        Pattern::Pair(pair) => encode_unary_pair(module, def.opcode, operands, pair),
        Pattern::StackPair(pair) => encode_unary_stack_pair(module, def.opcode, operands, pair),
        Pattern::Reg8Imm(reg) => encode_reg8_imm(module, def.opcode, operands, reg),
        Pattern::PairImm(pair) => encode_pair_imm(module, def.opcode, operands, pair),
        Pattern::Mov(dst, src) => encode_mov(module, def.opcode, operands, dst, src),
        Pattern::AluReg(src) => encode_alu_reg(module, def.opcode, operands, src),
        Pattern::AluImm => encode_unary_imm8(def.opcode, operands, "i8085 immediate"),
        Pattern::Addr16 => encode_unary_word(def.opcode, operands, "i8085 address"),
        Pattern::Port => encode_unary_port(def.opcode, operands),
        Pattern::Rst(vector) => encode_rst(def.opcode, operands, vector),
    }
}

fn decode_operands(module: &mut AsmModule, def: OpDef, bytes: &[u8]) -> Result<Vec<Operand>> {
    let operands = match def.pattern {
        Pattern::None => Vec::new(),
        Pattern::Reg8(reg) | Pattern::AluReg(reg) => vec![reg8_operand(module, reg)?],
        Pattern::Pair(pair) => vec![pair_operand(module, pair)?],
        Pattern::StackPair(pair) => vec![stack_pair_operand(module, pair)?],
        Pattern::Reg8Imm(reg) => vec![reg8_operand(module, reg)?, imm_operand(bytes, 1)?],
        Pattern::PairImm(pair) => vec![pair_operand(module, pair)?, imm16_operand(bytes, 1)?],
        Pattern::Mov(dst, src) => vec![reg8_operand(module, dst)?, reg8_operand(module, src)?],
        Pattern::AluImm | Pattern::Port => vec![imm_operand(bytes, 1)?],
        Pattern::Addr16 => vec![addr16_operand(bytes, 1)?],
        Pattern::Rst(vector) => vec![Operand::Immediate(Expr::Integer(i128::from(vector)))],
    };
    Ok(operands)
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("i8085 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "i8085 raw instruction")?;
        bytes.push(byte_value(value, "i8085 raw instruction")?);
    }
    Ok(bytes)
}

fn raw_instruction(module: &mut AsmModule, opcode: u8) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(opcode))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![opcode],
        canonical: true,
    });
    Ok((instruction, 1))
}

fn decoded_instruction(
    module: &mut AsmModule,
    def: OpDef,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(u32::from(def.opcode), module.intern(def.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("i8085 instruction length"))?
            .to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

fn encode_no_operand(opcode: u8, operands: &[Operand]) -> Option<Vec<u8>> {
    if operands.is_empty() {
        Some(vec![opcode])
    } else {
        None
    }
}

fn encode_unary_reg8(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    expected: Reg8,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if reg8_operand_matches(module, operand, expected)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_unary_pair(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    expected: Pair,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if pair_operand_matches(module, operand, expected)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_unary_stack_pair(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    expected: StackPair,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if stack_pair_operand_matches(module, operand, expected)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_reg8_imm(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    expected: Reg8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if reg8_operand_matches(module, lhs, expected)? == Match::No {
        return Ok(None);
    }
    let Some(value) = immediate_integer(rhs, "i8085 immediate")? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, byte_value(value, "i8085 immediate")?]))
}

fn encode_pair_imm(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    expected: Pair,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if pair_operand_matches(module, lhs, expected)? == Match::No {
        return Ok(None);
    }
    let Some(value) = operand_integer(rhs, "i8085 16-bit immediate")? else {
        return Ok(None);
    };
    Ok(Some(word_bytes(opcode, value, "i8085 16-bit immediate")?))
}

fn encode_mov(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    dst: Reg8,
    src: Reg8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if reg8_operand_matches(module, lhs, dst)? == Match::No
        || reg8_operand_matches(module, rhs, src)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_alu_reg(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    src: Reg8,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if reg8_operand_matches(module, operand, src)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_unary_imm8(
    opcode: u8,
    operands: &[Operand],
    what: &'static str,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    let Some(value) = immediate_integer(operand, what)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, byte_value(value, what)?]))
}

fn encode_unary_word(
    opcode: u8,
    operands: &[Operand],
    what: &'static str,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    let Some(value) = operand_integer(operand, what)? else {
        return Ok(None);
    };
    Ok(Some(word_bytes(opcode, value, what)?))
}

fn encode_unary_port(opcode: u8, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    let Some(value) = immediate_integer(operand, "i8085 port")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        unsigned_byte_value(value, "i8085 port")?,
    ]))
}

fn encode_rst(opcode: u8, operands: &[Operand], expected: u8) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    let Some(value) = immediate_integer(operand, "i8085 restart vector")? else {
        return Ok(None);
    };
    if !(0..=7).contains(&value) {
        return Err(Error::ValueOutOfRange("i8085 restart vector"));
    }
    let value = u8::try_from(value).unwrap_or(0);
    if value == expected {
        Ok(Some(vec![opcode]))
    } else {
        Ok(None)
    }
}

fn reg8_operand_matches(module: &AsmModule, operand: &Operand, expected: Reg8) -> Result<Match> {
    if expected == Reg8::M && memory_hl_matches(module, operand)? == Match::Yes {
        return Ok(Match::Yes);
    }
    let Operand::Register(register) = operand else {
        return Ok(Match::No);
    };
    let actual = reg8_kind(module, register)?;
    if actual == expected {
        Ok(Match::Yes)
    } else {
        Ok(Match::No)
    }
}

fn pair_operand_matches(module: &AsmModule, operand: &Operand, expected: Pair) -> Result<Match> {
    let Operand::Register(register) = operand else {
        return Ok(Match::No);
    };
    let actual = pair_kind(module, register)?;
    if actual == expected {
        Ok(Match::Yes)
    } else {
        Ok(Match::No)
    }
}

fn stack_pair_operand_matches(
    module: &AsmModule,
    operand: &Operand,
    expected: StackPair,
) -> Result<Match> {
    let Operand::Register(register) = operand else {
        return Ok(Match::No);
    };
    let actual = stack_pair_kind(module, register)?;
    if actual == expected {
        Ok(Match::Yes)
    } else {
        Ok(Match::No)
    }
}

fn memory_hl_matches(module: &AsmModule, operand: &Operand) -> Result<Match> {
    let Operand::Memory(memory) = operand else {
        return Ok(Match::No);
    };
    if memory.index.is_some() || memory.displacement.is_some() || memory.scale != 1 {
        return Ok(Match::No);
    }
    let Some(base) = &memory.base else {
        return Ok(Match::No);
    };
    pair_operand_matches(module, &Operand::Register(*base), Pair::H)
}

fn operand_integer(operand: &Operand, what: &'static str) -> Result<Option<i128>> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what).map(Some),
        _ => Ok(None),
    }
}

fn immediate_integer(operand: &Operand, what: &'static str) -> Result<Option<i128>> {
    match operand {
        Operand::Immediate(expr) => expr_value(expr, what).map(Some),
        _ => Ok(None),
    }
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !(-256..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let masked = value & 0xff;
    Ok(u8::try_from(masked).unwrap_or(0))
}

fn unsigned_byte_value(value: i128, what: &'static str) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    let Ok(value) = u16::try_from(value) else {
        return Err(Error::ValueOutOfRange(what));
    };
    Ok(value)
}

fn word_bytes(opcode: u8, value: i128, what: &'static str) -> Result<Vec<u8>> {
    let value = word_value(value, what)?;
    let [low, high] = value.to_le_bytes();
    Ok(vec![opcode, low, high])
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::ValueOutOfRange("i8085 instruction length"))
}

fn imm_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let value = byte_at(bytes, index)?;
    Ok(Operand::Immediate(Expr::Integer(i128::from(value))))
}

fn imm16_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let lo = byte_at(bytes, index)?;
    let hi = byte_at(bytes, index.saturating_add(1))?;
    Ok(Operand::Immediate(Expr::Integer(i128::from(
        u16::from_le_bytes([lo, hi]),
    ))))
}

fn addr16_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let lo = byte_at(bytes, index)?;
    let hi = byte_at(bytes, index.saturating_add(1))?;
    Ok(Operand::Expression(Expr::Integer(i128::from(
        u16::from_le_bytes([lo, hi]),
    ))))
}

fn reg8_operand(module: &mut AsmModule, reg: Reg8) -> Result<Operand> {
    if reg == Reg8::M {
        mem_hl(module)
    } else {
        Ok(Operand::Register(register_reg8(module, reg)?))
    }
}

fn pair_operand(module: &mut AsmModule, pair: Pair) -> Result<Operand> {
    Ok(Operand::Register(register_pair(module, pair)?))
}

fn stack_pair_operand(module: &mut AsmModule, pair: StackPair) -> Result<Operand> {
    Ok(Operand::Register(register_stack_pair(module, pair)?))
}

fn mem_hl(module: &mut AsmModule) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register_pair(module, Pair::H)?);
    Ok(Operand::Memory(memory))
}

fn register_reg8(module: &mut AsmModule, reg: Reg8) -> Result<Register> {
    Ok(Register {
        name: module.intern(reg.name())?,
        class: Some(module.intern("r8")?),
        index: Some(u16::from(reg.bits())),
    })
}

fn register_pair(module: &mut AsmModule, pair: Pair) -> Result<Register> {
    Ok(Register {
        name: module.intern(pair.name())?,
        class: Some(module.intern("pair")?),
        index: Some(u16::from(pair.bits())),
    })
}

fn register_stack_pair(module: &mut AsmModule, pair: StackPair) -> Result<Register> {
    Ok(Register {
        name: module.intern(pair.name())?,
        class: Some(module.intern("stack_pair")?),
        index: Some(u16::from(pair.bits())),
    })
}

fn reg8_kind(module: &AsmModule, register: &Register) -> Result<Reg8> {
    let name = module.resolve(register.name)?;
    if let Some(reg) = reg8_name(name) {
        return Ok(reg);
    }
    let (Some(class), Some(index)) = (register.class, register.index) else {
        return Err(Error::Malformed("i8085 register"));
    };
    let class = module.resolve(class)?;
    if matches_kind(class, &["r8", "reg8", "gpr"]) && index <= 7 {
        return Ok(reg8_from_bits(u8::try_from(index).unwrap_or(0)));
    }
    if matches_kind(class, &["accumulator", "acc", "a"]) && index == 0 {
        return Ok(Reg8::A);
    }
    Err(Error::Malformed("i8085 register"))
}

fn pair_kind(module: &AsmModule, register: &Register) -> Result<Pair> {
    let name = module.resolve(register.name)?;
    if let Some(pair) = pair_name(name) {
        return Ok(pair);
    }
    let (Some(class), Some(index)) = (register.class, register.index) else {
        return Err(Error::Malformed("i8085 register pair"));
    };
    let class = module.resolve(class)?;
    if matches_kind(class, &["pair", "r16", "reg16"]) && index <= 3 {
        return Ok(pair_from_bits(u8::try_from(index).unwrap_or(0)));
    }
    Err(Error::Malformed("i8085 register pair"))
}

fn stack_pair_kind(module: &AsmModule, register: &Register) -> Result<StackPair> {
    let name = module.resolve(register.name)?;
    if let Some(pair) = stack_pair_name(name) {
        return Ok(pair);
    }
    let (Some(class), Some(index)) = (register.class, register.index) else {
        return Err(Error::Malformed("i8085 stack register pair"));
    };
    let class = module.resolve(class)?;
    if matches_kind(class, &["stack_pair", "stackpair", "pushpop"]) && index <= 3 {
        return Ok(stack_pair_from_bits(u8::try_from(index).unwrap_or(0)));
    }
    Err(Error::Malformed("i8085 stack register pair"))
}

fn reg8_name(name: &str) -> Option<Reg8> {
    let name = clean_register_name(name);
    if matches_kind(name, &["b"]) {
        return Some(Reg8::B);
    }
    if matches_kind(name, &["c"]) {
        return Some(Reg8::C);
    }
    if matches_kind(name, &["d"]) {
        return Some(Reg8::D);
    }
    if matches_kind(name, &["e"]) {
        return Some(Reg8::E);
    }
    if matches_kind(name, &["h"]) {
        return Some(Reg8::H);
    }
    if matches_kind(name, &["l"]) {
        return Some(Reg8::L);
    }
    if matches_kind(name, &["m", "mem", "(hl)"]) {
        return Some(Reg8::M);
    }
    if matches_kind(name, &["a", "acc", "accumulator"]) {
        return Some(Reg8::A);
    }
    None
}

fn pair_name(name: &str) -> Option<Pair> {
    let name = clean_register_name(name);
    if matches_kind(name, &["b", "bc"]) {
        return Some(Pair::B);
    }
    if matches_kind(name, &["d", "de"]) {
        return Some(Pair::D);
    }
    if matches_kind(name, &["h", "hl"]) {
        return Some(Pair::H);
    }
    if matches_kind(name, &["sp"]) {
        return Some(Pair::Sp);
    }
    None
}

fn stack_pair_name(name: &str) -> Option<StackPair> {
    let name = clean_register_name(name);
    if matches_kind(name, &["b", "bc"]) {
        return Some(StackPair::B);
    }
    if matches_kind(name, &["d", "de"]) {
        return Some(StackPair::D);
    }
    if matches_kind(name, &["h", "hl"]) {
        return Some(StackPair::H);
    }
    if matches_kind(name, &["psw", "af"]) {
        return Some(StackPair::Psw);
    }
    None
}

fn clean_register_name(name: &str) -> &str {
    name.trim_start_matches(['%', '$'])
}

impl Reg8 {
    const fn name(self) -> &'static str {
        match self {
            Self::B => "b",
            Self::C => "c",
            Self::D => "d",
            Self::E => "e",
            Self::H => "h",
            Self::L => "l",
            Self::M => "m",
            Self::A => "a",
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Self::B => 0,
            Self::C => 1,
            Self::D => 2,
            Self::E => 3,
            Self::H => 4,
            Self::L => 5,
            Self::M => 6,
            Self::A => 7,
        }
    }
}

impl Pair {
    const fn name(self) -> &'static str {
        match self {
            Self::B => "b",
            Self::D => "d",
            Self::H => "h",
            Self::Sp => "sp",
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Self::B => 0,
            Self::D => 1,
            Self::H => 2,
            Self::Sp => 3,
        }
    }
}

impl StackPair {
    const fn name(self) -> &'static str {
        match self {
            Self::B => "b",
            Self::D => "d",
            Self::H => "h",
            Self::Psw => "psw",
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Self::B => 0,
            Self::D => 1,
            Self::H => 2,
            Self::Psw => 3,
        }
    }
}

const fn reg8_from_bits(bits: u8) -> Reg8 {
    match bits & 0x07 {
        0 => Reg8::B,
        1 => Reg8::C,
        2 => Reg8::D,
        3 => Reg8::E,
        4 => Reg8::H,
        5 => Reg8::L,
        6 => Reg8::M,
        _ => Reg8::A,
    }
}

const fn pair_from_bits(bits: u8) -> Pair {
    match bits & 0x03 {
        0 => Pair::B,
        1 => Pair::D,
        2 => Pair::H,
        _ => Pair::Sp,
    }
}

const fn stack_pair_from_bits(bits: u8) -> StackPair {
    match bits & 0x03 {
        0 => StackPair::B,
        1 => StackPair::D,
        2 => StackPair::H,
        _ => StackPair::Psw,
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn matches_kind(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

#[cfg(test)]
mod tests {
    use super::{Pair, Pattern, Reg8, StackPair, backend, def_for_opcode};
    use crate::{mem_hl, register_pair, register_reg8, register_stack_pair, stack_pair_from_bits};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSectionId, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand,
        Register, TargetBackend,
    };

    #[rustfmt::skip]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T { match result { Ok(value) => value, Err(_) => std::process::abort() } }

    #[rustfmt::skip]
    fn some<T>(option: Option<T>) -> T { match option { Some(value) => value, None => std::process::abort() } }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::I8085))
    }

    fn reg8_operand(module: &mut AsmModule, reg: Reg8) -> Operand {
        if reg == Reg8::M {
            must(mem_hl(module))
        } else {
            Operand::Register(must(register_reg8(module, reg)))
        }
    }

    fn pair_operand(module: &mut AsmModule, pair: Pair) -> Operand {
        Operand::Register(must(register_pair(module, pair)))
    }

    fn stack_pair_operand(module: &mut AsmModule, pair: StackPair) -> Operand {
        Operand::Register(must(register_stack_pair(module, pair)))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn expr(value: i128) -> Operand {
        Operand::Expression(Expr::Integer(value))
    }

    fn assert_none<T, E: core::fmt::Debug>(result: Result<Option<T>, E>) {
        assert!(must(result).is_none());
    }

    fn encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }

    fn memory_operand(operands: &[Operand]) -> Option<&MemoryOperand> {
        operands.iter().find_map(|operand| match operand {
            Operand::Memory(memory) => Some(memory),
            _ => None,
        })
    }

    fn register_operand(operands: &[Operand]) -> Option<&Register> {
        operands.iter().find_map(|operand| match operand {
            Operand::Register(register) => Some(register),
            _ => None,
        })
    }

    fn immediate_value(operands: &[Operand]) -> Option<i128> {
        operands.iter().find_map(|operand| match operand {
            Operand::Immediate(Expr::Integer(value)) => Some(*value),
            _ => None,
        })
    }

    fn operands_for_pattern(module: &mut AsmModule, pattern: Pattern) -> Vec<Operand> {
        match pattern {
            Pattern::None => Vec::new(),
            Pattern::Reg8(reg) | Pattern::AluReg(reg) => vec![reg8_operand(module, reg)],
            Pattern::Pair(pair) => vec![pair_operand(module, pair)],
            Pattern::StackPair(pair) => vec![stack_pair_operand(module, pair)],
            Pattern::Reg8Imm(reg) => vec![reg8_operand(module, reg), imm(0x56)],
            Pattern::PairImm(pair) => vec![pair_operand(module, pair), imm(0x1234)],
            Pattern::Mov(dst, src) => vec![reg8_operand(module, dst), reg8_operand(module, src)],
            Pattern::AluImm | Pattern::Port => vec![imm(0x56)],
            Pattern::Addr16 => vec![expr(0x1234)],
            Pattern::Rst(vector) => vec![imm(i128::from(vector))],
        }
    }

    fn bytes_for_pattern(pattern: Pattern, opcode: u8) -> Vec<u8> {
        let mut bytes = vec![opcode];
        match pattern {
            Pattern::None
            | Pattern::Reg8(_)
            | Pattern::Pair(_)
            | Pattern::StackPair(_)
            | Pattern::Mov(_, _)
            | Pattern::AluReg(_)
            | Pattern::Rst(_) => {}
            Pattern::Reg8Imm(_) | Pattern::AluImm | Pattern::Port => bytes.push(0x56),
            Pattern::PairImm(_) | Pattern::Addr16 => bytes.extend_from_slice(&[0x34, 0x12]),
        }
        bytes
    }

    #[test]
    fn metadata_and_backend_report_raw_lossless_i8085() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::I8085);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), super::METADATA);
        assert_eq!(super::INSTRUCTIONS.len(), 3);
        assert_eq!(super::METADATA.instruction_forms, 256);
        assert_eq!(
            super::METADATA.operand_kinds,
            ["register", "immediate", "expression", "memory"]
        );
        assert_eq!(super::METADATA.features, ["base", "io", "interrupt", "raw"]);
        assert_eq!(super::METADATA.provenance.len(), 2);
        assert_eq!(
            some(super::METADATA.provenance.get(1)).license,
            "Apache-2.0 OR MIT"
        );
    }

    #[test]
    fn all_documented_opcode_slots_are_covered() {
        let mut count = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            if matches!(
                opcode,
                0x08 | 0x10 | 0x18 | 0x28 | 0x38 | 0xcb | 0xd9 | 0xdd | 0xed | 0xfd
            ) {
                assert!(def_for_opcode(opcode).is_none());
            } else {
                assert_eq!(some(def_for_opcode(opcode)).opcode, opcode);
                count += 1;
            }
        }
        assert_eq!(count, super::DOCUMENTED_FORMS);
    }

    #[test]
    fn every_documented_opcode_decodes_and_reencodes() {
        let backend = backend();
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let Some(def) = def_for_opcode(opcode) else {
                continue;
            };
            let bytes = bytes_for_pattern(def.pattern, opcode);
            for prefix_len in 1..def.pattern.len() {
                assert!(
                    must(backend.decode_instruction(&mut module, some(bytes.get(..prefix_len))))
                        .is_none()
                );
            }
            let mut input = bytes.clone();
            input.push(0xa5);
            let (mut decoded, len) = some(must(backend.decode_instruction(&mut module, &input)));
            assert_eq!(len, def.pattern.len());
            assert_eq!(decoded.opcode, u32::from(opcode));
            assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
            let encoding = some(decoded.encoding.as_ref());
            assert!(encoding.canonical);
            assert_eq!(encoding.bytes, bytes);
            decoded.encoding = None;
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = backend();
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let Some(def) = def_for_opcode(opcode) else {
                continue;
            };
            let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
            instruction.operands = operands_for_pattern(&mut module, def.pattern);
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                bytes_for_pattern(def.pattern, opcode)
            );
        }
    }

    #[test]
    fn raw_reserved_opcodes_round_trip() {
        let backend = backend();
        let mut module = module();
        for opcode in [0x08, 0x10, 0x18, 0x28, 0x38, 0xcb, 0xd9, 0xdd, 0xed, 0xfd] {
            let (mut decoded, len) = some(must(
                backend.decode_instruction(&mut module, &[opcode, 0x00]),
            ));
            assert_eq!(len, 1);
            assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
            assert_eq!(decoded.operands, [imm(i128::from(opcode))]);
            assert_eq!(decoded.features.len(), 1);
            assert_eq!(must(module.resolve(*some(decoded.features.first()))), "raw");
            let encoding = some(decoded.encoding.as_ref());
            assert!(encoding.canonical);
            assert_eq!(encoding.bytes, [opcode]);
            decoded.encoding = None;
            assert_eq!(
                must(backend.encode_instruction(&module, &decoded)),
                [opcode]
            );
        }
    }

    #[test]
    fn canonical_decode_uses_typed_intel_operands() {
        let backend = backend();
        let mut module = module();

        let (mvi_m, len) = some(must(backend.decode_instruction(&mut module, &[0x36, 0xa5])));
        assert_eq!(len, 2);
        assert_eq!(must(module.resolve(mvi_m.mnemonic)), "mvi");
        let memory = some(memory_operand(&mvi_m.operands));
        assert_eq!(some(immediate_value(&mvi_m.operands)), 0xa5);
        let base = some(memory.base.as_ref());
        assert_eq!(must(module.resolve(base.name)), "h");
        assert_eq!(must(module.resolve(some(base.class))), "pair");
        assert_eq!(base.index, Some(2));
        assert!(memory.index.is_none());
        assert!(memory.displacement.is_none());
        assert_eq!(memory.scale, 1);

        let (lxi_sp, _) = some(must(
            backend.decode_instruction(&mut module, &[0x31, 0xff, 0xff]),
        ));
        let pair = some(register_operand(&lxi_sp.operands));
        assert_eq!(must(module.resolve(pair.name)), "sp");
        assert_eq!(must(module.resolve(some(pair.class))), "pair");
        assert_eq!(pair.index, Some(3));
        assert_eq!(some(immediate_value(&lxi_sp.operands)), 0xffff);

        let (push_psw, _) = some(must(backend.decode_instruction(&mut module, &[0xf5])));
        let pair = some(register_operand(&push_psw.operands));
        assert_eq!(must(module.resolve(pair.name)), "psw");
        assert_eq!(must(module.resolve(some(pair.class))), "stack_pair");
        assert_eq!(pair.index, Some(3));

        let (jmp, _) = some(must(
            backend.decode_instruction(&mut module, &[0xc3, 0x34, 0x12]),
        ));
        assert_eq!(jmp.operands, [Operand::Expression(Expr::Integer(0x1234))]);

        let (input, _) = some(must(backend.decode_instruction(&mut module, &[0xdb, 0xff])));
        assert_eq!(input.operands, [imm(0xff)]);

        let (rst, _) = some(must(backend.decode_instruction(&mut module, &[0xff])));
        assert_eq!(rst.operands, [imm(7)]);
        assert_eq!(mvi_m.features, [] as [stratum_asm::Symbol; 0]);
        assert_eq!(lxi_sp.features, [] as [stratum_asm::Symbol; 0]);
        assert_eq!(push_psw.features, [] as [stratum_asm::Symbol; 0]);
        assert_eq!(jmp.features, [] as [stratum_asm::Symbol; 0]);
        assert_eq!(input.features, [] as [stratum_asm::Symbol; 0]);
        assert_eq!(rst.features, [] as [stratum_asm::Symbol; 0]);
    }

    #[test]
    fn source_ranges_and_invalid_operand_boundaries_are_enforced() {
        let mut module = module();
        let a = reg8_operand(&mut module, Reg8::A);
        assert_eq!(
            must(encode(&mut module, "mvi", vec![a.clone(), imm(-256)])),
            [0x3e, 0x00]
        );
        assert_eq!(
            must(encode(&mut module, "mvi", vec![a.clone(), imm(255)])),
            [0x3e, 0xff]
        );
        assert!(encode(&mut module, "mvi", vec![a.clone(), imm(-257)]).is_err());
        assert!(encode(&mut module, "mvi", vec![a, imm(256)]).is_err());

        assert_eq!(must(encode(&mut module, "out", vec![imm(0)])), [0xd3, 0x00]);
        assert_eq!(
            must(encode(&mut module, "in", vec![imm(255)])),
            [0xdb, 0xff]
        );
        assert!(encode(&mut module, "out", vec![imm(-1)]).is_err());
        assert!(encode(&mut module, "in", vec![imm(256)]).is_err());

        let pair_h = pair_operand(&mut module, Pair::H);
        assert_eq!(
            must(encode(&mut module, "lxi", vec![pair_h.clone(), imm(0)])),
            [0x21, 0x00, 0x00]
        );
        assert_eq!(
            must(encode(
                &mut module,
                "lxi",
                vec![pair_h.clone(), imm(0xffff)]
            )),
            [0x21, 0xff, 0xff]
        );
        assert!(encode(&mut module, "lxi", vec![pair_h.clone(), imm(-1)]).is_err());
        assert!(encode(&mut module, "lxi", vec![pair_h, imm(0x1_0000)]).is_err());
        assert_eq!(
            must(encode(&mut module, "jmp", vec![expr(0xffff)])),
            [0xc3, 0xff, 0xff]
        );
        assert!(encode(&mut module, "jmp", vec![expr(-1)]).is_err());
        assert!(encode(&mut module, "jmp", vec![expr(0x1_0000)]).is_err());

        assert_eq!(must(encode(&mut module, "rst", vec![imm(0)])), [0xc7]);
        assert_eq!(must(encode(&mut module, "rst", vec![imm(7)])), [0xff]);
        assert!(encode(&mut module, "rst", vec![imm(-1)]).is_err());
        assert!(encode(&mut module, "rst", vec![imm(8)]).is_err());

        assert_eq!(
            must(encode(&mut module, ".db", vec![imm(-256), expr(255)])),
            [0x00, 0xff]
        );
        assert!(encode(&mut module, ".db", vec![imm(-257)]).is_err());
        assert!(encode(&mut module, ".db", vec![imm(256)]).is_err());

        let memory = reg8_operand(&mut module, Reg8::M);
        assert!(encode(&mut module, "mov", vec![memory.clone(), memory]).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "private 8085 validation coverage is intentionally table-shaped"
    )]
    fn private_validation_edges_are_covered() {
        let backend = backend();
        let mut module = module();
        let empty: &[Operand] = &[];
        let a = reg8_operand(&mut module, Reg8::A);
        let b = reg8_operand(&mut module, Reg8::B);
        let c = reg8_operand(&mut module, Reg8::C);
        let m = reg8_operand(&mut module, Reg8::M);
        let pair_b = pair_operand(&mut module, Pair::B);
        let pair_d = pair_operand(&mut module, Pair::D);
        let stack_b = stack_pair_operand(&mut module, StackPair::B);
        let stack_d = stack_pair_operand(&mut module, StackPair::D);
        let value = imm(0x12);
        let address = expr(0x1234);

        assert!(memory_operand(core::slice::from_ref(&value)).is_none());
        assert!(register_operand(core::slice::from_ref(&value)).is_none());

        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0xc3])).is_none());

        let nop = must(module.intern("nop"));
        let mut preserved = Instruction::new(0, nop);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0x00],
            canonical: true,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            [0x00]
        );

        let raw = must(module.intern(".db"));
        let mut raw_instruction = Instruction::new(0, raw);
        raw_instruction.operands.push(imm(-1));
        raw_instruction.operands.push(expr(0x34));
        assert_eq!(
            must(backend.encode_instruction(&module, &raw_instruction)),
            [0xff, 0x34]
        );

        let empty_raw = Instruction::new(0, raw);
        assert!(backend.encode_instruction(&module, &empty_raw).is_err());

        let unknown = must(module.intern("__unknown_8085__"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, unknown))
                .is_err()
        );

        assert_none(super::encode_with_def(
            &module,
            some(def_for_opcode(0x00)),
            core::slice::from_ref(&value),
        ));
        assert_none(super::encode_unary_reg8(&module, 0, empty, Reg8::A));
        assert_none(super::encode_unary_reg8(
            &module,
            0,
            core::slice::from_ref(&b),
            Reg8::A,
        ));
        assert_none(super::encode_unary_pair(&module, 0, empty, Pair::B));
        assert_none(super::encode_unary_pair(
            &module,
            0,
            core::slice::from_ref(&pair_d),
            Pair::B,
        ));
        assert_none(super::encode_unary_stack_pair(
            &module,
            0,
            empty,
            StackPair::B,
        ));
        assert_none(super::encode_unary_stack_pair(
            &module,
            0,
            core::slice::from_ref(&stack_d),
            StackPair::B,
        ));
        assert_none(super::encode_reg8_imm(&module, 0, empty, Reg8::A));
        assert_none(super::encode_reg8_imm(
            &module,
            0,
            &[b.clone(), value.clone()],
            Reg8::A,
        ));
        assert_none(super::encode_reg8_imm(
            &module,
            0,
            &[a.clone(), address.clone()],
            Reg8::A,
        ));
        assert_none(super::encode_pair_imm(&module, 0, empty, Pair::B));
        assert_none(super::encode_pair_imm(
            &module,
            0,
            &[pair_d, value.clone()],
            Pair::B,
        ));
        assert_none(super::encode_pair_imm(
            &module,
            0,
            &[pair_b, a.clone()],
            Pair::B,
        ));
        assert_none(super::encode_mov(&module, 0, empty, Reg8::A, Reg8::B));
        assert_none(super::encode_mov(
            &module,
            0,
            &[b.clone(), c.clone()],
            Reg8::A,
            Reg8::B,
        ));
        assert_none(super::encode_mov(
            &module,
            0,
            &[a.clone(), c],
            Reg8::A,
            Reg8::B,
        ));
        assert_none(super::encode_alu_reg(&module, 0, empty, Reg8::A));
        assert_none(super::encode_alu_reg(
            &module,
            0,
            core::slice::from_ref(&b),
            Reg8::A,
        ));
        assert_none(super::encode_unary_imm8(0, empty, "i8085 immediate"));
        assert_none(super::encode_unary_imm8(
            0,
            core::slice::from_ref(&address),
            "i8085 immediate",
        ));
        assert_none(super::encode_unary_word(0, empty, "i8085 address"));
        assert_none(super::encode_unary_word(
            0,
            core::slice::from_ref(&a),
            "i8085 address",
        ));
        assert_none(super::encode_unary_port(0, empty));
        assert_none(super::encode_unary_port(0, core::slice::from_ref(&address)));
        assert_none(super::encode_rst(0xc7, empty, 0));
        assert_none(super::encode_rst(0xc7, core::slice::from_ref(&address), 0));
        assert_none(super::encode_rst(0xc7, core::slice::from_ref(&imm(1)), 0));
        assert!(super::encode_rst(0xc7, core::slice::from_ref(&value), 0).is_err());

        let mut indexed_memory = MemoryOperand::new();
        indexed_memory.base = Some(must(register_pair(&mut module, Pair::H)));
        indexed_memory.index = Some(must(register_reg8(&mut module, Reg8::B)));
        assert_eq!(
            must(super::memory_hl_matches(
                &module,
                &Operand::Memory(indexed_memory)
            )),
            super::Match::No
        );

        let mut displaced_memory = MemoryOperand::new();
        displaced_memory.base = Some(must(register_pair(&mut module, Pair::H)));
        displaced_memory.displacement = Some(Expr::Integer(1));
        assert_eq!(
            must(super::memory_hl_matches(
                &module,
                &Operand::Memory(displaced_memory)
            )),
            super::Match::No
        );

        let mut scaled_memory = MemoryOperand::new();
        scaled_memory.base = Some(must(register_pair(&mut module, Pair::H)));
        scaled_memory.scale = 2;
        assert_eq!(
            must(super::memory_hl_matches(
                &module,
                &Operand::Memory(scaled_memory)
            )),
            super::Match::No
        );

        let malformed_memory = Operand::Memory(MemoryOperand::new());
        assert_eq!(
            must(super::reg8_operand_matches(
                &module,
                &malformed_memory,
                Reg8::M
            )),
            super::Match::No
        );
        assert_eq!(
            must(super::reg8_operand_matches(&module, &m, Reg8::M)),
            super::Match::Yes
        );
        let register_m = Operand::Register(Register {
            name: must(module.intern("m")),
            class: None,
            index: None,
        });
        assert_eq!(
            must(super::reg8_operand_matches(&module, &register_m, Reg8::M)),
            super::Match::Yes
        );
        assert_eq!(
            must(super::pair_operand_matches(&module, &m, Pair::H)),
            super::Match::No
        );
        assert_eq!(
            must(super::stack_pair_operand_matches(&module, &m, StackPair::B)),
            super::Match::No
        );
        assert_eq!(
            must(super::stack_pair_operand_matches(
                &module,
                &stack_b,
                StackPair::B
            )),
            super::Match::Yes
        );

        let by_name = Register {
            name: must(module.intern("%hl")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::pair_kind(&module, &by_name)), Pair::H);

        let unknown_no_class = Register {
            name: must(module.intern("not-a-register")),
            class: None,
            index: None,
        };
        assert!(super::reg8_kind(&module, &unknown_no_class).is_err());
        assert!(super::pair_kind(&module, &unknown_no_class).is_err());
        assert!(super::stack_pair_kind(&module, &unknown_no_class).is_err());

        let by_class = Register {
            name: must(module.intern("not-a-real-register")),
            class: Some(must(module.intern("r8"))),
            index: Some(7),
        };
        assert_eq!(must(super::reg8_kind(&module, &by_class)), Reg8::A);

        let acc_by_class = Register {
            name: must(module.intern("also-not-real")),
            class: Some(must(module.intern("acc"))),
            index: Some(0),
        };
        assert_eq!(must(super::reg8_kind(&module, &acc_by_class)), Reg8::A);

        let pair_by_class = Register {
            name: must(module.intern("pair-by-class")),
            class: Some(must(module.intern("r16"))),
            index: Some(3),
        };
        assert_eq!(must(super::pair_kind(&module, &pair_by_class)), Pair::Sp);

        let stack_by_class = Register {
            name: must(module.intern("stack-by-class")),
            class: Some(must(module.intern("pushpop"))),
            index: Some(3),
        };
        assert_eq!(
            must(super::stack_pair_kind(&module, &stack_by_class)),
            StackPair::Psw
        );

        assert!(super::reg8_kind(&module, &pair_by_class).is_err());
        assert!(super::pair_kind(&module, &acc_by_class).is_err());
        assert!(super::stack_pair_kind(&module, &pair_by_class).is_err());

        let r8_oob = Register {
            name: must(module.intern("r8-oob")),
            class: Some(must(module.intern("r8"))),
            index: Some(8),
        };
        assert!(super::reg8_kind(&module, &r8_oob).is_err());

        let acc_oob = Register {
            name: must(module.intern("acc-oob")),
            class: Some(must(module.intern("acc"))),
            index: Some(1),
        };
        assert!(super::reg8_kind(&module, &acc_oob).is_err());

        let pair_oob = Register {
            name: must(module.intern("pair-oob")),
            class: Some(must(module.intern("r16"))),
            index: Some(4),
        };
        assert!(super::pair_kind(&module, &pair_oob).is_err());

        let stack_oob = Register {
            name: must(module.intern("stack-oob")),
            class: Some(must(module.intern("pushpop"))),
            index: Some(4),
        };
        assert!(super::stack_pair_kind(&module, &stack_oob).is_err());

        assert!(super::operand_value(&m, "i8085 raw instruction").is_err());
        assert!(super::byte_value(256, "i8085 byte").is_err());
        assert!(super::word_value(0x1_0000, "i8085 word").is_err());
        assert!(super::expr_value(&Expr::Symbol(must(module.intern("x"))), "i8085 expr").is_err());
        assert_eq!(
            must(super::operand_integer(
                &Operand::Expression(Expr::SectionOffset {
                    section: AsmSectionId::from_raw(0),
                    offset: 7,
                }),
                "i8085 offset",
            )),
            Some(7)
        );
        assert_eq!(super::reg8_name("bad"), None);
        assert_eq!(super::pair_name("bad"), None);
        assert_eq!(super::stack_pair_name("bad"), None);
        assert_eq!(Reg8::M.name(), "m");
        assert_eq!(Reg8::M.bits(), 6);
        assert_eq!(stack_pair_from_bits(3), StackPair::Psw);
    }
}

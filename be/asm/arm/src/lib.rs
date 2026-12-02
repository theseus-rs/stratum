#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

mod tables;
mod typed_table;

const COND_AL: u8 = 14;

const ARM_OPCODE_NOP: u32 = 1;
const ARM_OPCODE_AND: u32 = 10;
const ARM_OPCODE_EOR: u32 = 11;
const ARM_OPCODE_SUB: u32 = 12;
const ARM_OPCODE_RSB: u32 = 13;
const ARM_OPCODE_ADD: u32 = 14;
const ARM_OPCODE_ADC: u32 = 15;
const ARM_OPCODE_SBC: u32 = 16;
const ARM_OPCODE_RSC: u32 = 17;
const ARM_OPCODE_TST: u32 = 18;
const ARM_OPCODE_TEQ: u32 = 19;
const ARM_OPCODE_CMP: u32 = 20;
const ARM_OPCODE_CMN: u32 = 21;
const ARM_OPCODE_ORR: u32 = 22;
const ARM_OPCODE_MOV: u32 = 23;
const ARM_OPCODE_BIC: u32 = 24;
const ARM_OPCODE_MVN: u32 = 25;
const ARM_OPCODE_RAW32: u32 = 87;
const ARM_OPCODE_RAW16: u32 = 88;
const A32_TABLE_OPCODE_BASE: u32 = 1_000;
const T16_TABLE_OPCODE_BASE: u32 = 3_000;
const T32_TABLE_OPCODE_BASE: u32 = 4_000;

const RAW_FORMS: usize = 3;

/// Number of specification-derived A32/T16/T32 and raw instruction forms implemented by this backend.
pub const INSTRUCTION_FORMS: usize = tables::A32_ASSIGNMENT_COUNT
    + tables::T16_ASSIGNMENT_COUNT
    + tables::T32_ASSIGNMENT_COUNT
    + RAW_FORMS;

/// Static instruction descriptors covering all A32, T16, T32, and raw forms.
pub const INSTRUCTIONS: &[StaticInstructionDef] = tables::STATIC_INSTRUCTIONS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Arm Architecture Reference Manual for A-profile architecture (ARM DDI 0487)",
        license: "Copyrighted vendor specification (Copyright 2013-2026 Arm Limited or its affiliates. All rights reserved; Non-Confidential); bare A32, T16, and T32 hardware encoding facts only",
        baseline: "ARM DDI 0487 Issue M.d (2026-09-29); PDF SHA-256 80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5; 1099 A32, 83 T16, and 1038 T32 forms",
    },
    TableProvenance {
        source: "Stratum first-party Arm backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

/// Metadata for the full A32/T32 manifest-backed and raw transport scope.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Arm,
    aliases: &["arm", "armv5te", "armv6", "armv7", "thumb", "thumbv7"],
    modes: &["arm", "thumb"],
    features: &[
        "a32",
        "a32-data-processing",
        "a32-nop",
        "thumb",
        "thumb-16",
        "thumb-32",
        "vfp",
        "neon",
        "crypto",
        "thumb-raw",
        "raw",
    ],
    operand_kinds: &[
        "register",
        "immediate",
        "expression",
        "memory",
        "condition_code",
        "target_specific",
        "opaque",
    ],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Manifest-backed Arm assembly backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Arm
    }

    /// Returns the number of reviewed forms.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns backend metadata.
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

/// Creates the manifest-backed Arm backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArmOp {
    Data(ArmDataOp),
    Nop,
    Raw32,
    Raw16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum ArmDataOp {
    And = 0,
    Eor = 1,
    Sub = 2,
    Rsb = 3,
    Add = 4,
    Adc = 5,
    Sbc = 6,
    Rsc = 7,
    Tst = 8,
    Teq = 9,
    Cmp = 10,
    Cmn = 11,
    Orr = 12,
    Mov = 13,
    Bic = 14,
    Mvn = 15,
}

impl ArmDataOp {
    const fn opcode(self) -> u32 {
        self as u32
    }

    const fn is_compare(self) -> bool {
        matches!(self, Self::Tst | Self::Teq | Self::Cmp | Self::Cmn)
    }

    const fn is_unary(self) -> bool {
        matches!(self, Self::Mov | Self::Mvn)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShiftKind {
    Lsl,
    Lsr,
    Asr,
    Ror,
    Rrx,
}

impl ShiftKind {
    const fn bits(self) -> u32 {
        match self {
            Self::Lsl => 0,
            Self::Lsr => 1,
            Self::Asr => 2,
            Self::Ror | Self::Rrx => 3,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Lsl => "lsl",
            Self::Lsr => "lsr",
            Self::Asr => "asr",
            Self::Ror => "ror",
            Self::Rrx => "rrx",
        }
    }
}

#[derive(Clone, Copy)]
struct ParsedMnemonic {
    op: ArmOp,
    cond: u8,
    set_flags: bool,
}

pub(crate) fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    if let Some(encoding) = &instruction.encoding {
        return Ok(encoding.bytes.clone());
    }

    let mnemonic = module.resolve(instruction.mnemonic)?;
    if mode_is_thumb(module)? {
        if instruction.opcode >= T32_TABLE_OPCODE_BASE {
            let word = typed_table::encode_table32_by_opcode(
                module,
                typed_table::TableKind::T32,
                instruction.opcode,
                mnemonic,
                &instruction.operands,
            )?;
            return Ok(thumb_word_bytes(word, module));
        }
        if instruction.opcode >= T16_TABLE_OPCODE_BASE {
            let halfword = typed_table::encode_table16_by_opcode(
                module,
                instruction.opcode,
                mnemonic,
                &instruction.operands,
            )?;
            return Ok(halfword_bytes(module, halfword));
        }
        if let Some(parsed) = parse_mnemonic(mnemonic)
            && matches!(parsed.op, ArmOp::Raw16 | ArmOp::Raw32)
        {
            let (cond, operands) =
                split_condition_operand(module, &instruction.operands, parsed.cond)?;
            return encode_thumb_raw(module, parsed.op, cond, operands);
        }
        return typed_table::encode_thumb_by_name(module, mnemonic, &instruction.operands);
    }

    if instruction.opcode >= A32_TABLE_OPCODE_BASE {
        let word = typed_table::encode_table32_by_opcode(
            module,
            typed_table::TableKind::A32,
            instruction.opcode,
            mnemonic,
            &instruction.operands,
        )?;
        return Ok(word_bytes(module, word));
    }
    if let Some(parsed) = parse_mnemonic(mnemonic) {
        let (cond, operands) = split_condition_operand(module, &instruction.operands, parsed.cond)?;
        return encode_a32(module, parsed.op, cond, parsed.set_flags, operands);
    }
    let word = typed_table::encode_a32_by_name(module, mnemonic, &instruction.operands)?;
    Ok(word_bytes(module, word))
}

pub(crate) fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if mode_is_thumb(module)? {
        decode_thumb_raw_instruction(module, bytes)
    } else {
        decode_arm_instruction(module, bytes)
    }
}

fn declared_a32_word(word: u32) -> bool {
    let cond = (word >> 28) & 0x0f;
    if cond == 0x0f {
        return false;
    }
    if (word & 0x0fff_ffff) == 0x0320_f000 {
        return true;
    }
    if (word & 0x0c00_0000) != 0 {
        return false;
    }

    let immediate = (word & (1 << 25)) != 0;
    if !immediate && (word & (1 << 4)) != 0 && (word & (1 << 7)) != 0 {
        return false;
    }
    let opcode = (word >> 21) & 0x0f;
    let set_flags = (word & (1 << 20)) != 0;
    let rn = (word >> 16) & 0x0f;
    let rd = (word >> 12) & 0x0f;
    let compare = matches!(opcode, 8..=11);
    let unary = matches!(opcode, 13 | 15);

    if compare {
        if !set_flags || rd != 0 || rn == 15 {
            return false;
        }
    } else if unary {
        if rn != 0 || rd == 15 {
            return false;
        }
    } else if rn == 15 || rd == 15 {
        return false;
    }

    if !immediate {
        let rm = word & 0x0f;
        if rm == 15 {
            return false;
        }
        if (word & (1 << 4)) != 0 && ((word >> 8) & 0x0f) == 15 {
            return false;
        }
    }
    true
}

fn encode_a32(
    module: &AsmModule,
    op: ArmOp,
    cond: u8,
    set_flags: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let word = match op {
        ArmOp::Nop => {
            expect_operands(operands, 0, "arm nop")?;
            (u32::from(cond) << 28) | 0x0320_f000
        }
        ArmOp::Data(data_op) => encode_data_processing(module, data_op, cond, set_flags, operands)?,
        ArmOp::Raw32 if cond == COND_AL => encode_raw32(module, operands, "arm raw instruction")?,
        ArmOp::Raw32 => return Err(Error::Unsupported("conditional arm raw instruction")),
        ArmOp::Raw16 => return Err(Error::Unsupported("16-bit raw instruction in arm mode")),
    };
    if !matches!(op, ArmOp::Raw32) && !declared_a32_word(word) {
        return Err(Error::Unsupported("A32 operands outside declared scope"));
    }
    Ok(word_bytes(module, word))
}

fn encode_thumb_raw(
    module: &AsmModule,
    op: ArmOp,
    cond: u8,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if cond != COND_AL {
        return Err(Error::Unsupported("conditional thumb raw instruction"));
    }
    if op == ArmOp::Raw16 {
        expect_operands(operands, 1, "thumb raw halfword")?;
        let halfword = immediate_u16(
            module,
            operand(operands, 0)?,
            u16::MAX,
            "thumb raw halfword",
        )?;
        Ok(halfword_bytes(module, halfword))
    } else {
        let word = encode_raw32(module, operands, "thumb raw word")?;
        Ok(thumb_word_bytes(word, module))
    }
}

fn encode_raw32(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    immediate_u32(module, operand(operands, 0)?, u32::MAX, what)
}

fn encode_data_processing(
    module: &AsmModule,
    op: ArmDataOp,
    cond: u8,
    set_flags: bool,
    operands: &[Operand],
) -> Result<u32> {
    let (rd, rn, op2) = if op.is_compare() {
        expect_operands(operands, 2, "arm compare")?;
        (
            0,
            register_operand(module, operand(operands, 0)?)?,
            operand(operands, 1)?,
        )
    } else if op.is_unary() {
        expect_operands(operands, 2, "arm unary data processing")?;
        (
            register_operand(module, operand(operands, 0)?)?,
            0,
            operand(operands, 1)?,
        )
    } else {
        expect_operands(operands, 3, "arm data processing")?;
        (
            register_operand(module, operand(operands, 0)?)?,
            register_operand(module, operand(operands, 1)?)?,
            operand(operands, 2)?,
        )
    };
    let (immediate, encoded_op2) = encode_operand2(module, op2)?;
    let s = u32::from(set_flags || op.is_compare());
    Ok((u32::from(cond) << 28)
        | (u32::from(immediate) << 25)
        | (op.opcode() << 21)
        | (s << 20)
        | (u32::from(rn) << 16)
        | (u32::from(rd) << 12)
        | encoded_op2)
}

fn decode_arm_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let raw = fixed_bytes::<4>(bytes, "arm instruction")?;
    let word = match target_endian(module) {
        Endianness::Little => u32::from_le_bytes(raw),
        Endianness::Big => u32::from_be_bytes(raw),
    };
    if !declared_a32_word(word) {
        if let Some(decoded) =
            typed_table::decode_table32(module, typed_table::TableKind::A32, word, raw.to_vec())?
        {
            return Ok(Some(decoded));
        }
        return decoded_raw32(module, "insn", word, raw.to_vec(), 4);
    }

    let (mut instruction, len) = if (word & 0x0fff_ffff) == 0x0320_f000 {
        let mut operands = Vec::new();
        push_condition(module, &mut operands, condition_field(word))?;
        decoded(module, ARM_OPCODE_NOP, "nop", operands, 4)?
    } else {
        decode_data_processing(module, word, condition_field(word))?
    };
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, len)))
}

fn decode_thumb_raw_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(raw_slice) = bytes.get(..2) else {
        return Ok(None);
    };
    let mut raw = [0; 2];
    raw.copy_from_slice(raw_slice);
    let first = match target_endian(module) {
        Endianness::Little => u16::from_le_bytes(raw),
        Endianness::Big => u16::from_be_bytes(raw),
    };
    if !is_thumb32_prefix(first) {
        if let Some(decoded) = typed_table::decode_table16(module, first, raw.to_vec())? {
            return Ok(Some(decoded));
        }
        return decoded_raw16(module, ".hword", first, raw.to_vec(), 2);
    }

    let Some(raw_word_slice) = bytes.get(..4) else {
        return Ok(None);
    };
    let mut second_raw = [0; 2];
    second_raw.copy_from_slice(
        raw_word_slice
            .get(2..4)
            .ok_or(Error::ValueOutOfRange("thumb word instruction"))?,
    );
    let second = match target_endian(module) {
        Endianness::Little => u16::from_le_bytes(second_raw),
        Endianness::Big => u16::from_be_bytes(second_raw),
    };
    let word = (u32::from(first) << 16) | u32::from(second);
    if let Some(decoded) = typed_table::decode_table32(
        module,
        typed_table::TableKind::T32,
        word,
        raw_word_slice.to_vec(),
    )? {
        return Ok(Some(decoded));
    }
    decoded_raw32(module, ".inst.w", word, raw_word_slice.to_vec(), 4)
}

fn decode_data_processing(
    module: &mut AsmModule,
    word: u32,
    cond: u8,
) -> Result<(Instruction, usize)> {
    let op = data_op_from_opcode((word >> 21) & 0x0f)?;
    let immediate = (word & (1 << 25)) != 0;
    let set_flags = (word & (1 << 20)) != 0;
    let rn = (word >> 16) & 0x0f;
    let rd = (word >> 12) & 0x0f;
    let op2 = if immediate {
        decoded_a32_immediate(module, word & 0x0fff)?
    } else if (word & 0x0ff0) == 0 {
        register(module, word & 0x0f)?
    } else {
        decode_shifted_register(module, word & 0x0fff)?
    };

    let mut operands = Vec::new();
    if op.is_compare() {
        operands.push(register(module, rn)?);
    } else if op.is_unary() {
        operands.push(register(module, rd)?);
    } else {
        operands.push(register(module, rd)?);
        operands.push(register(module, rn)?);
    }
    operands.push(op2);
    push_condition(module, &mut operands, cond)?;
    decoded(
        module,
        data_opcode(op),
        data_mnemonic(op, set_flags),
        operands,
        4,
    )
}

fn parse_mnemonic(raw: &str) -> Option<ParsedMnemonic> {
    if let Some((op, set_flags)) = parse_base_mnemonic(raw) {
        return Some(ParsedMnemonic {
            op,
            cond: COND_AL,
            set_flags,
        });
    }
    CONDITION_SUFFIXES.iter().find_map(|&(suffix, cond)| {
        let prefix = strip_suffix_ignore_ascii_case(raw, suffix)?;
        let (op, set_flags) = parse_base_mnemonic(prefix)?;
        Some(ParsedMnemonic {
            op,
            cond,
            set_flags,
        })
    })
}

fn parse_base_mnemonic(raw: &str) -> Option<(ArmOp, bool)> {
    if let Some(op) = base_op(raw) {
        return Some((op, false));
    }
    let prefix = strip_suffix_ignore_ascii_case(raw, "s")?;
    let op = base_op(prefix)?;
    match op {
        ArmOp::Data(data_op) if !data_op.is_compare() => Some((op, true)),
        ArmOp::Data(_) | ArmOp::Nop | ArmOp::Raw32 | ArmOp::Raw16 => None,
    }
}

fn base_op(raw: &str) -> Option<ArmOp> {
    let data = if raw.eq_ignore_ascii_case("and") {
        Some(ArmDataOp::And)
    } else if raw.eq_ignore_ascii_case("eor") {
        Some(ArmDataOp::Eor)
    } else if raw.eq_ignore_ascii_case("sub") {
        Some(ArmDataOp::Sub)
    } else if raw.eq_ignore_ascii_case("rsb") {
        Some(ArmDataOp::Rsb)
    } else if raw.eq_ignore_ascii_case("add") {
        Some(ArmDataOp::Add)
    } else if raw.eq_ignore_ascii_case("adc") {
        Some(ArmDataOp::Adc)
    } else if raw.eq_ignore_ascii_case("sbc") {
        Some(ArmDataOp::Sbc)
    } else if raw.eq_ignore_ascii_case("rsc") {
        Some(ArmDataOp::Rsc)
    } else if raw.eq_ignore_ascii_case("tst") {
        Some(ArmDataOp::Tst)
    } else if raw.eq_ignore_ascii_case("teq") {
        Some(ArmDataOp::Teq)
    } else if raw.eq_ignore_ascii_case("cmp") {
        Some(ArmDataOp::Cmp)
    } else if raw.eq_ignore_ascii_case("cmn") {
        Some(ArmDataOp::Cmn)
    } else if raw.eq_ignore_ascii_case("orr") {
        Some(ArmDataOp::Orr)
    } else if raw.eq_ignore_ascii_case("mov") {
        Some(ArmDataOp::Mov)
    } else if raw.eq_ignore_ascii_case("bic") {
        Some(ArmDataOp::Bic)
    } else if raw.eq_ignore_ascii_case("mvn") {
        Some(ArmDataOp::Mvn)
    } else {
        None
    };
    if let Some(data) = data {
        return Some(ArmOp::Data(data));
    }
    if raw.eq_ignore_ascii_case("nop") {
        Some(ArmOp::Nop)
    } else if matches_ignore_ascii_case(raw, &["insn", ".word", ".inst", ".inst.w"]) {
        Some(ArmOp::Raw32)
    } else if matches_ignore_ascii_case(raw, &[".hword", ".short", ".inst.n"]) {
        Some(ArmOp::Raw16)
    } else {
        None
    }
}

fn split_condition_operand<'a>(
    module: &AsmModule,
    operands: &'a [Operand],
    mnemonic_cond: u8,
) -> Result<(u8, &'a [Operand])> {
    let Some(Operand::ConditionCode(symbol)) = operands.last() else {
        return Ok((mnemonic_cond, operands));
    };
    let cond = condition_by_name(module.resolve(*symbol)?)
        .ok_or(Error::Unsupported("arm condition code"))?;
    if mnemonic_cond != COND_AL && mnemonic_cond != cond {
        return Err(Error::Malformed("conflicting condition codes"));
    }
    let rest = operands
        .get(..operands.len().saturating_sub(1))
        .ok_or(Error::Malformed("condition operand"))?;
    Ok((cond, rest))
}

fn encode_operand2(module: &AsmModule, value: &Operand) -> Result<(bool, u32)> {
    match value {
        Operand::Register(register) => Ok((false, u32::from(register_index(module, register)?))),
        Operand::TargetSpecific { kind, fields } if module.resolve(*kind)? == "a32_immediate" => {
            if fields.len() != 2 {
                return Err(Error::Malformed("decoded A32 immediate"));
            }
            let value = immediate_u32(
                module,
                operand(fields, 0)?,
                u32::MAX,
                "decoded A32 immediate value",
            )?;
            let encoded = immediate_u32(
                module,
                operand(fields, 1)?,
                0x0fff,
                "decoded A32 immediate encoding",
            )?;
            if decode_arm_immediate(encoded) != value {
                return Err(Error::Malformed("decoded A32 immediate encoding"));
            }
            Ok((true, encoded))
        }
        Operand::TargetSpecific { kind, fields } if module.resolve(*kind)? == "shift" => {
            Ok((false, encode_shifted_register(module, fields)?))
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let value = expr_integer(expr, "arm immediate")?;
            let value =
                u32::try_from(value).map_err(|_| Error::ValueOutOfRange("arm immediate"))?;
            let encoded = encode_arm_immediate(value)
                .ok_or(Error::ValueOutOfRange("arm data-processing immediate"))?;
            Ok((true, encoded))
        }
        _ => Err(Error::Unsupported("arm operand2")),
    }
}

fn encode_shifted_register(module: &AsmModule, fields: &[Operand]) -> Result<u32> {
    if !(2..=3).contains(&fields.len()) {
        return Err(Error::Malformed("arm shifted register"));
    }
    let rm = register_operand(module, operand(fields, 0)?)?;
    let shift = shift_kind_operand(module, operand(fields, 1)?)?;
    if shift == ShiftKind::Rrx {
        if fields.len() != 2 {
            return Err(Error::Malformed("arm rrx operand"));
        }
        return Ok((ShiftKind::Ror.bits() << 5) | u32::from(rm));
    }

    let amount = operand(fields, 2)?;
    match amount {
        Operand::Register(register) => {
            let rs = register_index(module, register)?;
            Ok((u32::from(rs) << 8) | (shift.bits() << 5) | (1 << 4) | u32::from(rm))
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            let amount = immediate_u32(module, amount, 32, "arm shift immediate")?;
            let encoded = match shift {
                ShiftKind::Lsl if amount <= 31 => amount,
                ShiftKind::Lsr | ShiftKind::Asr if (1..=32).contains(&amount) => amount & 31,
                ShiftKind::Ror if (1..=31).contains(&amount) => amount,
                ShiftKind::Lsl
                | ShiftKind::Lsr
                | ShiftKind::Asr
                | ShiftKind::Ror
                | ShiftKind::Rrx => {
                    return Err(Error::ValueOutOfRange("arm shift immediate"));
                }
            };
            Ok((encoded << 7) | (shift.bits() << 5) | u32::from(rm))
        }
        _ => Err(Error::Malformed("arm shift amount")),
    }
}

fn encode_arm_immediate(value: u32) -> Option<u32> {
    for rotate in 0..16 {
        let shift = rotate * 2;
        let imm8 = value.rotate_left(shift) & 0xff;
        if imm8.rotate_right(shift) == value {
            return Some((rotate << 8) | imm8);
        }
    }
    None
}

fn decode_arm_immediate(bits: u32) -> u32 {
    let rotate = ((bits >> 8) & 0x0f) * 2;
    (bits & 0xff).rotate_right(rotate)
}

fn decoded_a32_immediate(module: &mut AsmModule, bits: u32) -> Result<Operand> {
    let kind = module.intern("a32_immediate")?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![
            Operand::Immediate(Expr::Integer(i128::from(decode_arm_immediate(bits)))),
            Operand::Immediate(Expr::Integer(i128::from(bits))),
        ],
    })
}

fn register_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(register) => register_index(module, register),
        _ => Err(Error::Malformed("expected register operand")),
    }
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(class) = register.class {
        let class = module.resolve(class)?;
        if !matches_ignore_ascii_case(class, &["gpr", "gpr32", "arm_gpr"]) {
            return Err(Error::Unsupported("arm register class"));
        }
    }
    if let Some(index) = register.index {
        return u8::try_from(index)
            .ok()
            .filter(|value| *value <= 15)
            .ok_or(Error::ValueOutOfRange("arm register"));
    }
    register_name_index(module.resolve(register.name)?).ok_or(Error::Unsupported("arm register"))
}

fn register_name_index(name: &str) -> Option<u8> {
    for (index, register) in REGISTER_NAMES.iter().enumerate() {
        if name.eq_ignore_ascii_case(register) {
            return u8::try_from(index).ok();
        }
    }
    REGISTER_ALIASES
        .iter()
        .find_map(|(alias, index)| name.eq_ignore_ascii_case(alias).then_some(*index))
}

fn shift_kind_operand(module: &AsmModule, operand: &Operand) -> Result<ShiftKind> {
    let name = symbol_like_operand(module, operand, "arm shift kind")?;
    if name.eq_ignore_ascii_case("lsl") {
        Ok(ShiftKind::Lsl)
    } else if name.eq_ignore_ascii_case("lsr") {
        Ok(ShiftKind::Lsr)
    } else if name.eq_ignore_ascii_case("asr") {
        Ok(ShiftKind::Asr)
    } else if name.eq_ignore_ascii_case("ror") {
        Ok(ShiftKind::Ror)
    } else if name.eq_ignore_ascii_case("rrx") {
        Ok(ShiftKind::Rrx)
    } else {
        Err(Error::Unsupported("arm shift kind"))
    }
}

fn shift_kind_from_bits(bits: u32) -> Result<ShiftKind> {
    match bits {
        0 => Ok(ShiftKind::Lsl),
        1 => Ok(ShiftKind::Lsr),
        2 => Ok(ShiftKind::Asr),
        3 => Ok(ShiftKind::Ror),
        _ => Err(Error::Malformed("arm shift kind")),
    }
}

fn symbol_like_operand<'a>(
    module: &'a AsmModule,
    operand: &Operand,
    what: &'static str,
) -> Result<&'a str> {
    let symbol = if let Operand::Opaque(symbol) = operand {
        symbol
    } else if let Operand::ConditionCode(symbol) = operand {
        symbol
    } else if let Operand::Expression(Expr::Symbol(symbol)) = operand {
        symbol
    } else {
        return Err(Error::Malformed(what));
    };
    module.resolve(*symbol)
}

fn immediate_i128(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_integer(expr, what),
        _ => Err(Error::Malformed("expected immediate")),
    }
}

fn immediate_u32(
    _module: &AsmModule,
    operand: &Operand,
    max: u32,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_i128(operand, what)?;
    u32::try_from(value)
        .ok()
        .filter(|value| *value <= max)
        .ok_or(Error::ValueOutOfRange(what))
}

fn immediate_u16(
    _module: &AsmModule,
    operand: &Operand,
    max: u16,
    what: &'static str,
) -> Result<u16> {
    let value = immediate_i128(operand, what)?;
    u16::try_from(value)
        .ok()
        .filter(|value| *value <= max)
        .ok_or(Error::ValueOutOfRange(what))
}

fn expr_integer(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { .. }
        | Expr::Binary { .. }
        | Expr::Symbol(_)
        | Expr::SectionOffset { .. }
        | Expr::RelocModifier { .. } => Err(Error::Unsupported(what)),
    }
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("missing operand"))
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn mode_is_thumb(module: &AsmModule) -> Result<bool> {
    match module.target().mode {
        Some(mode) => Ok(module.resolve(mode)?.eq_ignore_ascii_case("thumb")),
        None => Ok(false),
    }
}

fn target_endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match target_endian(module) {
        Endianness::Little => word.to_le_bytes().to_vec(),
        Endianness::Big => word.to_be_bytes().to_vec(),
    }
}

fn halfword_bytes(module: &AsmModule, halfword: u16) -> Vec<u8> {
    match target_endian(module) {
        Endianness::Little => halfword.to_le_bytes().to_vec(),
        Endianness::Big => halfword.to_be_bytes().to_vec(),
    }
}

fn pair_halfword_bytes(module: &AsmModule, first: u16, second: u16) -> Vec<u8> {
    let mut bytes = halfword_bytes(module, first);
    bytes.extend_from_slice(&halfword_bytes(module, second));
    bytes
}

fn thumb_word_bytes(word: u32, module: &AsmModule) -> Vec<u8> {
    pair_halfword_bytes(module, (word >> 16) as u16, (word & 0xffff) as u16)
}

const fn is_thumb32_prefix(halfword: u16) -> bool {
    matches!(halfword & 0xf800, 0xe800 | 0xf000 | 0xf800)
}

fn fixed_bytes<const N: usize>(bytes: &[u8], what: &'static str) -> Result<[u8; N]> {
    let raw = bytes.get(..N).ok_or(Error::ValueOutOfRange(what))?;
    let mut fixed = [0; N];
    fixed.copy_from_slice(raw);
    Ok(fixed)
}

fn decoded(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &'static str,
    operands: Vec<Operand>,
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(opcode, module.intern(mnemonic)?);
    instruction.operands = operands;
    Ok((instruction, len))
}

fn decoded_raw32(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u32,
    bytes: Vec<u8>,
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    decoded_raw(
        module,
        ARM_OPCODE_RAW32,
        mnemonic,
        i128::from(word),
        bytes,
        len,
    )
}

fn decoded_raw16(
    module: &mut AsmModule,
    mnemonic: &'static str,
    halfword: u16,
    bytes: Vec<u8>,
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    decoded_raw(
        module,
        ARM_OPCODE_RAW16,
        mnemonic,
        i128::from(halfword),
        bytes,
        len,
    )
}

fn decoded_raw(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &'static str,
    value: i128,
    bytes: Vec<u8>,
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    let mut instruction = Instruction::new(opcode, module.intern(mnemonic)?);
    instruction.operands = vec![Operand::Immediate(Expr::Integer(value))];
    instruction.encoding = Some(InstructionEncoding {
        bytes,
        canonical: true,
    });
    Ok(Some((instruction, len)))
}

fn register_struct(module: &mut AsmModule, index: u32) -> Result<Register> {
    let name = register_name(index)?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(
            u16::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("arm register"))?,
        ),
    })
}

fn register(module: &mut AsmModule, index: u32) -> Result<Operand> {
    Ok(Operand::Register(register_struct(module, index)?))
}

fn decode_shifted_register(module: &mut AsmModule, bits: u32) -> Result<Operand> {
    let rm = register(module, bits & 0x0f)?;
    let kind = module.intern("shift")?;
    let shift = shift_kind_from_bits((bits >> 5) & 0x03)?;
    let mut fields = vec![rm];
    if (bits & (1 << 4)) != 0 {
        fields.push(Operand::Opaque(module.intern(shift.name())?));
        fields.push(register(module, (bits >> 8) & 0x0f)?);
    } else {
        let imm = (bits >> 7) & 0x1f;
        if shift == ShiftKind::Ror && imm == 0 {
            fields.push(Operand::Opaque(module.intern(ShiftKind::Rrx.name())?));
        } else {
            fields.push(Operand::Opaque(module.intern(shift.name())?));
            let amount = if imm == 0 && matches!(shift, ShiftKind::Lsr | ShiftKind::Asr) {
                32
            } else {
                imm
            };
            fields.push(Operand::Immediate(Expr::Integer(i128::from(amount))));
        }
    }
    Ok(Operand::TargetSpecific { kind, fields })
}

fn register_name(index: u32) -> Result<&'static str> {
    usize::try_from(index)
        .ok()
        .and_then(|index| REGISTER_NAMES.get(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("arm register"))
}

fn push_condition(module: &mut AsmModule, operands: &mut Vec<Operand>, cond: u8) -> Result<()> {
    if cond != COND_AL {
        let name = condition_name(cond).ok_or(Error::ValueOutOfRange("condition"))?;
        operands.push(Operand::ConditionCode(module.intern(name)?));
    }
    Ok(())
}

fn condition_field(word: u32) -> u8 {
    u8::try_from((word >> 28) & 0x0f).unwrap_or(COND_AL)
}

const fn condition_name(cond: u8) -> Option<&'static str> {
    match cond {
        0 => Some("eq"),
        1 => Some("ne"),
        2 => Some("cs"),
        3 => Some("cc"),
        4 => Some("mi"),
        5 => Some("pl"),
        6 => Some("vs"),
        7 => Some("vc"),
        8 => Some("hi"),
        9 => Some("ls"),
        10 => Some("ge"),
        11 => Some("lt"),
        12 => Some("gt"),
        13 => Some("le"),
        COND_AL => Some("al"),
        _ => None,
    }
}

fn condition_by_name(name: &str) -> Option<u8> {
    CONDITION_SUFFIXES
        .iter()
        .find_map(|(candidate, cond)| name.eq_ignore_ascii_case(candidate).then_some(*cond))
        .or_else(|| name.eq_ignore_ascii_case("al").then_some(COND_AL))
}

fn data_op_from_opcode(opcode: u32) -> Result<ArmDataOp> {
    match opcode {
        0 => Ok(ArmDataOp::And),
        1 => Ok(ArmDataOp::Eor),
        2 => Ok(ArmDataOp::Sub),
        3 => Ok(ArmDataOp::Rsb),
        4 => Ok(ArmDataOp::Add),
        5 => Ok(ArmDataOp::Adc),
        6 => Ok(ArmDataOp::Sbc),
        7 => Ok(ArmDataOp::Rsc),
        8 => Ok(ArmDataOp::Tst),
        9 => Ok(ArmDataOp::Teq),
        10 => Ok(ArmDataOp::Cmp),
        11 => Ok(ArmDataOp::Cmn),
        12 => Ok(ArmDataOp::Orr),
        13 => Ok(ArmDataOp::Mov),
        14 => Ok(ArmDataOp::Bic),
        15 => Ok(ArmDataOp::Mvn),
        _ => Err(Error::Malformed("arm data opcode")),
    }
}

const fn data_mnemonic(op: ArmDataOp, set_flags: bool) -> &'static str {
    match (op, set_flags) {
        (ArmDataOp::And, false) => "and",
        (ArmDataOp::And, true) => "ands",
        (ArmDataOp::Eor, false) => "eor",
        (ArmDataOp::Eor, true) => "eors",
        (ArmDataOp::Sub, false) => "sub",
        (ArmDataOp::Sub, true) => "subs",
        (ArmDataOp::Rsb, false) => "rsb",
        (ArmDataOp::Rsb, true) => "rsbs",
        (ArmDataOp::Add, false) => "add",
        (ArmDataOp::Add, true) => "adds",
        (ArmDataOp::Adc, false) => "adc",
        (ArmDataOp::Adc, true) => "adcs",
        (ArmDataOp::Sbc, false) => "sbc",
        (ArmDataOp::Sbc, true) => "sbcs",
        (ArmDataOp::Rsc, false) => "rsc",
        (ArmDataOp::Rsc, true) => "rscs",
        (ArmDataOp::Tst, _) => "tst",
        (ArmDataOp::Teq, _) => "teq",
        (ArmDataOp::Cmp, _) => "cmp",
        (ArmDataOp::Cmn, _) => "cmn",
        (ArmDataOp::Orr, false) => "orr",
        (ArmDataOp::Orr, true) => "orrs",
        (ArmDataOp::Mov, false) => "mov",
        (ArmDataOp::Mov, true) => "movs",
        (ArmDataOp::Bic, false) => "bic",
        (ArmDataOp::Bic, true) => "bics",
        (ArmDataOp::Mvn, false) => "mvn",
        (ArmDataOp::Mvn, true) => "mvns",
    }
}

const fn data_opcode(op: ArmDataOp) -> u32 {
    match op {
        ArmDataOp::And => ARM_OPCODE_AND,
        ArmDataOp::Eor => ARM_OPCODE_EOR,
        ArmDataOp::Sub => ARM_OPCODE_SUB,
        ArmDataOp::Rsb => ARM_OPCODE_RSB,
        ArmDataOp::Add => ARM_OPCODE_ADD,
        ArmDataOp::Adc => ARM_OPCODE_ADC,
        ArmDataOp::Sbc => ARM_OPCODE_SBC,
        ArmDataOp::Rsc => ARM_OPCODE_RSC,
        ArmDataOp::Tst => ARM_OPCODE_TST,
        ArmDataOp::Teq => ARM_OPCODE_TEQ,
        ArmDataOp::Cmp => ARM_OPCODE_CMP,
        ArmDataOp::Cmn => ARM_OPCODE_CMN,
        ArmDataOp::Orr => ARM_OPCODE_ORR,
        ArmDataOp::Mov => ARM_OPCODE_MOV,
        ArmDataOp::Bic => ARM_OPCODE_BIC,
        ArmDataOp::Mvn => ARM_OPCODE_MVN,
    }
}

fn strip_suffix_ignore_ascii_case<'a>(raw: &'a str, suffix: &str) -> Option<&'a str> {
    let split = raw.len().checked_sub(suffix.len())?;
    let tail = raw.get(split..)?;
    tail.eq_ignore_ascii_case(suffix)
        .then(|| raw.get(..split))
        .flatten()
}

fn matches_ignore_ascii_case(value: &str, accepted: &[&str]) -> bool {
    accepted
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

const REGISTER_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];

const REGISTER_ALIASES: &[(&str, u8)] = &[
    ("a1", 0),
    ("a2", 1),
    ("a3", 2),
    ("a4", 3),
    ("v1", 4),
    ("v2", 5),
    ("v3", 6),
    ("v4", 7),
    ("v5", 8),
    ("v6", 9),
    ("sl", 10),
    ("v7", 10),
    ("fp", 11),
    ("v8", 11),
    ("ip", 12),
];

const CONDITION_SUFFIXES: &[(&str, u8)] = &[
    ("eq", 0),
    ("ne", 1),
    ("cs", 2),
    ("hs", 2),
    ("cc", 3),
    ("lo", 3),
    ("mi", 4),
    ("pl", 5),
    ("vs", 6),
    ("vc", 7),
    ("hi", 8),
    ("ls", 9),
    ("ge", 10),
    ("lt", 11),
    ("gt", 12),
    ("le", 13),
];

#[cfg(test)]
mod tests {
    use super::{decode_instruction, encode_instruction};
    use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    macro_rules! must {
        ($result:expr $(,)?) => {{
            let result = $result;
            assert!(
                result.is_ok(),
                "unexpected error: {:?}",
                result.as_ref().err()
            );
            match result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
            }
        }};
    }

    macro_rules! some {
        ($option:expr $(,)?) => {{
            let option = $option;
            assert!(option.is_some(), "unexpected None");
            match option {
                Some(value) => value,
                None => std::process::abort(),
            }
        }};
    }

    fn module(endian: Endianness) -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(Architecture::Arm, endian, PtrWidth::W32))
    }

    fn set_thumb(module: &mut AsmModule) {
        module.target_mut().mode = Some(must!(module.intern("thumb")));
    }

    fn register(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        })
    }

    const fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn shifted_register(
        module: &mut AsmModule,
        register_name: &str,
        register_index: u16,
        kind_name: &str,
        amount: Option<Operand>,
    ) -> Operand {
        let kind = must!(module.intern("shift"));
        let mut fields = std::vec![
            register(module, register_name, register_index),
            Operand::Opaque(must!(module.intern(kind_name))),
        ];
        if let Some(amount) = amount {
            fields.push(amount);
        }
        Operand::TargetSpecific { kind, fields }
    }

    fn encode_named(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: alloc::vec::Vec<Operand>,
    ) -> stratum_asm::Result<alloc::vec::Vec<u8>> {
        let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
        instruction.operands = operands;
        encode_instruction(module, &instruction)
    }

    fn assert_exact_decode(module: &mut AsmModule, bytes: &[u8], expected_mnemonic: &str) {
        let (mut instruction, length) = some!(must!(decode_instruction(module, bytes)));
        assert_eq!(length, bytes.len());
        assert_eq!(
            must!(module.resolve(instruction.mnemonic)),
            expected_mnemonic
        );
        instruction.encoding = None;
        let encoded = encode_instruction(module, &instruction);
        assert!(encoded.is_ok(), "cache-free encode failed: {encoded:?}");
        assert_eq!(must!(encoded), bytes);
    }

    fn assert_roundtrip(module: &mut AsmModule, bytes: &[u8]) {
        let (mut instruction, length) = some!(must!(decode_instruction(module, bytes)));
        assert_eq!(length, bytes.len());
        instruction.encoding = None;
        let encoded = encode_instruction(module, &instruction);
        assert!(encoded.is_ok(), "cache-free encode failed: {encoded:?}");
        assert_eq!(must!(encoded), bytes);
    }

    #[test]
    fn metadata_declares_the_checked_scope() {
        assert_eq!(super::INSTRUCTION_FORMS, 2223);
        assert_eq!(super::METADATA.instruction_forms, 2223);
        assert_eq!(super::INSTRUCTIONS.len(), 2223);
        for feature in [
            "a32",
            "a32-data-processing",
            "a32-nop",
            "thumb",
            "thumb-16",
            "thumb-32",
            "vfp",
            "neon",
            "crypto",
            "thumb-raw",
            "raw",
        ] {
            assert!(
                super::METADATA.features.contains(&feature),
                "missing feature {feature}"
            );
        }
        assert_eq!(super::METADATA.provenance.len(), 2);
        let source = some!(super::METADATA.provenance.first());
        assert!(source.source.contains("ARM DDI 0487"));
        assert!(source.license.contains("Copyrighted vendor specification"));
        assert!(source.baseline.contains("Issue M.d"));
        assert!(
            source
                .baseline
                .contains("80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5")
        );
        let implementation = some!(super::METADATA.provenance.get(1));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    }

    #[test]
    fn tables_have_exact_assignment_counts_and_disjoint_fields() {
        assert_eq!(super::tables::A32_ASSIGNMENT_COUNT, 1099);
        assert_eq!(super::tables::T16_ASSIGNMENT_COUNT, 83);
        assert_eq!(super::tables::T32_ASSIGNMENT_COUNT, 1038);
        assert_eq!(super::tables::A32_TABLE.len(), 1099);
        assert_eq!(super::tables::T16_TABLE.len(), 83);
        assert_eq!(super::tables::T32_TABLE.len(), 1038);
        assert_eq!(super::INSTRUCTIONS.len(), 2223);

        for desc in super::tables::A32_TABLE {
            assert_eq!(desc.value & desc.mask, desc.value, "{}", desc.name);
            let mut covered = 0_u32;
            for field in desc.fields() {
                let fmask = ((1_u32 << field.width) - 1) << field.start;
                assert_eq!(covered & fmask, 0, "overlap in {}", desc.name);
                covered |= fmask;
            }
            assert_eq!(covered & !desc.mask, !desc.mask, "gap in {}", desc.name);
        }
        for desc in super::tables::T16_TABLE {
            assert_eq!(desc.value & desc.mask, desc.value, "{}", desc.name);
            let mut covered = 0_u16;
            for field in desc.fields() {
                let fmask = ((1_u16 << field.width) - 1) << field.start;
                assert_eq!(covered & fmask, 0, "overlap in {}", desc.name);
                covered |= fmask;
            }
            assert_eq!(covered & !desc.mask, !desc.mask, "gap in {}", desc.name);
        }
        for desc in super::tables::T32_TABLE {
            assert_eq!(desc.value & desc.mask, desc.value, "{}", desc.name);
            let mut covered = 0_u32;
            for field in desc.fields() {
                let fmask = ((1_u32 << field.width) - 1) << field.start;
                assert_eq!(covered & fmask, 0, "overlap in {}", desc.name);
                covered |= fmask;
            }
            assert_eq!(covered & !desc.mask, !desc.mask, "gap in {}", desc.name);
        }
    }

    #[test]
    fn every_a32_t16_and_t32_assignment_round_trips_structurally() {
        for endian in [Endianness::Little, Endianness::Big] {
            let mut a32_mod = module(endian);
            for (idx, desc) in super::tables::A32_TABLE.iter().enumerate() {
                let expected_opcode = super::A32_TABLE_OPCODE_BASE + must!(u32::try_from(idx));
                for sample in [desc.value, desc.value | !desc.mask] {
                    let expected = super::word_bytes(&a32_mod, sample);
                    let (mut decoded, len) =
                        some!(must!(decode_instruction(&mut a32_mod, &expected)));
                    assert_eq!(len, 4, "A32 len {}", desc.name);
                    if decoded.opcode == expected_opcode {
                        let via_name = must!(encode_named(
                            &mut a32_mod,
                            desc.name,
                            decoded.operands.clone()
                        ));
                        assert_eq!(via_name, expected, "A32 encode {}", desc.name);
                    }
                    decoded.encoding = None;
                    assert_eq!(
                        must!(encode_instruction(&a32_mod, &decoded)),
                        expected,
                        "A32 roundtrip {}",
                        desc.name
                    );
                }
            }

            let mut thumb_mod = module(endian);
            set_thumb(&mut thumb_mod);
            for (idx, desc) in super::tables::T16_TABLE.iter().enumerate() {
                let expected_opcode = super::T16_TABLE_OPCODE_BASE + must!(u32::try_from(idx));
                for sample in [desc.value, desc.value | !desc.mask] {
                    let expected = super::halfword_bytes(&thumb_mod, sample);
                    let (mut decoded, len) =
                        some!(must!(decode_instruction(&mut thumb_mod, &expected)));
                    assert_eq!(len, 2, "T16 len {}", desc.name);
                    if decoded.opcode == expected_opcode {
                        let via_name = must!(encode_named(
                            &mut thumb_mod,
                            desc.name,
                            decoded.operands.clone()
                        ));
                        assert_eq!(via_name, expected, "T16 encode {}", desc.name);
                    }
                    decoded.encoding = None;
                    assert_eq!(
                        must!(encode_instruction(&thumb_mod, &decoded)),
                        expected,
                        "T16 roundtrip {}",
                        desc.name
                    );
                }
            }
            for (idx, desc) in super::tables::T32_TABLE.iter().enumerate() {
                let expected_opcode = super::T32_TABLE_OPCODE_BASE + must!(u32::try_from(idx));
                for sample in [desc.value, desc.value | !desc.mask] {
                    let expected = super::thumb_word_bytes(sample, &thumb_mod);
                    let (mut decoded, len) =
                        some!(must!(decode_instruction(&mut thumb_mod, &expected)));
                    assert_eq!(len, 4, "T32 len {}", desc.name);
                    if decoded.opcode == expected_opcode {
                        let via_name = must!(encode_named(
                            &mut thumb_mod,
                            desc.name,
                            decoded.operands.clone()
                        ));
                        assert_eq!(via_name, expected, "T32 encode {}", desc.name);
                    }
                    decoded.encoding = None;
                    assert_eq!(
                        must!(encode_instruction(&thumb_mod, &decoded)),
                        expected,
                        "T32 roundtrip {}",
                        desc.name
                    );
                }
            }
        }
    }

    #[test]
    fn all_a32_immediate_and_register_operand2_patterns_are_lossless() {
        let mut module = module(Endianness::Little);
        for imm12 in 0_u32..=0x0fff {
            let word = 0xe280_1000 | imm12;
            assert!(super::declared_a32_word(word));
            assert_exact_decode(&mut module, &word.to_le_bytes(), "add");
        }

        let mut structured = 0_usize;
        for operand2 in 0_u32..=0x0fff {
            let word = 0xe000_1000 | operand2;
            if super::declared_a32_word(word) {
                structured += 1;
                assert_exact_decode(&mut module, &word.to_le_bytes(), "and");
            } else {
                assert_roundtrip(&mut module, &word.to_le_bytes());
            }
        }
        assert_eq!(structured, 2_820);

        // Unallocated A32 word falls back to raw `insn`.
        assert_exact_decode(&mut module, &0x0600_0010_u32.to_le_bytes(), "insn");
    }

    #[test]
    fn thumb_partition_is_exhaustive_and_lossless() {
        for endian in [Endianness::Little, Endianness::Big] {
            let mut module = module(endian);
            set_thumb(&mut module);
            for first in 0_u16..=u16::MAX {
                let bytes = super::halfword_bytes(&module, first);
                if super::is_thumb32_prefix(first) {
                    assert!(must!(decode_instruction(&mut module, &bytes)).is_none());
                    let word_bytes = super::pair_halfword_bytes(&module, first, 0xa55a);
                    assert_roundtrip(&mut module, &word_bytes);
                } else {
                    assert_roundtrip(&mut module, &bytes);
                }
            }
            // Verify raw fallbacks for unallocated T16 (0x4701) and unallocated T32 (0xe800_0000).
            let raw_t16 = super::halfword_bytes(&module, 0x4701);
            assert_exact_decode(&mut module, &raw_t16, ".hword");
            let raw_t32 = super::thumb_word_bytes(0xe800_0000, &module);
            assert_exact_decode(&mut module, &raw_t32, ".inst.w");
        }
    }

    fn encode_add_shift(
        module: &mut AsmModule,
        kind: &str,
        amount: Option<Operand>,
    ) -> stratum_asm::Result<alloc::vec::Vec<u8>> {
        let shifted = shifted_register(module, "r2", 2, kind, amount);
        let rd = register(module, "r0", 0);
        let rn = register(module, "r1", 1);
        encode_named(module, "add", std::vec![rd, rn, shifted])
    }

    fn assert_bad_operand2(module: &mut AsmModule, operand2: Operand) {
        let rd = register(module, "r0", 0);
        let rn = register(module, "r1", 1);
        assert!(encode_named(module, "add", std::vec![rd, rn, operand2]).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one malformed-input matrix documents the complete public boundary contract"
    )]
    fn backend_entry_points_and_malformed_inputs_are_checked() {
        let backend = super::backend();
        assert_eq!(backend.family(), stratum_asm::IsaFamily::Arm);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), super::METADATA);

        let mut module = module(Endianness::Little);
        let nop = Instruction::new(0, must!(module.intern("nop")));
        let encoded = must!(stratum_asm::TargetBackend::encode_instruction(
            &backend, &module, &nop
        ));
        assert_eq!(encoded, [0x00, 0xf0, 0x20, 0xe3]);
        let (_, used) = some!(must!(stratum_asm::TargetBackend::decode_instruction(
            &backend,
            &mut module,
            &encoded,
        )));
        assert_eq!(used, 4);
        assert!(
            stratum_asm::TargetBackend::decode_instruction(&backend, &mut module, &[0]).is_err()
        );

        let mut cached = Instruction::new(0, must!(module.intern("unknown")));
        cached.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: std::vec![0xaa, 0x55],
            canonical: false,
        });
        assert_eq!(
            must!(stratum_asm::TargetBackend::encode_instruction(
                &backend, &module, &cached
            )),
            [0xaa, 0x55]
        );

        assert!(encode_named(&mut module, ".hword", std::vec![immediate(1)]).is_err());
        assert!(encode_named(&mut module, "insneq", std::vec![immediate(1)]).is_err());
        assert!(encode_named(&mut module, "nop", std::vec![immediate(1)]).is_err());
        assert!(encode_named(&mut module, "cmps", std::vec![]).is_err());
        assert!(encode_named(&mut module, "nops", std::vec![]).is_err());

        let invalid_condition = Operand::ConditionCode(must!(module.intern("bogus")));
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "add",
                std::vec![rd, rn, immediate(1), invalid_condition]
            )
            .is_err()
        );
        let conflicting_condition = Operand::ConditionCode(must!(module.intern("eq")));
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "addne",
                std::vec![rd, rn, immediate(1), conflicting_condition]
            )
            .is_err()
        );

        for suffix in [
            "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
        ] {
            let mnemonic = std::format!("add{suffix}");
            let rd = register(&mut module, "r0", 0);
            let rn = register(&mut module, "r1", 1);
            let bytes = must!(encode_named(
                &mut module,
                &mnemonic,
                std::vec![rd, rn, immediate(1)]
            ));
            assert_exact_decode(&mut module, &bytes, "add");
        }
        let always = Operand::ConditionCode(must!(module.intern("al")));
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(encode_named(&mut module, "add", std::vec![rd, rn, immediate(1), always]).is_ok());

        let decoded_kind = must!(module.intern("a32_immediate"));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: decoded_kind,
                fields: std::vec![immediate(1)],
            },
        );
        let opaque_value = Operand::Opaque(must!(module.intern("not-an-immediate")));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: decoded_kind,
                fields: std::vec![opaque_value, immediate(1)],
            },
        );
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: decoded_kind,
                fields: std::vec![immediate(0), immediate(0x1000)],
            },
        );
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: decoded_kind,
                fields: std::vec![immediate(1), immediate(2)],
            },
        );
        let opaque_operand = Operand::Opaque(must!(module.intern("not-operand2")));
        assert_bad_operand2(&mut module, opaque_operand);

        let shift_kind = must!(module.intern("shift"));
        let rm = register(&mut module, "r2", 2);
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![rm],
            },
        );
        let rm = register(&mut module, "r2", 2);
        let rrx = Operand::Opaque(must!(module.intern("rrx")));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![rm, rrx, immediate(1)],
            },
        );
        let rm = register(&mut module, "r2", 2);
        let invalid_shift = Operand::Opaque(must!(module.intern("invalid")));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![rm, invalid_shift, immediate(1)],
            },
        );
        let rm = register(&mut module, "r2", 2);
        let lsl = Operand::Opaque(must!(module.intern("lsl")));
        let invalid_amount = Operand::Opaque(must!(module.intern("invalid-amount")));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![rm, lsl, invalid_amount],
            },
        );
        let lsl = Operand::Opaque(must!(module.intern("lsl")));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![immediate(0), lsl, immediate(1)],
            },
        );
        let rm = register(&mut module, "r2", 2);
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: shift_kind,
                fields: std::vec![rm, immediate(0), immediate(1)],
            },
        );
        let rm = register(&mut module, "r2", 2);
        let condition_shift = Operand::ConditionCode(must!(module.intern("lsl")));
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "add",
                std::vec![
                    rd,
                    rn,
                    Operand::TargetSpecific {
                        kind: shift_kind,
                        fields: std::vec![rm, condition_shift, immediate(1)],
                    },
                ]
            )
            .is_ok()
        );
        let rm = register(&mut module, "r2", 2);
        let shift_symbol = must!(module.intern("lsl"));
        let expression_shift = Operand::Expression(Expr::Symbol(shift_symbol));
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "add",
                std::vec![
                    rd,
                    rn,
                    Operand::TargetSpecific {
                        kind: shift_kind,
                        fields: std::vec![rm, expression_shift, immediate(1)],
                    },
                ]
            )
            .is_ok()
        );

        let wrong_class = Operand::Register(Register {
            name: must!(module.intern("r0")),
            class: Some(must!(module.intern("fpr"))),
            index: Some(0),
        });
        assert_bad_operand2(&mut module, wrong_class);
        for name in ["R0", "FP"] {
            let named = Operand::Register(Register {
                name: must!(module.intern(name)),
                class: None,
                index: None,
            });
            assert!(encode_named(&mut module, "mov", std::vec![named, immediate(1)]).is_ok());
        }
        let unknown_register = Operand::Register(Register {
            name: must!(module.intern("r99")),
            class: None,
            index: None,
        });
        assert_bad_operand2(&mut module, unknown_register);
        let symbol = must!(module.intern("external"));
        assert_bad_operand2(&mut module, Operand::Expression(Expr::Symbol(symbol)));
        let register_value = register(&mut module, "r0", 0);
        assert!(encode_named(&mut module, "insn", std::vec![register_value]).is_err());

        assert_eq!(super::condition_name(super::COND_AL), Some("al"));
        assert!(super::condition_name(15).is_none());
        assert!(super::data_op_from_opcode(16).is_err());
        assert!(super::shift_kind_from_bits(4).is_err());

        set_thumb(&mut module);
        assert!(
            must!(stratum_asm::TargetBackend::decode_instruction(
                &backend,
                &mut module,
                &[],
            ))
            .is_none()
        );
        assert!(
            must!(stratum_asm::TargetBackend::decode_instruction(
                &backend,
                &mut module,
                &[0],
            ))
            .is_none()
        );
        // Thumb-16 nop by mnemonic succeeds (0xbf00)
        assert_eq!(
            must!(encode_named(&mut module, "nop", std::vec![])),
            [0x00, 0xbf]
        );
        // Thumb-32 mnemonic lookup (e.g., dsb with option field)
        assert!(encode_named(&mut module, "dsb", std::vec![immediate(0xf)]).is_ok());
        assert!(encode_named(&mut module, "bogus_thumb", std::vec![]).is_err());
        assert!(encode_named(&mut module, ".hwordeq", std::vec![immediate(1)]).is_err());

        // Exercise table opcode/mnemonic/fixed-bit error paths in both Thumb and A32 modes.
        let mut bad_t16 = Instruction::new(3_999, must!(module.intern("nop")));
        assert!(encode_instruction(&module, &bad_t16).is_err());
        bad_t16.opcode = super::T16_TABLE_OPCODE_BASE;
        bad_t16.mnemonic = must!(module.intern("wrong_mnem"));
        assert!(encode_instruction(&module, &bad_t16).is_err());

        let mut bad_t32 = Instruction::new(9_999, must!(module.intern("nop")));
        assert!(encode_instruction(&module, &bad_t32).is_err());
        bad_t32.opcode = super::T32_TABLE_OPCODE_BASE;
        bad_t32.mnemonic = must!(module.intern("wrong_mnem"));
        assert!(encode_instruction(&module, &bad_t32).is_err());

        // Exercise mixed fixed-bit field validation in A32 (64-bit VSTM has imm8='xxxxxxx0').
        let mut a32_mod = super::tests::module(Endianness::Little);
        let vstm_desc = some!(
            super::tables::A32_TABLE
                .iter()
                .find(|desc| desc.mnemonic == "vstm" && (desc.mask & 1) != 0)
        );
        let d0 = Operand::Register(Register {
            name: must!(a32_mod.intern("d0")),
            class: None,
            index: None,
        });
        let r1 = register(&mut a32_mod, "r1", 1);
        let bad_vstm_ops = std::vec![d0, immediate(0), r1, immediate(0xff)];
        assert!(
            super::typed_table::encode_table32_desc(
                &a32_mod,
                super::typed_table::TableKind::A32,
                *vstm_desc,
                &bad_vstm_ops,
                None
            )
            .is_err()
        );
        // A32 mnemonic lookup and declared_a32_word unary-PC check
        assert!(!super::declared_a32_word(0xe1a0_f000));
        let unknown_a32 = Instruction::new(9_999, must!(a32_mod.intern("bx")));
        assert!(encode_instruction(&a32_mod, &unknown_a32).is_err());
        let lr = register(&mut a32_mod, "lr", 14);
        assert_eq!(
            must!(encode_named(&mut a32_mod, "bx", std::vec![lr])),
            0xe12f_ff1e_u32.to_le_bytes()
        );
        assert!(encode_named(&mut a32_mod, "bogus_a32", std::vec![]).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one boundary matrix keeps the declared A32 operand contract auditable"
    )]
    fn structured_encoder_enforces_all_declared_boundaries() {
        let mut module = module(Endianness::Little);
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert_eq!(
            must!(encode_named(
                &mut module,
                "add",
                std::vec![rd, rn, immediate(42)]
            )),
            [0x2a, 0x00, 0x81, 0xe2]
        );
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(encode_named(&mut module, "add", std::vec![rd, rn, immediate(0xff)]).is_ok());
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "add",
                std::vec![rd, rn, immediate(0x8000_0000)]
            )
            .is_ok()
        );
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(
            encode_named(
                &mut module,
                "add",
                std::vec![rd, rn, immediate(0x1234_5678)]
            )
            .is_err()
        );

        for amount in [0_i128, 31] {
            assert!(encode_add_shift(&mut module, "lsl", Some(immediate(amount))).is_ok());
        }
        for kind in ["lsr", "asr"] {
            for amount in [1_i128, 32] {
                assert!(encode_add_shift(&mut module, kind, Some(immediate(amount))).is_ok());
            }
            assert!(encode_add_shift(&mut module, kind, Some(immediate(0))).is_err());
        }
        for amount in [1_i128, 31] {
            assert!(encode_add_shift(&mut module, "ror", Some(immediate(amount))).is_ok());
        }
        assert!(encode_add_shift(&mut module, "lsl", Some(immediate(32))).is_err());
        assert!(encode_add_shift(&mut module, "ror", Some(immediate(0))).is_err());
        assert!(encode_add_shift(&mut module, "ror", Some(immediate(32))).is_err());
        assert!(encode_add_shift(&mut module, "rrx", None).is_ok());

        let shift_register = register(&mut module, "r3", 3);
        assert!(encode_add_shift(&mut module, "lsl", Some(shift_register)).is_ok());
        let pc_shift = register(&mut module, "pc", 15);
        assert!(encode_add_shift(&mut module, "lsl", Some(pc_shift)).is_err());

        let rd = register(&mut module, "r0", 0);
        let sp = register(&mut module, "sp", 13);
        let lr = register(&mut module, "lr", 14);
        assert!(encode_named(&mut module, "add", std::vec![rd, sp, lr]).is_ok());
        let pc = register(&mut module, "pc", 15);
        let rn = register(&mut module, "r1", 1);
        let rm = register(&mut module, "r2", 2);
        assert!(encode_named(&mut module, "add", std::vec![pc, rn, rm]).is_err());
        let rd = register(&mut module, "r0", 0);
        let pc = register(&mut module, "pc", 15);
        let rm = register(&mut module, "r2", 2);
        assert!(encode_named(&mut module, "add", std::vec![rd, pc, rm]).is_err());
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        let pc = register(&mut module, "pc", 15);
        assert!(encode_named(&mut module, "add", std::vec![rd, rn, pc]).is_err());
        let invalid = register(&mut module, "r16", 16);
        let rn = register(&mut module, "r1", 1);
        let rm = register(&mut module, "r2", 2);
        assert!(encode_named(&mut module, "add", std::vec![invalid, rn, rm]).is_err());

        let rn = register(&mut module, "r1", 1);
        assert!(encode_named(&mut module, "cmp", std::vec![rn, immediate(1)]).is_ok());
        let rd = register(&mut module, "r0", 0);
        assert!(encode_named(&mut module, "movs", std::vec![rd, immediate(1)]).is_ok());
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        let conditional = must!(encode_named(
            &mut module,
            "addeq",
            std::vec![rd, rn, immediate(1)]
        ));
        assert_exact_decode(&mut module, &conditional, "add");
        assert!(encode_named(&mut module, "nop", std::vec![]).is_ok());

        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert!(encode_named(&mut module, "add", std::vec![rd, rn, immediate(-1)]).is_err());

        let rd = register(&mut module, "r0", 0);
        assert_eq!(
            must!(encode_named(&mut module, "b", std::vec![immediate(4)])),
            0xea00_0004_u32.to_le_bytes()
        );
        assert!(encode_named(&mut module, "movw", std::vec![rd, immediate(1)]).is_err());
        assert!(encode_named(&mut module, "insn", std::vec![immediate(u32::MAX.into())]).is_ok());

        set_thumb(&mut module);
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        assert_eq!(
            must!(encode_named(
                &mut module,
                "add",
                std::vec![rd, rn, immediate(1)]
            )),
            0x1c48_u16.to_le_bytes()
        );
        assert!(encode_named(&mut module, "nop", std::vec![]).is_ok());
        assert!(encode_named(&mut module, ".hword", std::vec![immediate(0xffff)]).is_ok());
        assert!(encode_named(&mut module, ".hword", std::vec![immediate(0x1_0000)]).is_err());
        assert!(
            encode_named(
                &mut module,
                ".inst.w",
                std::vec![immediate(u32::MAX.into())]
            )
            .is_ok()
        );
    }

    #[test]
    fn table_helpers_and_edge_branches_are_covered() {
        for len in 0_u8..=9 {
            assert_eq!(super::tables::imm_ops(len).len(), usize::from(len));
        }
        assert_eq!(super::tables::imm_ops(10), []);

        // Compare instructions reject non-zero Rd and Rn = PC; unary instructions reject non-zero Rn.
        assert!(!super::declared_a32_word(0xe350_1000));
        assert!(!super::declared_a32_word(0xe35f_0000));
        assert!(!super::declared_a32_word(0xe3a1_0000));

        let mut module = module(Endianness::Little);
        let pc = register(&mut module, "pc", 15);
        assert!(encode_named(&mut module, "cmp", std::vec![pc, immediate(1)]).is_err());

        // Matching mnemonic suffix and explicit ConditionCode operand are accepted.
        let rd = register(&mut module, "r0", 0);
        let rn = register(&mut module, "r1", 1);
        let eq = Operand::ConditionCode(must!(module.intern("eq")));
        let cond_bytes = must!(encode_named(
            &mut module,
            "addeq",
            std::vec![rd, rn, immediate(1), eq]
        ));
        assert_exact_decode(&mut module, &cond_bytes, "add");

        // Unknown TargetSpecific operand kind is rejected as unsupported operand2.
        let unknown_kind = must!(module.intern("unknown_kind"));
        assert_bad_operand2(
            &mut module,
            Operand::TargetSpecific {
                kind: unknown_kind,
                fields: std::vec![],
            },
        );

        // Encoding table instructions by opcode accepts the exact descriptor name.
        let a32_desc = some!(super::tables::A32_TABLE.first());
        let a32_by_name = Instruction::new(
            super::A32_TABLE_OPCODE_BASE,
            must!(module.intern(a32_desc.name)),
        );
        assert_eq!(
            must!(encode_instruction(&module, &a32_by_name)),
            super::word_bytes(&module, a32_desc.value)
        );
        // A32 name lookup skips descriptors whose field validation fails.
        assert!(encode_named(&mut module, "bx", std::vec![immediate(99), immediate(99)]).is_err());

        set_thumb(&mut module);
        let thumb16_desc = some!(super::tables::T16_TABLE.first());
        let t16_by_name = Instruction::new(
            super::T16_TABLE_OPCODE_BASE,
            must!(module.intern(thumb16_desc.name)),
        );
        assert_eq!(
            must!(encode_instruction(&module, &t16_by_name)),
            super::halfword_bytes(&module, thumb16_desc.value)
        );
        // Thumb-16 name lookup continues past descriptors whose field width rejects the operand.
        assert!(encode_named(&mut module, "setpan", std::vec![immediate(99)]).is_err());
        let eq = Operand::ConditionCode(must!(module.intern("eq")));
        assert_eq!(
            must!(encode_named(&mut module, "b", std::vec![immediate(8), eq])),
            super::halfword_bytes(&module, 0xd004)
        );
    }

    fn mem(
        module: &mut AsmModule,
        base: &str,
        index: Option<&str>,
        scale: u8,
        displacement: Option<i128>,
    ) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern(base)),
                class: None,
                index: None,
            }),
            index: index.map(|name| Register {
                name: must!(module.intern(name)),
                class: None,
                index: None,
            }),
            scale,
            displacement: displacement.map(Expr::Integer),
        })
    }

    fn wrap_tag(module: &mut AsmModule, tag: &str, fields: alloc::vec::Vec<Operand>) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(tag)),
            fields,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises typed A32, T16, and T32 registers, memory, shifts, VFP, and error paths"
    )]
    fn typed_a32_t16_and_t32_operands_round_trip_and_validate() {
        let mut a32 = module(Endianness::Little);

        // A32 conditional suffix & explicit condition code on table forms.
        let lr = register(&mut a32, "lr", 14);
        assert_eq!(
            must!(encode_named(&mut a32, "bxeq", std::vec![lr.clone()])),
            0x012f_ff1e_u32.to_le_bytes()
        );
        let eq = Operand::ConditionCode(must!(a32.intern("eq")));
        assert_eq!(
            must!(encode_named(&mut a32, "bxeq", std::vec![lr.clone(), eq])),
            0x012f_ff1e_u32.to_le_bytes()
        );
        let ne = Operand::ConditionCode(must!(a32.intern("ne")));
        assert!(encode_named(&mut a32, "bxeq", std::vec![lr, ne]).is_err());

        // A32 memory: offset +/-, pre-index, post-index, register-index, shifted-index, halfword, vldr.
        let r0 = register(&mut a32, "r0", 0);
        let m_pos = mem(&mut a32, "r1", None, 1, Some(12));
        assert_eq!(
            must!(encode_named(&mut a32, "ldr", std::vec![r0.clone(), m_pos])),
            0xe591_000c_u32.to_le_bytes()
        );
        let m_neg = mem(&mut a32, "r1", None, 1, Some(-4));
        assert_eq!(
            must!(encode_named(&mut a32, "str", std::vec![r0.clone(), m_neg])),
            0xe501_0004_u32.to_le_bytes()
        );
        let m_pre_inner = mem(&mut a32, "r1", None, 1, Some(4));
        let m_pre = wrap_tag(&mut a32, "pre_index", std::vec![m_pre_inner]);
        assert_eq!(
            must!(encode_named(&mut a32, "ldr", std::vec![r0.clone(), m_pre])),
            0xe5b1_0004_u32.to_le_bytes()
        );
        let m_post_inner = mem(&mut a32, "r1", None, 1, Some(4));
        let m_post = wrap_tag(&mut a32, "post_index", std::vec![m_post_inner]);
        assert_eq!(
            must!(encode_named(&mut a32, "ldr", std::vec![r0.clone(), m_post])),
            0xe491_0004_u32.to_le_bytes()
        );
        let m_idx = mem(&mut a32, "r1", Some("r2"), 1, None);
        assert_eq!(
            must!(encode_named(&mut a32, "ldr", std::vec![r0.clone(), m_idx])),
            0xe791_0002_u32.to_le_bytes()
        );
        let m_half = mem(&mut a32, "r1", None, 1, Some(16));
        assert_eq!(
            must!(encode_named(
                &mut a32,
                "ldrh",
                std::vec![r0.clone(), m_half]
            )),
            0xe1d1_01b0_u32.to_le_bytes()
        );
        let m_half_idx = mem(&mut a32, "r1", Some("r2"), 1, None);
        assert_eq!(
            must!(encode_named(&mut a32, "ldrh", std::vec![r0, m_half_idx])),
            0xe191_00b2_u32.to_le_bytes()
        );

        // A32 VFP s/d registers and vldr.
        let s0 = Operand::Register(Register {
            name: must!(a32.intern("s0")),
            class: Some(must!(a32.intern("fpr32"))),
            index: Some(0),
        });
        let s1 = Operand::Register(Register {
            name: must!(a32.intern("s1")),
            class: Some(must!(a32.intern("fpr32"))),
            index: Some(1),
        });
        let s2 = Operand::Register(Register {
            name: must!(a32.intern("s2")),
            class: Some(must!(a32.intern("fpr32"))),
            index: Some(2),
        });
        assert_eq!(
            must!(encode_named(
                &mut a32,
                "vadd",
                std::vec![s0.clone(), s1, s2]
            )),
            0xee30_0a81_u32.to_le_bytes()
        );
        let m_vldr = mem(&mut a32, "r1", None, 1, Some(8));
        assert_eq!(
            must!(encode_named(&mut a32, "vldr", std::vec![s0, m_vldr])),
            0xed91_0a02_u32.to_le_bytes()
        );

        // Thumb-16 & Thumb-32 typed forms.
        let mut thumb = module(Endianness::Little);
        set_thumb(&mut thumb);
        let r0 = register(&mut thumb, "r0", 0);
        let r1 = register(&mut thumb, "r1", 1);
        let r2 = register(&mut thumb, "r2", 2);
        let sp = register(&mut thumb, "sp", 13);
        let m_t16 = mem(&mut thumb, "r1", None, 1, Some(16));
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "ldr",
                std::vec![r0.clone(), m_t16]
            )),
            0x6908_u16.to_le_bytes()
        );
        let m_t32_imm12 = mem(&mut thumb, "r1", None, 1, Some(256));
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "ldr",
                std::vec![r0.clone(), m_t32_imm12]
            )),
            super::thumb_word_bytes(0xf8d1_0100, &thumb)
        );
        let m_t32_neg = mem(&mut thumb, "r1", None, 1, Some(-16));
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "ldr",
                std::vec![r0.clone(), m_t32_neg]
            )),
            super::thumb_word_bytes(0xf851_0c10, &thumb)
        );
        let m_t32_scaled = mem(&mut thumb, "r1", Some("r2"), 4, None);
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "ldr",
                std::vec![r0.clone(), m_t32_scaled]
            )),
            super::thumb_word_bytes(0xf851_0022, &thumb)
        );
        let t32_shift = shifted_register(&mut thumb, "r2", 2, "lsl", Some(immediate(3)));
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "add",
                std::vec![r0.clone(), r1.clone(), t32_shift]
            )),
            super::thumb_word_bytes(0xeb01_00c2, &thumb)
        );
        assert_eq!(
            must!(encode_named(
                &mut thumb,
                "add",
                std::vec![sp, immediate(16)]
            )),
            0xb004_u16.to_le_bytes()
        );
        let m_pc = mem(&mut thumb, "pc", None, 1, Some(8));
        assert_eq!(
            must!(encode_named(&mut thumb, "ldr", std::vec![r0.clone(), m_pc])),
            0x4802_u16.to_le_bytes()
        );
        let m_sp = mem(&mut thumb, "sp", None, 1, Some(12));
        assert_eq!(
            must!(encode_named(&mut thumb, "ldr", std::vec![r0.clone(), m_sp])),
            0x9803_u16.to_le_bytes()
        );

        // Decode unshifted and lsl-shifted A32 reg-index ldr, RRX shift, plain-reg shift shorthand, and T32 scale=2.
        assert_exact_decode(&mut a32, &0xe791_0002_u32.to_le_bytes(), "ldr");
        assert_exact_decode(&mut a32, &0xe791_0102_u32.to_le_bytes(), "ldr");
        assert_exact_decode(&mut a32, &0x0791_0062_u32.to_le_bytes(), "ldr");
        let rrx_op = shifted_register(&mut a32, "r2", 2, "rrx", None);
        let r0_a32 = register(&mut a32, "r0", 0);
        let r1_a32 = register(&mut a32, "r1", 1);
        let r2_a32 = register(&mut a32, "r2", 2);
        let m_rrx_base = mem(&mut a32, "r1", None, 1, None);
        let plus_sym = Operand::Opaque(must!(a32.intern("+")));
        let shifted_mem_rrx = wrap_tag(
            &mut a32,
            "shifted_memory",
            std::vec![m_rrx_base, plus_sym, rrx_op],
        );
        assert!(
            encode_named(
                &mut a32,
                "a32_ldr_1061",
                std::vec![r0_a32.clone(), shifted_mem_rrx]
            )
            .is_ok()
        );
        assert!(
            encode_named(
                &mut thumb,
                "t32_and_964",
                std::vec![r0.clone(), r1.clone(), r2.clone()]
            )
            .is_ok()
        );
        let m_t32_s2 = mem(&mut thumb, "r1", Some("r2"), 2, None);
        assert!(encode_named(&mut thumb, "t32_ldr_472", std::vec![r0.clone(), m_t32_s2]).is_ok());

        // Exercise A32/T32/T16 typed error paths.
        exercise_arm_typed_error_paths(
            &mut a32, &mut thumb, &r0_a32, &r1_a32, &r2_a32, &r0, &r1, &r2,
        );
    }

    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "covers every typed-table validation error edge across A32, T16, and T32"
    )]
    fn exercise_arm_typed_error_paths(
        a32: &mut AsmModule,
        thumb: &mut AsmModule,
        r0_a32: &Operand,
        r1_a32: &Operand,
        r2_a32: &Operand,
        r0: &Operand,
        r1: &Operand,
        r2: &Operand,
    ) {
        // Suffix condition on unconditional A32 instruction (e.g. a32_vand_365 has no cond).
        assert!(encode_named(a32, "vandeq", std::vec![]).is_err());

        // Register-shift errors on a32_and_971 (Rn, Rd, ShiftReg).
        let lsl_a32 = Operand::Opaque(must!(a32.intern("lsl")));
        let plus_a32 = Operand::Opaque(must!(a32.intern("+")));
        let star_a32 = Operand::Opaque(must!(a32.intern("*")));
        let bad_tag = wrap_tag(
            a32,
            "wrong",
            std::vec![r0_a32.clone(), r1_a32.clone(), r2_a32.clone()],
        );
        let rrx_3 = shifted_register(a32, "r2", 2, "rrx", Some(r1_a32.clone()));
        let bad_sh_len = wrap_tag(a32, "shift", std::vec![r2_a32.clone()]);
        let bad_sh_rm = wrap_tag(
            a32,
            "shift",
            std::vec![immediate(0), lsl_a32.clone(), r1_a32.clone()],
        );
        let bad_sh_amt = wrap_tag(
            a32,
            "shift",
            std::vec![r2_a32.clone(), lsl_a32.clone(), immediate(1)],
        );
        for bad in [
            immediate(0),
            bad_tag.clone(),
            bad_sh_len.clone(),
            bad_sh_rm,
            rrx_3,
            bad_sh_amt,
        ] {
            assert!(
                encode_named(
                    a32,
                    "a32_and_971",
                    std::vec![r1_a32.clone(), r0_a32.clone(), bad]
                )
                .is_err()
            );
        }

        // Immediate-shift errors on a32_and_1006 (Rn, Rd, ShiftImm).
        let bad_sh_imm_rm = wrap_tag(a32, "shift", std::vec![immediate(0), lsl_a32, immediate(1)]);
        let rrx_extra = shifted_register(a32, "r2", 2, "rrx", Some(immediate(1)));
        let shift_amt_32 = shifted_register(a32, "r2", 2, "lsl", Some(immediate(32)));
        let shift_lsr_0 = shifted_register(a32, "r2", 2, "lsr", Some(immediate(0)));
        let shift_ror_32 = shifted_register(a32, "r2", 2, "ror", Some(immediate(32)));
        for bad in [
            immediate(0),
            bad_tag,
            bad_sh_len,
            bad_sh_imm_rm,
            rrx_extra,
            shift_amt_32,
            shift_lsr_0,
            shift_ror_32,
        ] {
            assert!(
                encode_named(
                    a32,
                    "a32_and_1006",
                    std::vec![r1_a32.clone(), r0_a32.clone(), bad]
                )
                .is_err()
            );
        }

        // A32 memory errors: uimm12, SplitUimm8, ShiftedIndex, RegIndex, scale/base/disp/vldr.
        let m_idx = mem(a32, "r1", Some("r2"), 1, None);
        let m_scale = mem(a32, "r1", None, 2, None);
        let m_nobase = Operand::Memory(MemoryOperand::new());
        let m_sym = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(a32.intern("r1")),
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(must!(a32.intern("sym")))),
        });
        let m_oob = mem(a32, "r1", None, 1, Some(5000));
        let m_huge = mem(a32, "r1", None, 1, Some(1_i128 << 40));
        let m_nz_inner = mem(a32, "r1", None, 1, Some(4));
        let m_bad_nz = wrap_tag(a32, "neg_zero", std::vec![m_nz_inner]);
        let m_bad_nz_len = wrap_tag(a32, "neg_zero", std::vec![]);
        let m_bad_nz_op = wrap_tag(a32, "neg_zero", std::vec![immediate(0)]);
        for bad in [
            immediate(0),
            m_idx.clone(),
            m_scale,
            m_nobase,
            m_sym,
            m_oob,
            m_huge,
            m_bad_nz,
            m_bad_nz_len,
            m_bad_nz_op,
        ] {
            assert!(encode_named(a32, "a32_ldr_1077", std::vec![r0_a32.clone(), bad]).is_err());
        }
        let ldr_pre_name = some!(
            super::tables::A32_TABLE
                .iter()
                .find(|d| d.mnemonic == "ldr" && (d.value & 0x0770_0000) == 0x0530_0000)
        )
        .name;
        let bad_pre_len = wrap_tag(a32, "pre_index", std::vec![]);
        assert!(encode_named(a32, ldr_pre_name, std::vec![r0_a32.clone(), bad_pre_len]).is_err());
        let ldrh_imm_name = some!(
            super::tables::A32_TABLE
                .iter()
                .find(|d| d.mnemonic == "ldrh" && (d.value & 0x0160_0000) == 0x0140_0000)
        )
        .name;
        let ldrh_reg_name = some!(
            super::tables::A32_TABLE
                .iter()
                .find(|d| d.mnemonic == "ldrh" && (d.value & 0x0160_0000) == 0x0100_0000)
        )
        .name;
        let vldr_s_name = some!(
            super::tables::A32_TABLE
                .iter()
                .find(|d| d.mnemonic == "vldr" && (d.value & 0x0000_0f00) == 0x0000_0a00)
        )
        .name;
        let m_half_oob = mem(a32, "r1", None, 1, Some(300));
        assert!(
            encode_named(a32, ldrh_imm_name, std::vec![r0_a32.clone(), m_idx.clone()]).is_err()
        );
        assert!(encode_named(a32, ldrh_imm_name, std::vec![r0_a32.clone(), m_half_oob]).is_err());

        let m_base = mem(a32, "r1", None, 1, None);
        let m_disp = mem(a32, "r1", None, 1, Some(4));
        let bad_sm_tag = wrap_tag(
            a32,
            "wrong",
            std::vec![m_base.clone(), immediate(0), immediate(0)],
        );
        let bad_shifted_mem_arity = wrap_tag(a32, "shifted_memory", std::vec![]);
        let bad_sm_base_op = wrap_tag(
            a32,
            "shifted_memory",
            std::vec![immediate(0), plus_a32.clone(), r2_a32.clone()],
        );
        let bad_sm_base_idx = wrap_tag(
            a32,
            "shifted_memory",
            std::vec![m_idx.clone(), plus_a32.clone(), r2_a32.clone()],
        );
        let bad_sm_base_disp = wrap_tag(
            a32,
            "shifted_memory",
            std::vec![m_disp, plus_a32, r2_a32.clone()],
        );
        let bad_sm_sign_op = wrap_tag(
            a32,
            "shifted_memory",
            std::vec![m_base.clone(), immediate(0), r2_a32.clone()],
        );
        let bad_sm_sign_val = wrap_tag(
            a32,
            "shifted_memory",
            std::vec![m_base.clone(), star_a32, r2_a32.clone()],
        );
        for bad in [
            m_base.clone(),
            immediate(0),
            bad_sm_tag,
            bad_shifted_mem_arity,
            bad_sm_base_op,
            bad_sm_base_idx,
            bad_sm_base_disp,
            bad_sm_sign_op,
            bad_sm_sign_val,
        ] {
            assert!(encode_named(a32, "a32_ldr_1061", std::vec![r0_a32.clone(), bad]).is_err());
        }
        let bad_neg_idx_tag = wrap_tag(a32, "wrong", std::vec![m_idx]);
        let bad_neg_idx_len = wrap_tag(a32, "neg_index", std::vec![]);
        let bad_neg_idx_op = wrap_tag(a32, "neg_index", std::vec![immediate(0)]);
        for bad in [
            immediate(0),
            m_base,
            bad_neg_idx_tag,
            bad_neg_idx_len,
            bad_neg_idx_op,
        ] {
            assert!(encode_named(a32, ldrh_reg_name, std::vec![r0_a32.clone(), bad]).is_err());
        }

        // VFP register and vldr alignment errors.
        let s0 = Operand::Register(Register {
            name: must!(a32.intern("s0")),
            class: None,
            index: None,
        });
        let s_empty = Operand::Register(Register {
            name: must!(a32.intern("")),
            class: None,
            index: None,
        });
        let s_badnum = Operand::Register(Register {
            name: must!(a32.intern("sxx")),
            class: None,
            index: None,
        });
        let s32 = Operand::Register(Register {
            name: must!(a32.intern("s32")),
            class: None,
            index: None,
        });
        let s_badidx = Operand::Register(Register {
            name: must!(a32.intern("s0")),
            class: None,
            index: Some(1),
        });
        let s_badcls = Operand::Register(Register {
            name: must!(a32.intern("s0")),
            class: Some(must!(a32.intern("fpr64"))),
            index: Some(0),
        });
        let m_vldr_ok = mem(a32, "r1", None, 1, Some(4));
        let m_vldr_unalign = mem(a32, "r1", None, 1, Some(3));
        for bad in [immediate(0), s_empty, s_badnum, s32, s_badidx, s_badcls] {
            assert!(encode_named(a32, vldr_s_name, std::vec![bad, m_vldr_ok.clone()]).is_err());
        }
        assert!(
            encode_named(
                a32,
                vldr_s_name,
                std::vec![s0.clone(), m_vldr_unalign.clone()]
            )
            .is_err()
        );
        assert!(encode_named(a32, "vldr", std::vec![s0, m_vldr_unalign]).is_err());

        // T32 memory errors (ScaledIndex, unsigned imm12 negative, base-only missing index).
        let m_t32_bad_scale = mem(thumb, "r1", Some("r2"), 3, None);
        let m_t32_no_idx = mem(thumb, "r1", None, 1, None);
        let m_t32_neg = mem(thumb, "r1", None, 1, Some(-4));
        assert!(encode_named(thumb, "t32_ldr_472", std::vec![r0.clone(), immediate(0)]).is_err());
        assert!(
            encode_named(thumb, "t32_ldr_472", std::vec![r0.clone(), m_t32_bad_scale]).is_err()
        );
        assert!(encode_named(thumb, "t32_ldr_472", std::vec![r0.clone(), m_t32_no_idx]).is_err());
        assert!(encode_named(thumb, "t32_ldr_1023", std::vec![r0.clone(), m_t32_neg]).is_err());
        let m_t32_nz_inner = mem(thumb, "r1", None, 1, None);
        let m_t32_nz = wrap_tag(thumb, "neg_zero", std::vec![m_t32_nz_inner]);
        assert!(encode_named(thumb, "t32_ldr_1023", std::vec![r0.clone(), m_t32_nz]).is_err());

        // T16 error paths (SpImm7, MemRegIndex, MemImm5, MemPc/Sp, BCond, ShiftImm5, low reg, scaled, sym).
        let r9 = register(thumb, "r9", 9);
        let sp = register(thumb, "sp", 13);
        let m_t16_nobase = Operand::Memory(MemoryOperand::new());
        let m_t16_noindex = mem(thumb, "r1", None, 1, None);
        let m_t16_hi_base = mem(thumb, "r9", None, 1, None);
        let m_t16_sym = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(thumb.intern("r1")),
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(must!(thumb.intern("sym")))),
        });
        assert!(encode_named(thumb, "t16_add_38", std::vec![r0.clone(), immediate(4)]).is_err());
        assert!(encode_named(thumb, "t16_add_38", std::vec![sp, immediate(3)]).is_err());
        assert!(encode_named(thumb, "t16_ldr_55", std::vec![r0.clone(), immediate(0)]).is_err());
        assert!(
            encode_named(
                thumb,
                "t16_ldr_55",
                std::vec![r0.clone(), m_t16_nobase.clone()]
            )
            .is_err()
        );
        assert!(
            encode_named(
                thumb,
                "t16_ldr_55",
                std::vec![r0.clone(), m_t16_noindex.clone()]
            )
            .is_err()
        );
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r9, m_t16_noindex]).is_err());
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), immediate(0)]).is_err());
        assert!(
            encode_named(
                thumb,
                "t16_ldr_69",
                std::vec![r0.clone(), m_t16_nobase.clone()]
            )
            .is_err()
        );
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), m_t16_hi_base]).is_err());
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), m_t16_sym]).is_err());
        let m_t16_idx = mem(thumb, "r1", Some("r2"), 1, None);
        let m_t16_neg = mem(thumb, "r1", None, 1, Some(-4));
        let m_t16_unalign = mem(thumb, "r1", None, 1, Some(3));
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), m_t16_idx]).is_err());
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), m_t16_neg]).is_err());
        assert!(encode_named(thumb, "t16_ldr_69", std::vec![r0.clone(), m_t16_unalign]).is_err());
        let m_t16_pc_idx = mem(thumb, "pc", Some("r2"), 1, None);
        assert!(encode_named(thumb, "t16_ldr_67", std::vec![r0.clone(), immediate(0)]).is_err());
        assert!(encode_named(thumb, "t16_ldr_67", std::vec![r0.clone(), m_t16_nobase]).is_err());
        assert!(encode_named(thumb, "t16_ldr_67", std::vec![r0.clone(), m_t16_pc_idx]).is_err());
        let eq = Operand::ConditionCode(must!(thumb.intern("eq")));
        assert!(encode_named(thumb, "t16_b_81", std::vec![r0.clone(), eq.clone()]).is_err());
        assert!(encode_named(thumb, "t16_b_81", std::vec![immediate(3), eq.clone()]).is_err());
        assert!(encode_named(thumb, "t16_b_81", std::vec![immediate(256), eq]).is_err());
        let shift_hi = shifted_register(thumb, "r9", 9, "lsl", Some(immediate(1)));
        assert!(encode_named(thumb, "t16_mov_82", std::vec![r0.clone(), shift_hi]).is_err());
        let _ = (r1, r2);
    }
}

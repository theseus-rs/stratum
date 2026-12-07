#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

mod a64_table;
mod typed_table;

const RAW_FORMS: usize = 1;
const TABLE_OPCODE_BASE: u32 = 100;

const AARCH64_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Arm Limited, Arm Architecture Reference Manual for A-profile architecture (ARM DDI 0487)",
        license: "public-specification (Copyright 2013-2026 Arm Limited or its affiliates. All rights reserved; Non-Confidential; bare hardware encoding facts only)",
        baseline: "Issue M.d (2026-09-29); DDI0487M_d_a-profile_architecture_reference_manual.pdf SHA-256 80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5; Chapter C4 (4,301 A64 leaf entries expanded to 4,993 disjoint mask/value forms)",
    },
    TableProvenance {
        source: "Stratum first-party AArch64 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "First-party assignment masks, typed register/memory/shift/extend/predicate/condition table codec, operand validation, raw fallback, and round-trip tests",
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

const FEATURES: &[&str] = &[
    "a64-fixed32",
    "base-control-flow",
    "adr",
    "move-wide-zero",
    "svc",
    "dpimm",
    "dpreg",
    "ldst",
    "lse",
    "fp-simd",
    "crypto",
    "mte",
    "system",
    "sve",
    "sve2",
    "sme",
    "sme2",
    "raw",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum AssignmentKind {
    Adr,
    Movz32,
    Movz64,
    BCond,
    Svc,
    Nop,
    Br,
    Blr,
    Ret,
    B,
    Bl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GprWidth {
    W32,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GprRole {
    General,
    Zero,
    StackPointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GprOperand {
    index: u32,
    width: GprWidth,
    role: GprRole,
}

#[derive(Debug, Clone, Copy)]
struct AssignmentSpec {
    kind: AssignmentKind,
    mnemonic: &'static str,
    mask: u32,
    value: u32,
}

// Neutral fixed-bit assignments derived from bare A64 encoding facts in
// Arm Architecture Reference Manual for A-profile architecture (ARM DDI 0487 M.d), Chapter C4.
const A64_ASSIGNMENTS: &[AssignmentSpec] = &[
    assignment(AssignmentKind::Adr, "adr", 0x9f00_0000, 0x1000_0000),
    assignment(AssignmentKind::Movz32, "movz", 0xffc0_0000, 0x5280_0000),
    assignment(AssignmentKind::Movz64, "movz", 0xff80_0000, 0xd280_0000),
    assignment(AssignmentKind::BCond, "b.cond", 0xff00_0010, 0x5400_0000),
    assignment(AssignmentKind::Svc, "svc", 0xffe0_001f, 0xd400_0001),
    assignment(AssignmentKind::Nop, "nop", u32::MAX, 0xd503_201f),
    assignment(AssignmentKind::Br, "br", 0xffff_fc1f, 0xd61f_0000),
    assignment(AssignmentKind::Blr, "blr", 0xffff_fc1f, 0xd63f_0000),
    assignment(AssignmentKind::Ret, "ret", 0xffff_fc1f, 0xd65f_0000),
    assignment(AssignmentKind::B, "b", 0xfc00_0000, 0x1400_0000),
    assignment(AssignmentKind::Bl, "bl", 0xfc00_0000, 0x9400_0000),
];

const fn assignment(
    kind: AssignmentKind,
    mnemonic: &'static str,
    mask: u32,
    value: u32,
) -> AssignmentSpec {
    AssignmentSpec {
        kind,
        mnemonic,
        mask,
        value,
    }
}

/// Compatibility seed instruction definitions for the AArch64 backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x1f, 0x20, 0x03, 0xd5],
        big: Some(&[0xd5, 0x03, 0x20, 0x1f]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "ret",
        operands: &[],
        little: &[0xc0, 0x03, 0x5f, 0xd6],
        big: Some(&[0xd6, 0x5f, 0x03, 0xc0]),
    },
];

/// All 4,993 A64 structured encoding forms derived from ARM DDI 0487 M.d plus the raw 32-bit fallback form.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS + a64_table::A64_ASSIGNMENT_COUNT;

/// Family metadata (aliases, modes, features, and provenance) for AArch64.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Aarch64,
    aliases: &["aarch64", "aarch64_be", "arm64"],
    modes: &["a64"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: AARCH64_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized AArch64 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Aarch64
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
        let word = if instruction.opcode >= TABLE_OPCODE_BASE {
            typed_table::encode_table_by_opcode(
                module,
                instruction.opcode,
                mnemonic,
                &instruction.operands,
            )?
        } else {
            encode_word(module, mnemonic, &instruction.operands)?
        };
        Ok(word_bytes(module, word))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(raw) = bytes.get(..4) else {
            return Ok(None);
        };
        let raw: [u8; 4] = raw
            .try_into()
            .ok()
            .ok_or(Error::Malformed("aarch64 instruction width"))?;
        let word = match endian(module) {
            Endianness::Big => u32::from_be_bytes(raw),
            Endianness::Little => u32::from_le_bytes(raw),
        };
        if let Some(instruction) = decoded_alias(module, word, raw)? {
            return Ok(Some((instruction, 4)));
        }

        Ok(Some((decode_word(module, word, raw)?, 4)))
    }
}

/// Constructs a new AArch64 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn assignment_spec(kind: AssignmentKind) -> Result<&'static AssignmentSpec> {
    A64_ASSIGNMENTS
        .get(usize::from(kind as u8))
        .ok_or(Error::Malformed("aarch64 assignment manifest"))
}

fn classify_assignment(word: u32) -> Option<AssignmentKind> {
    A64_ASSIGNMENTS
        .iter()
        .find(|spec| word & spec.mask == spec.value)
        .map(|spec| spec.kind)
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    match mnemonic {
        "insn" | ".inst" | ".word" => raw_u32(module, operands, "aarch64 raw instruction"),
        "nop" => {
            expect_operands(operands, 0, "aarch64 nop")?;
            Ok(assignment_spec(AssignmentKind::Nop)?.value)
        }
        "ret" => encode_ret(module, operands),
        "br" => encode_register_branch(module, operands, AssignmentKind::Br, "aarch64 br"),
        "blr" => encode_register_branch(module, operands, AssignmentKind::Blr, "aarch64 blr"),
        "svc" => encode_exception(module, operands, AssignmentKind::Svc, "aarch64 svc"),
        "b" => encode_branch(module, operands, AssignmentKind::B, 26, "aarch64 b"),
        "bl" => encode_branch(module, operands, AssignmentKind::Bl, 26, "aarch64 bl"),
        "adr" => encode_adr(module, operands),
        "movz" => encode_movz(module, operands),
        _ => {
            if let Some(cond) = mnemonic.strip_prefix("b.") {
                encode_cond_branch(module, operands, cond)
            } else {
                typed_table::encode_table_by_name(module, mnemonic, operands)
            }
        }
    }
}

fn encode_ret(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let rn = match operands {
        [] => 30,
        [_] => checked_x_register(module, operand(operands, 0)?, "aarch64 ret register")?,
        _ => return Err(Error::Malformed("aarch64 ret")),
    };
    Ok(assignment_spec(AssignmentKind::Ret)?.value | (rn << 5))
}

fn encode_register_branch(
    module: &AsmModule,
    operands: &[Operand],
    kind: AssignmentKind,
    what: &'static str,
) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let rn = checked_x_register(module, operand(operands, 0)?, what)?;
    Ok(assignment_spec(kind)?.value | (rn << 5))
}

fn encode_exception(
    module: &AsmModule,
    operands: &[Operand],
    kind: AssignmentKind,
    what: &'static str,
) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let imm = unsigned_immediate(module, operand(operands, 0)?, 0xffff, what)?;
    Ok(assignment_spec(kind)?.value | (imm << 5))
}

fn encode_branch(
    module: &AsmModule,
    operands: &[Operand],
    kind: AssignmentKind,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let imm = scaled_signed_immediate(module, operand(operands, 0)?, 4, bits, what)?;
    Ok(assignment_spec(kind)?.value | imm)
}

fn encode_cond_branch(module: &AsmModule, operands: &[Operand], cond: &str) -> Result<u32> {
    expect_operands(operands, 1, "aarch64 conditional branch")?;
    let cond = condition_code(cond).ok_or(Error::Unsupported("aarch64 condition code"))?;
    let target = operand(operands, 0)?;
    let imm = scaled_signed_immediate(module, target, 4, 19, "aarch64 conditional branch")?;
    Ok(assignment_spec(AssignmentKind::BCond)?.value | (imm << 5) | cond)
}

fn encode_adr(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "aarch64 adr")?;
    let rd = checked_x_register(module, operand(operands, 0)?, "aarch64 adr register")?;
    let imm = signed_immediate(module, operand(operands, 1)?, 21, "aarch64 adr")?;
    let immlo = imm & 0b11;
    let immhi = (imm >> 2) & 0x7_ffff;
    Ok(assignment_spec(AssignmentKind::Adr)?.value | (immlo << 29) | (immhi << 5) | rd)
}

fn encode_movz(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    if !matches!(operands.len(), 2 | 3) {
        return Err(Error::Malformed("aarch64 movz"));
    }
    let rd_operand = operand(operands, 0)?;
    let register = gpr_operand(module, rd_operand)?;
    if register.role == GprRole::StackPointer {
        return Err(Error::ValueOutOfRange("aarch64 movz register"));
    }
    let rd = register.index;
    let imm = unsigned_immediate(module, operand(operands, 1)?, 0xffff, "aarch64 movz")?;
    let shift = match operands.get(2) {
        Some(operand) => unsigned_immediate(module, operand, 48, "aarch64 movz shift")?,
        None => 0,
    };
    if shift % 16 != 0 {
        return Err(Error::ValueOutOfRange("aarch64 movz shift"));
    }
    let hw = shift / 16;
    if register.width == GprWidth::W32 && hw > 1 {
        return Err(Error::ValueOutOfRange("aarch64 movz shift"));
    }
    let kind = if register.width == GprWidth::W32 {
        AssignmentKind::Movz32
    } else {
        AssignmentKind::Movz64
    };
    Ok(assignment_spec(kind)?.value | (hw << 21) | (imm << 5) | rd)
}

fn decoded_alias(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if classify_assignment(word) == Some(AssignmentKind::Nop) {
        return Ok(Some(decoded_simple(module, 1, "nop", raw)?));
    }
    if classify_assignment(word) == Some(AssignmentKind::Ret) && (word >> 5) & 0x1f == 30 {
        return Ok(Some(decoded_simple(module, 2, "ret", raw)?));
    }
    Ok(None)
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if let Some(instruction) = decode_branch(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = decode_cond_branch(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = decode_register_branch(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = decode_exception(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = decode_adr(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = decode_movz(module, word, raw)? {
        return Ok(instruction);
    }
    if let Some(instruction) = typed_table::decode_table_word(module, word, raw)? {
        return Ok(instruction);
    }
    decoded_raw(module, word, raw)
}

fn decode_branch(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let Some(kind @ (AssignmentKind::B | AssignmentKind::Bl)) = classify_assignment(word) else {
        return Ok(None);
    };
    let mnemonic = assignment_spec(kind)?.mnemonic;
    let mut instruction = decoded_simple(module, 0, mnemonic, raw)?;
    instruction.operands.push(Operand::Immediate(Expr::Integer(
        sign_extend(word & 0x03ff_ffff, 26) << 2,
    )));
    Ok(Some(instruction))
}

fn decode_cond_branch(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if classify_assignment(word) != Some(AssignmentKind::BCond) {
        return Ok(None);
    }
    let condition = condition_name(word & 0x0f).ok_or(Error::ValueOutOfRange(
        "aarch64 conditional branch condition",
    ))?;
    let mnemonic = alloc::format!("b.{condition}");
    let mut instruction = decoded_simple(module, 0, &mnemonic, raw)?;
    instruction.operands.push(Operand::Immediate(Expr::Integer(
        sign_extend((word >> 5) & 0x7_ffff, 19) << 2,
    )));
    Ok(Some(instruction))
}

fn decode_register_branch(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let Some(kind @ (AssignmentKind::Br | AssignmentKind::Blr | AssignmentKind::Ret)) =
        classify_assignment(word)
    else {
        return Ok(None);
    };
    let mnemonic = assignment_spec(kind)?.mnemonic;
    let rn = (word >> 5) & 0x1f;
    let mut instruction = decoded_simple(module, 0, mnemonic, raw)?;
    if mnemonic != "ret" || rn != 30 {
        instruction
            .operands
            .push(decoded_register(module, rn, true)?);
    }
    Ok(Some(instruction))
}

fn decode_exception(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if classify_assignment(word) != Some(AssignmentKind::Svc) {
        return Ok(None);
    }
    let mut instruction = decoded_simple(module, 0, "svc", raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            (word >> 5) & 0xffff,
        ))));
    Ok(Some(instruction))
}

fn decode_adr(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if classify_assignment(word) != Some(AssignmentKind::Adr) {
        return Ok(None);
    }
    let rd = word & 0x1f;
    let immlo = (word >> 29) & 0x3;
    let immhi = (word >> 5) & 0x7_ffff;
    let mut instruction = decoded_simple(module, 0, "adr", raw)?;
    instruction
        .operands
        .push(decoded_register(module, rd, true)?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(sign_extend(
            (immhi << 2) | immlo,
            21,
        ))));
    Ok(Some(instruction))
}

fn decode_movz(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let is_64 = match classify_assignment(word) {
        Some(AssignmentKind::Movz32) => false,
        Some(AssignmentKind::Movz64) => true,
        _ => return Ok(None),
    };
    let shift = ((word >> 21) & 0x3) * 16;
    let mut instruction = decoded_simple(module, 0, "movz", raw)?;
    instruction
        .operands
        .push(decoded_register(module, word & 0x1f, is_64)?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            (word >> 5) & 0xffff,
        ))));
    if shift != 0 {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(shift))));
    }
    Ok(Some(instruction))
}

fn decoded_simple(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mnemonic = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(opcode, mnemonic);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = decoded_simple(module, 0, "insn", raw)?;
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn decoded_register(module: &mut AsmModule, index: u32, is_64: bool) -> Result<Operand> {
    let name = if index == 31 {
        if is_64 { "xzr" } else { "wzr" }.into()
    } else if is_64 {
        alloc::format!("x{index}")
    } else {
        alloc::format!("w{index}")
    };
    let class = if is_64 { "gpr64" } else { "gpr32" };
    Ok(Operand::Register(stratum_asm::Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class)?),
        index: Some(
            u16::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("aarch64 register"))?,
        ),
    }))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 128 - u32::from(bits);
    (i128::from(value) << shift) >> shift
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match endian(module) {
        Endianness::Big => word.to_be_bytes().to_vec(),
        Endianness::Little => word.to_le_bytes().to_vec(),
    }
}

fn raw_u32(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let value = immediate_value(module, operand(operands, 0)?, what)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn unsigned_immediate(
    module: &AsmModule,
    operand: &Operand,
    max: u32,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    let value = u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))?;
    if value <= max {
        Ok(value)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u32::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn scaled_signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    scale: i128,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    if value % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = value / scale;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u32::try_from(scaled & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn immediate_value(module: &AsmModule, value: &Operand, what: &'static str) -> Result<i128> {
    match value {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        Operand::TargetSpecific { fields, .. } if fields.len() == 1 => {
            immediate_value(module, operand(fields, 0)?, what)
        }
        Operand::Immediate(_)
        | Operand::Expression(_)
        | Operand::Register(_)
        | Operand::Memory(_)
        | Operand::VectorLane(_)
        | Operand::Predicate(_)
        | Operand::Mask(_)
        | Operand::ConditionCode(_)
        | Operand::TargetSpecific { .. }
        | Operand::Opaque(_) => {
            let _ = module;
            Err(Error::Unsupported(what))
        }
    }
}

fn checked_x_register(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u32> {
    let register = gpr_operand(module, operand)?;
    if register.width != GprWidth::X64 || register.role == GprRole::StackPointer {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(register.index)
}

fn gpr_operand(module: &AsmModule, operand: &Operand) -> Result<GprOperand> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("aarch64 register"));
    };
    let name = module.resolve(register.name)?;
    let named = named_gpr(name)?;
    let explicit_index = register.index.map(u32::from);
    let named_index = named.map(|value| value.index);
    if let (Some(explicit), Some(from_name)) = (explicit_index, named_index)
        && explicit != from_name
    {
        return Err(Error::Malformed("aarch64 register index/name mismatch"));
    }
    let index = explicit_index
        .or(named_index)
        .ok_or(Error::Unsupported("aarch64 register"))?;
    if index > 31 {
        return Err(Error::ValueOutOfRange("aarch64 register"));
    }

    let class_width = match register
        .class
        .map(|class| module.resolve(class))
        .transpose()?
    {
        Some(class) if matches_ignore_ascii_case(class, &["gpr64", "x"]) => Some(GprWidth::X64),
        Some(class) if matches_ignore_ascii_case(class, &["gpr32", "w"]) => Some(GprWidth::W32),
        _ => None,
    };
    let named_width = named.map(|value| value.width);
    if let (Some(class), Some(from_name)) = (class_width, named_width)
        && class != from_name
    {
        return Err(Error::Malformed("aarch64 register width/name mismatch"));
    }
    let width = class_width
        .or(named_width)
        .ok_or(Error::Unsupported("aarch64 register width"))?;
    let role = named.map_or(
        if index == 31 {
            GprRole::Zero
        } else {
            GprRole::General
        },
        |value| value.role,
    );
    Ok(GprOperand { index, width, role })
}

fn named_gpr(name: &str) -> Result<Option<GprOperand>> {
    let name = name.trim_start_matches(['%', '$']);
    if name.eq_ignore_ascii_case("sp") {
        return Ok(Some(GprOperand {
            index: 31,
            width: GprWidth::X64,
            role: GprRole::StackPointer,
        }));
    }
    if name.eq_ignore_ascii_case("wsp") {
        return Ok(Some(GprOperand {
            index: 31,
            width: GprWidth::W32,
            role: GprRole::StackPointer,
        }));
    }
    if name.eq_ignore_ascii_case("xzr") {
        return Ok(Some(GprOperand {
            index: 31,
            width: GprWidth::X64,
            role: GprRole::Zero,
        }));
    }
    if name.eq_ignore_ascii_case("wzr") {
        return Ok(Some(GprOperand {
            index: 31,
            width: GprWidth::W32,
            role: GprRole::Zero,
        }));
    }
    let (width, rest) =
        if let Some(rest) = name.strip_prefix('x').or_else(|| name.strip_prefix('X')) {
            (GprWidth::X64, rest)
        } else if let Some(rest) = name.strip_prefix('w').or_else(|| name.strip_prefix('W')) {
            (GprWidth::W32, rest)
        } else {
            return Ok(None);
        };
    let index = rest
        .parse::<u32>()
        .map_err(|_| Error::Unsupported("aarch64 register"))?;
    if index > 30 {
        return Err(Error::ValueOutOfRange("aarch64 register"));
    }
    Ok(Some(GprOperand {
        index,
        width,
        role: GprRole::General,
    }))
}

#[cfg(test)]
fn register_index(module: &AsmModule, operand: &Operand) -> Result<u32> {
    Ok(gpr_operand(module, operand)?.index)
}

#[cfg(test)]
fn is_64_register(module: &AsmModule, operand: &Operand) -> Result<bool> {
    Ok(gpr_operand(module, operand)?.width == GprWidth::X64)
}

#[cfg(test)]
fn register_name_index(name: &str) -> Option<u32> {
    if matches_ignore_ascii_case(name, &["sp", "wsp", "xzr", "wzr"]) {
        return Some(31);
    }
    let rest = name
        .strip_prefix('x')
        .or_else(|| name.strip_prefix('X'))
        .or_else(|| name.strip_prefix('w'))
        .or_else(|| name.strip_prefix('W'))?;
    let Ok(index) = rest.parse::<u32>() else {
        return None;
    };
    if index <= 30 { Some(index) } else { None }
}

fn condition_name(value: u32) -> Option<&'static str> {
    match value {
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
        14 => Some("al"),
        15 => Some("nv"),
        _ => None,
    }
}

fn condition_code(name: &str) -> Option<u32> {
    for value in 0..16 {
        let condition = condition_name(value)?;
        if name.eq_ignore_ascii_case(condition) {
            return Some(value);
        }
    }
    None
}

fn matches_ignore_ascii_case(value: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| value.eq_ignore_ascii_case(choice))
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

#[cfg(test)]
mod first_party_tests {
    use super::{A64_ASSIGNMENTS, AssignmentKind, INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr $(,)?) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
            }
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            match $option {
                Some(value) => value,
                None => std::process::abort(),
            }
        };
    }

    fn reg(module: &mut AsmModule, name: &str, index: Option<u16>, class: Option<&str>) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: class.map(|class| must!(module.intern(class))),
            index,
        })
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode<F>(module: &mut AsmModule, mnemonic: &str, operands: F) -> Vec<u8>
    where
        F: FnOnce(&mut AsmModule) -> Vec<Operand>,
    {
        let operands = operands(module);
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        must!(backend().encode_instruction(module, &instruction))
    }

    fn decode(module: &mut AsmModule, bytes: &[u8]) -> (Instruction, usize) {
        some!(must!(backend().decode_instruction(module, bytes)))
    }

    fn roundtrip<F>(module: &mut AsmModule, mnemonic: &str, operands: F)
    where
        F: FnOnce(&mut AsmModule) -> Vec<Operand>,
    {
        let bytes = encode(module, mnemonic, operands);
        let (mut instruction, length) = decode(module, &bytes);
        assert_eq!(length, 4, "{mnemonic}");
        assert_eq!(
            must!(backend().encode_instruction(module, &instruction)),
            bytes,
            "cached {mnemonic}"
        );
        instruction.encoding = None;
        assert_eq!(
            must!(backend().encode_instruction(module, &instruction)),
            bytes,
            "structured {mnemonic}"
        );
    }

    const fn assignment_id(kind: AssignmentKind) -> &'static str {
        match kind {
            AssignmentKind::Adr => "a64_base_01",
            AssignmentKind::Movz32 => "a64_base_02",
            AssignmentKind::Movz64 => "a64_base_03",
            AssignmentKind::BCond => "a64_base_04",
            AssignmentKind::Svc => "a64_base_05",
            AssignmentKind::Nop => "a64_base_06",
            AssignmentKind::Br => "a64_base_07",
            AssignmentKind::Blr => "a64_base_08",
            AssignmentKind::Ret => "a64_base_09",
            AssignmentKind::B => "a64_base_10",
            AssignmentKind::Bl => "a64_base_11",
        }
    }

    fn mnemonic<'a>(module: &'a AsmModule, instruction: &Instruction) -> &'a str {
        must!(module.resolve(instruction.mnemonic))
    }

    #[test]
    fn metadata_reports_first_party_raw_coverage() {
        let backend = backend();
        assert_eq!(backend.family(), stratum_asm::IsaFamily::Aarch64);
        assert_eq!(backend.metadata().family, stratum_asm::IsaFamily::Aarch64);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(
            INSTRUCTION_FORMS,
            super::RAW_FORMS + super::a64_table::A64_ASSIGNMENT_COUNT
        );
        const { assert!(INSTRUCTION_FORMS >= 4350) };
        assert_eq!(INSTRUCTION_FORMS, 4994);
        assert!(backend.metadata().features.contains(&"raw"));
        assert!(backend.metadata().features.contains(&"sve2"));
        assert!(backend.metadata().features.contains(&"sme2"));
    }

    #[test]
    fn full_a64_table_is_consistent_and_round_trips_all_forms() {
        assert_eq!(
            super::a64_table::A64_TABLE.len(),
            super::a64_table::A64_ASSIGNMENT_COUNT
        );
        const { assert!(super::a64_table::A64_ASSIGNMENT_COUNT >= 4349) };

        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());
        for (index, desc) in super::a64_table::A64_TABLE.iter().enumerate() {
            assert_eq!(desc.value & !desc.mask, 0, "unmasked value {}", desc.name);
            assert!(!desc.mnemonic.is_empty(), "empty mnemonic {}", desc.name);
            if desc.mnemonic != "hint" {
                for other in super::a64_table::A64_TABLE.iter().skip(index + 1) {
                    if other.mnemonic != "hint" {
                        assert_ne!(
                            (desc.value ^ other.value) & (desc.mask & other.mask),
                            0,
                            "overlap between {} ({}) and {} ({})",
                            desc.name,
                            desc.mnemonic,
                            other.name,
                            other.mnemonic
                        );
                    }
                }
            }

            for sample in [desc.value, desc.value | !desc.mask] {
                let bytes = sample.to_le_bytes();
                let (mut decoded, len) = decode(&mut module, &bytes);
                assert_eq!(len, 4, "decode len {}", desc.name);
                if decoded.opcode >= super::TABLE_OPCODE_BASE {
                    let via_name = encode(&mut module, desc.name, |_| decoded.operands.clone());
                    assert_eq!(via_name, bytes, "encode by name {}", desc.name);
                }
                decoded.encoding = None;
                let reencoded = must!(backend().encode_instruction(&module, &decoded));
                assert_eq!(reencoded, bytes, "roundtrip {}", desc.name);
            }
        }

        // Verify mnemonic lookup for non-base A64 instructions (e.g., autiaz / extr).
        let autiaz = encode(&mut module, "autiaz", |_| vec![]);
        assert_eq!(autiaz, 0xd503_239f_u32.to_le_bytes());

        // Exercise table error paths for complete branch coverage.
        let mut bad_opcode = Instruction::new(99_999, must!(module.intern("add")));
        assert!(backend().encode_instruction(&module, &bad_opcode).is_err());

        bad_opcode.opcode = super::TABLE_OPCODE_BASE;
        assert!(backend().encode_instruction(&module, &bad_opcode).is_err());

        // Exercise mixed fixed-bit field validation (32-bit EXTR has imms='0xxxxx' at bit 10).
        let (extr_idx, extr_desc) = some!(
            super::a64_table::A64_TABLE
                .iter()
                .enumerate()
                .find(|(_, desc)| desc.mnemonic == "extr" && (desc.mask & (1 << 15)) != 0)
        );
        let extr_opcode = super::TABLE_OPCODE_BASE + must!(u32::try_from(extr_idx));
        let bad_extr_w = vec![
            reg(&mut module, "w0", None, None),
            reg(&mut module, "w1", None, None),
            imm(63),
            reg(&mut module, "w2", None, None),
        ];
        let good_extr_x = vec![
            reg(&mut module, "x0", None, None),
            reg(&mut module, "x1", None, None),
            imm(63),
            reg(&mut module, "x2", None, None),
        ];
        assert!(
            super::typed_table::encode_table_by_opcode(&module, extr_opcode, extr_desc.name, &[])
                .is_err()
        );
        assert!(super::typed_table::encode_table_desc(&module, *extr_desc, &bad_extr_w).is_err());
        assert!(super::typed_table::encode_table_by_name(&module, extr_desc.name, &[]).is_err());
        assert!(super::typed_table::encode_table_by_name(&module, "extr", &[]).is_err());
        assert!(super::typed_table::encode_table_by_name(&module, "extr", &good_extr_x).is_ok());
        assert!(super::typed_table::encode_table_by_name(&module, "extr", &bad_extr_w).is_err());
    }

    fn shift_op(module: &mut AsmModule, target: Operand, kind: &str, amount: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern("shift")),
            fields: vec![
                target,
                Operand::Opaque(must!(module.intern(kind))),
                imm(amount),
            ],
        }
    }

    fn extend_op(module: &mut AsmModule, target: Operand, kind: &str, amount: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern("extend")),
            fields: vec![
                target,
                Operand::Opaque(must!(module.intern(kind))),
                imm(amount),
            ],
        }
    }

    fn mem_op(
        module: &mut AsmModule,
        base: &str,
        index: Option<&str>,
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
            scale: 1,
            displacement: displacement.map(Expr::Integer),
        })
    }

    fn wrap_mode(module: &mut AsmModule, mode: &str, inner: Operand) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(mode)),
            fields: vec![inner],
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises typed register, memory, shift, extend, predicate, and condition operands"
    )]
    fn typed_table_operands_round_trip_and_validate_errors() {
        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());

        // Shifted register (explicit shift + plain register shorthand).
        let add_x_plain = encode(&mut module, "add", |m| {
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                reg(m, "x2", None, None),
            ]
        });
        assert_eq!(add_x_plain, 0x8b02_0020_u32.to_le_bytes());

        let add_x_lsl = encode(&mut module, "add", |m| {
            let x2 = reg(m, "x2", None, None);
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                shift_op(m, x2, "lsl", 3),
            ]
        });
        assert_eq!(add_x_lsl, 0x8b02_0c20_u32.to_le_bytes());
        let (decoded_add, _) = decode(&mut module, &add_x_lsl);
        assert!(matches!(
            decoded_add.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(0), .. }),
                Operand::Register(Register { index: Some(1), .. }),
                Operand::TargetSpecific { .. }
            ]
        ));

        roundtrip(&mut module, "add", |m| {
            let w2 = reg(m, "w2", None, None);
            vec![
                reg(m, "w0", None, None),
                reg(m, "w1", None, None),
                shift_op(m, w2, "asr", 4),
            ]
        });
        roundtrip(&mut module, "and", |m| {
            let x2 = reg(m, "x2", None, None);
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                shift_op(m, x2, "ror", 5),
            ]
        });
        roundtrip(&mut module, "orr", |m| {
            let w2 = reg(m, "w2", None, None);
            vec![
                reg(m, "w0", None, None),
                reg(m, "w1", None, None),
                shift_op(m, w2, "lsr", 1),
            ]
        });

        // Extended register (uxtw / sxtx / sxtb).
        let add_ext = encode(&mut module, "add", |m| {
            let w2 = reg(m, "w2", None, None);
            vec![
                reg(m, "x0", None, None),
                reg(m, "sp", None, None),
                extend_op(m, w2, "uxtw", 2),
            ]
        });
        assert_eq!(add_ext, 0x8b22_4be0_u32.to_le_bytes());
        roundtrip(&mut module, "add", |m| {
            let x2 = reg(m, "x2", None, None);
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                extend_op(m, x2, "sxtx", 1),
            ]
        });
        roundtrip(&mut module, "sub", |m| {
            let w2 = reg(m, "w2", None, None);
            vec![
                reg(m, "w0", None, None),
                reg(m, "wsp", None, None),
                extend_op(m, w2, "sxtb", 0),
            ]
        });

        // Shifted imm12 (plain immediate, explicit lsl #0, and lsl #12).
        let add_imm = encode(&mut module, "add", |m| {
            vec![reg(m, "x0", None, None), reg(m, "sp", None, None), imm(42)]
        });
        assert_eq!(add_imm, 0x9100_abe0_u32.to_le_bytes());
        let add_imm_sh0 = encode(&mut module, "add", |m| {
            vec![
                reg(m, "w0", None, None),
                reg(m, "wsp", None, None),
                shift_op(m, imm(7), "lsl", 0),
            ]
        });
        assert_eq!(add_imm_sh0, 0x1100_1fe0_u32.to_le_bytes());
        let add_imm_sh12 = encode(&mut module, "add", |m| {
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                shift_op(m, imm(5), "lsl", 12),
            ]
        });
        assert_eq!(add_imm_sh12, 0x9140_1420_u32.to_le_bytes());
        roundtrip(&mut module, "add", |m| {
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                shift_op(m, imm(5), "lsl", 12),
            ]
        });

        // Memory operands: uimm12 (GPR + FP), simm9 (ldur + pre/post), simm7 (ldp/stp), index reg, base-only.
        let ldr_x = encode(&mut module, "ldr", |m| {
            vec![reg(m, "x0", None, None), mem_op(m, "x1", None, Some(16))]
        });
        assert_eq!(ldr_x, 0xf940_0820_u32.to_le_bytes());
        let str_w = encode(&mut module, "str", |m| {
            vec![reg(m, "w2", None, None), mem_op(m, "sp", None, Some(8))]
        });
        assert_eq!(str_w, 0xb900_0be2_u32.to_le_bytes());
        roundtrip(&mut module, "ldr", |m| {
            vec![reg(m, "b0", None, None), mem_op(m, "x1", None, Some(3))]
        });
        roundtrip(&mut module, "ldr", |m| {
            vec![reg(m, "h0", None, None), mem_op(m, "x1", None, Some(6))]
        });
        roundtrip(&mut module, "ldr", |m| {
            vec![reg(m, "s0", None, None), mem_op(m, "x1", None, Some(12))]
        });
        roundtrip(&mut module, "ldr", |m| {
            vec![reg(m, "d0", None, None), mem_op(m, "x1", None, Some(24))]
        });
        roundtrip(&mut module, "ldr", |m| {
            vec![reg(m, "q0", None, None), mem_op(m, "x1", None, Some(32))]
        });
        let unscaled_x = encode(&mut module, "ldur", |m| {
            vec![reg(m, "x0", None, None), mem_op(m, "x1", None, Some(-8))]
        });
        assert_eq!(unscaled_x, 0xf85f_8020_u32.to_le_bytes());
        let ldr_pre = encode(&mut module, "ldr", |m| {
            let inner = mem_op(m, "x1", None, Some(-16));
            vec![reg(m, "x0", None, None), wrap_mode(m, "pre_index", inner)]
        });
        assert_eq!(ldr_pre, 0xf85f_0c20_u32.to_le_bytes());
        let ldr_post = encode(&mut module, "ldr", |m| {
            let inner = mem_op(m, "x1", None, Some(16));
            vec![reg(m, "x0", None, None), wrap_mode(m, "post_index", inner)]
        });
        assert_eq!(ldr_post, 0xf841_0420_u32.to_le_bytes());
        let stp_pre = encode(&mut module, "stp", |m| {
            let inner = mem_op(m, "sp", None, Some(-16));
            vec![
                reg(m, "x29", None, None),
                reg(m, "x30", None, None),
                wrap_mode(m, "pre_index", inner),
            ]
        });
        assert_eq!(stp_pre, 0xa9bf_7bfd_u32.to_le_bytes());
        let pair_post = encode(&mut module, "ldp", |m| {
            let inner = mem_op(m, "sp", None, Some(16));
            vec![
                reg(m, "x29", None, None),
                reg(m, "x30", None, None),
                wrap_mode(m, "post_index", inner),
            ]
        });
        assert_eq!(pair_post, 0xa8c1_7bfd_u32.to_le_bytes());
        roundtrip(&mut module, "ldp", |m| {
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                mem_op(m, "x2", None, Some(16)),
            ]
        });
        roundtrip(&mut module, "stlr", |m| {
            vec![reg(m, "x0", None, None), mem_op(m, "x1", None, None)]
        });
        roundtrip(&mut module, "strb", |m| {
            vec![
                reg(m, "w0", None, None),
                imm(0),
                mem_op(m, "x1", Some("w2"), None),
            ]
        });

        // Condition codes, scalar FP, vector SIMD, and SVE predicates.
        let csel = encode(&mut module, "csel", |m| {
            vec![
                reg(m, "x0", None, None),
                reg(m, "x1", None, None),
                reg(m, "x2", None, None),
                Operand::ConditionCode(must!(m.intern("eq"))),
            ]
        });
        assert_eq!(csel, 0x9a82_0020_u32.to_le_bytes());
        let fadd_s = encode(&mut module, "fadd", |m| {
            vec![
                reg(m, "s0", None, None),
                reg(m, "s1", None, None),
                reg(m, "s2", None, None),
            ]
        });
        assert_eq!(fadd_s, 0x1e22_2820_u32.to_le_bytes());
        let fadd_d = encode(&mut module, "fadd", |m| {
            vec![
                reg(m, "d0", None, None),
                reg(m, "d1", None, None),
                reg(m, "d2", None, None),
            ]
        });
        assert_eq!(fadd_d, 0x1e62_2820_u32.to_le_bytes());
        let fadd_h = encode(&mut module, "fadd", |m| {
            vec![
                reg(m, "h0", None, None),
                reg(m, "h1", None, None),
                reg(m, "h2", None, None),
            ]
        });
        assert_eq!(fadd_h, 0x1ee2_2820_u32.to_le_bytes());
        roundtrip(&mut module, "fcsel", |m| {
            vec![
                reg(m, "d0", None, None),
                reg(m, "d1", None, None),
                reg(m, "d2", None, None),
                Operand::ConditionCode(must!(m.intern("gt"))),
            ]
        });
        let sve_add = encode(&mut module, "a64_3907", |m| {
            vec![
                reg(m, "z0", None, Some("zreg")),
                reg(m, "z1", None, Some("zreg")),
                Operand::Predicate(must!(m.intern("p3"))),
                imm(2),
            ]
        });
        let (decoded_sve, _) = decode(&mut module, &sve_add);
        assert!(matches!(
            decoded_sve.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(0), .. }),
                Operand::Register(Register { index: Some(1), .. }),
                Operand::Predicate(_),
                Operand::Immediate(Expr::Integer(2)),
            ]
        ));

        // Typed-table error validation paths.
        let x0 = reg(&mut module, "x0", Some(0), Some("gpr64"));
        let x1 = reg(&mut module, "x1", Some(1), Some("gpr64"));
        let w0 = reg(&mut module, "w0", Some(0), Some("gpr32"));
        let bad_reg_name = reg(&mut module, "q99", None, None);
        let bad_reg_prefix = reg(&mut module, "r0", None, None);
        let bad_reg_idx = reg(&mut module, "x0", Some(1), None);
        let bad_reg_class = reg(&mut module, "x0", Some(0), Some("gpr32"));
        let xzr = reg(&mut module, "xzr", None, None);
        let sp = reg(&mut module, "sp", None, None);
        let eq = Operand::ConditionCode(must!(module.intern("eq")));
        let bad_cond = Operand::ConditionCode(must!(module.intern("bogus")));
        let bad_pred_prefix = Operand::Predicate(must!(module.intern("q0")));
        let bad_pred_num = Operand::Predicate(must!(module.intern("px")));
        let bad_pred_range = Operand::Predicate(must!(module.intern("p8")));

        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[imm(0), x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[bad_reg_name, x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[bad_reg_prefix, x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[bad_reg_idx, x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[bad_reg_class, x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[sp, x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[xzr, x1.clone(), imm(1)]
            )
            .is_err()
        );

        // Predicate & condition errors.
        let z0 = reg(&mut module, "z0", None, None);
        let z1 = reg(&mut module, "z1", None, None);
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_3907",
                &[z0.clone(), z1.clone(), imm(0), imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_3907",
                &[z0.clone(), z1.clone(), bad_pred_prefix, imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_3907",
                &[z0.clone(), z1.clone(), bad_pred_num, imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_3907",
                &[z0, z1, bad_pred_range, imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0293",
                &[x0.clone(), x1.clone(), x0.clone(), imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0293",
                &[x0.clone(), x1.clone(), x0.clone(), bad_cond]
            )
            .is_err()
        );

        // Shift / extend / shifted-imm12 errors.
        let bad_tag = Operand::TargetSpecific {
            kind: must!(module.intern("wrong")),
            fields: vec![
                x0.clone(),
                Operand::Opaque(must!(module.intern("lsl"))),
                imm(0),
            ],
        };
        let bad_sh_len = Operand::TargetSpecific {
            kind: must!(module.intern("shift")),
            fields: vec![x0.clone()],
        };
        let bad_sh_op = Operand::TargetSpecific {
            kind: must!(module.intern("shift")),
            fields: vec![x0.clone(), imm(0), imm(0)],
        };
        let bad_sh_kind = shift_op(&mut module, x0.clone(), "bad", 0);
        let bad_sh_amt = shift_op(&mut module, x0.clone(), "lsl", 99);
        let bad_ext_len = Operand::TargetSpecific {
            kind: must!(module.intern("extend")),
            fields: vec![w0.clone()],
        };
        let bad_ext_op = Operand::TargetSpecific {
            kind: must!(module.intern("extend")),
            fields: vec![w0.clone(), imm(0), imm(0)],
        };
        let bad_ext_kind = extend_op(&mut module, w0.clone(), "bad", 0);
        let bad_ext_amt = extend_op(&mut module, w0.clone(), "uxtw", 99);
        let bad_imm_len = Operand::TargetSpecific {
            kind: must!(module.intern("shift")),
            fields: vec![imm(1)],
        };
        let bad_imm_op = Operand::TargetSpecific {
            kind: must!(module.intern("shift")),
            fields: vec![imm(1), imm(0), imm(12)],
        };
        let bad_imm_kind = shift_op(&mut module, imm(1), "lsr", 12);
        let bad_imm_amt = shift_op(&mut module, imm(1), "lsl", 8);
        let bad_imm_val = shift_op(&mut module, imm(0x2000), "lsl", 12);

        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), imm(0)]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), bad_tag.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), bad_sh_len]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), bad_sh_op]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), bad_sh_kind]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0331",
                &[x0.clone(), x1.clone(), bad_sh_amt]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), x0.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), bad_tag]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), bad_ext_len]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), bad_ext_op]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), bad_ext_kind]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0313",
                &[x0.clone(), x1.clone(), bad_ext_amt]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[x0.clone(), x1.clone(), bad_imm_len]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[x0.clone(), x1.clone(), bad_imm_op]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[x0.clone(), x1.clone(), bad_imm_kind]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[x0.clone(), x1.clone(), bad_imm_amt]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_0177",
                &[x0.clone(), x1.clone(), bad_imm_val]
            )
            .is_err()
        );

        // Memory errors.
        let bad_scale = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("x1")),
                class: None,
                index: None,
            }),
            index: None,
            scale: 2,
            displacement: None,
        });
        let no_base = Operand::Memory(MemoryOperand::new());
        let sym_disp = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("x1")),
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(must!(module.intern("sym")))),
        });
        let mem_with_disp = mem_op(&mut module, "x1", None, Some(8));
        let mem_with_idx = mem_op(&mut module, "x1", Some("x2"), None);
        let mem_unaligned = mem_op(&mut module, "x1", None, Some(3));
        let mem_neg = mem_op(&mut module, "x1", None, Some(-8));
        let mem_huge = mem_op(&mut module, "x1", None, Some(1_i128 << 40));
        let mem_simm9_oob = mem_op(&mut module, "x1", None, Some(300));
        let mem_simm7_oob = mem_op(&mut module, "x1", None, Some(1024));
        let mem_base_only = mem_op(&mut module, "x1", None, None);
        let bad_mode_len = Operand::TargetSpecific {
            kind: must!(module.intern("pre_index")),
            fields: vec![],
        };
        let bad_mode_wrap = Operand::TargetSpecific {
            kind: must!(module.intern("pre_index")),
            fields: vec![imm(0)],
        };
        let bad_mode_name = wrap_mode(&mut module, "wrong", mem_with_disp.clone());

        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), imm(0)])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), bad_scale])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), no_base])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), sym_disp])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2501",
                &[x0.clone(), mem_with_idx.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2501",
                &[x0.clone(), mem_unaligned.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), mem_neg])
                .is_err()
        );
        let mem_uimm12_oob = mem_op(&mut module, "x1", None, Some(4096 * 8));
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2501", &[x0.clone(), mem_huge])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2501",
                &[x0.clone(), mem_uimm12_oob]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_1323",
                &[w0.clone(), mem_with_disp.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_1323",
                &[w0.clone(), mem_with_idx.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), mem_with_disp.clone()]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), bad_mode_len]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), bad_mode_wrap]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), bad_mode_name]
            )
            .is_err()
        );
        let pre_idx_mem = wrap_mode(&mut module, "pre_index", mem_with_idx);
        let pre_oob_mem = wrap_mode(&mut module, "pre_index", mem_simm9_oob);
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), pre_idx_mem]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2356",
                &[x0.clone(), pre_oob_mem]
            )
            .is_err()
        );
        let mem_idx_2 = mem_op(&mut module, "x2", Some("x3"), None);
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2468",
                &[x0.clone(), x1.clone(), mem_idx_2]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2468",
                &[x0.clone(), x1.clone(), mem_unaligned]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(&module, "a64_2468", &[x0, x1, mem_simm7_oob])
                .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2042",
                &[w0.clone(), imm(0), mem_with_disp]
            )
            .is_err()
        );
        assert!(
            super::typed_table::encode_table_by_name(
                &module,
                "a64_2042",
                &[w0, imm(0), mem_base_only]
            )
            .is_err()
        );
        let _ = eq;
    }

    #[test]
    fn base_assignments_are_disjoint_and_cover_exact_masks() {
        let expected: &[(AssignmentKind, &str, u32, u32)] = &[
            (AssignmentKind::Adr, "adr", 0x9f00_0000, 0x1000_0000),
            (AssignmentKind::Movz32, "movz", 0xffc0_0000, 0x5280_0000),
            (AssignmentKind::Movz64, "movz", 0xff80_0000, 0xd280_0000),
            (AssignmentKind::BCond, "b.cond", 0xff00_0010, 0x5400_0000),
            (AssignmentKind::Svc, "svc", 0xffe0_001f, 0xd400_0001),
            (AssignmentKind::Nop, "nop", u32::MAX, 0xd503_201f),
            (AssignmentKind::Br, "br", 0xffff_fc1f, 0xd61f_0000),
            (AssignmentKind::Blr, "blr", 0xffff_fc1f, 0xd63f_0000),
            (AssignmentKind::Ret, "ret", 0xffff_fc1f, 0xd65f_0000),
            (AssignmentKind::B, "b", 0xfc00_0000, 0x1400_0000),
            (AssignmentKind::Bl, "bl", 0xfc00_0000, 0x9400_0000),
        ];
        assert_eq!(expected.len(), A64_ASSIGNMENTS.len());
        for (&(kind, mnemonic, mask, value), spec) in expected.iter().zip(A64_ASSIGNMENTS) {
            assert_eq!(spec.kind, kind);
            assert_eq!(spec.mnemonic, mnemonic);
            assert_eq!(spec.mask, mask);
            assert_eq!(spec.value, value);
            assert!(assignment_id(spec.kind).starts_with("a64_base_"));
            assert_eq!(super::classify_assignment(spec.value), Some(spec.kind));
            assert_eq!(
                super::classify_assignment(spec.value | !spec.mask),
                Some(spec.kind)
            );
            for bit in 0..32 {
                let bit = 1_u32 << bit;
                if spec.mask & bit != 0 {
                    assert_ne!(
                        super::classify_assignment(spec.value ^ bit),
                        Some(spec.kind)
                    );
                }
            }
        }

        for (index, first) in A64_ASSIGNMENTS.iter().enumerate() {
            for second in A64_ASSIGNMENTS.iter().skip(index + 1) {
                assert_ne!((first.value ^ second.value) & (first.mask & second.mask), 0);
            }
        }
        let runtime_assignment = core::hint::black_box(super::assignment)(
            AssignmentKind::Nop,
            "nop",
            u32::MAX,
            0xd503_201f,
        );
        assert_eq!(runtime_assignment.value, 0xd503_201f);
        let declared_words = A64_ASSIGNMENTS
            .iter()
            .map(|spec| 1_u64 << (32 - spec.mask.count_ones()))
            .sum::<u64>();
        assert_eq!(declared_words, 222_363_745);
        assert_eq!(u64::from(u32::MAX) + 1 - declared_words, 4_072_603_551);
    }

    #[test]
    fn every_assignment_and_operand_boundary_round_trips_structurally() {
        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());

        for (register, offset) in [("x0", -(1_i128 << 20)), ("xzr", (1_i128 << 20) - 1)] {
            roundtrip(&mut module, "adr", |module| {
                vec![reg(module, register, None, None), imm(offset)]
            });
        }
        for (register, immediate, shift) in [("w0", 0, 0), ("wzr", 0xffff, 16)] {
            roundtrip(&mut module, "movz", |module| {
                vec![
                    reg(module, register, None, None),
                    imm(immediate),
                    imm(shift),
                ]
            });
        }
        for (register, immediate, shift) in [("x0", 0, 0), ("xzr", 0xffff, 48)] {
            roundtrip(&mut module, "movz", |module| {
                vec![
                    reg(module, register, None, None),
                    imm(immediate),
                    imm(shift),
                ]
            });
        }
        for condition in 0..16 {
            let name = some!(super::condition_name(condition));
            let mnemonic = alloc::format!("b.{name}");
            for offset in [-(1_i128 << 20), (1_i128 << 20) - 4] {
                roundtrip(&mut module, &mnemonic, |_| vec![imm(offset)]);
            }
        }
        for immediate in [0, 0xffff] {
            roundtrip(&mut module, "svc", |_| vec![imm(immediate)]);
        }
        roundtrip(&mut module, "nop", |_| vec![]);
        for mnemonic in ["br", "blr"] {
            for register in ["x0", "xzr"] {
                roundtrip(&mut module, mnemonic, |module| {
                    vec![reg(module, register, None, None)]
                });
            }
        }
        roundtrip(&mut module, "ret", |_| vec![]);
        for register in ["x0", "xzr"] {
            roundtrip(&mut module, "ret", |module| {
                vec![reg(module, register, None, None)]
            });
        }
        for mnemonic in ["b", "bl"] {
            for offset in [-(1_i128 << 27), (1_i128 << 27) - 4] {
                roundtrip(&mut module, mnemonic, |_| vec![imm(offset)]);
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture keeps AArch64 first-party decode coverage local"
    )]
    fn decodes_common_first_party_forms_and_raw_words() {
        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());

        let (nop, len) = decode(&mut module, &[0x1f, 0x20, 0x03, 0xd5]);
        assert_eq!(len, 4);
        assert_eq!(mnemonic(&module, &nop), "nop");
        assert_eq!(nop.operands.len(), 0);

        let (ret, _) = decode(&mut module, &[0xc0, 0x03, 0x5f, 0xd6]);
        assert_eq!(mnemonic(&module, &ret), "ret");
        assert_eq!(ret.operands.len(), 0);

        let (ret_x5, _) = decode(&mut module, &0xd65f_00a0_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &ret_x5), "ret");
        assert!(matches!(
            ret_x5.operands.as_slice(),
            [Operand::Register(Register { index: Some(5), .. })]
        ));

        let (movz, _) = decode(&mut module, &[0x20, 0x00, 0x80, 0xd2]);
        assert_eq!(mnemonic(&module, &movz), "movz");
        assert!(matches!(
            movz.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(0), .. }),
                Operand::Immediate(Expr::Integer(1))
            ]
        ));

        let (movz_shifted, _) = decode(&mut module, &[0x81, 0x46, 0xa2, 0xd2]);
        assert_eq!(mnemonic(&module, &movz_shifted), "movz");
        assert!(matches!(
            movz_shifted.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(1), .. }),
                Operand::Immediate(Expr::Integer(0x1234)),
                Operand::Immediate(Expr::Integer(16))
            ]
        ));

        let (movz_w, _) = decode(&mut module, &[0x22, 0x00, 0x80, 0x52]);
        assert_eq!(mnemonic(&module, &movz_w), "movz");
        assert!(matches!(
            movz_w.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(2), .. }),
                Operand::Immediate(Expr::Integer(1))
            ]
        ));

        let (svc, _) = decode(&mut module, &0xd400_00e1_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &svc), "svc");
        assert!(matches!(
            svc.operands.as_slice(),
            [Operand::Immediate(Expr::Integer(7))]
        ));

        let (branch, _) = decode(&mut module, &0x1400_0001_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &branch), "b");
        assert!(matches!(
            branch.operands.as_slice(),
            [Operand::Immediate(Expr::Integer(4))]
        ));

        let (call, _) = decode(&mut module, &0x97ff_ffff_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &call), "bl");
        assert!(matches!(
            call.operands.as_slice(),
            [Operand::Immediate(Expr::Integer(-4))]
        ));

        let (cond, _) = decode(&mut module, &0x5400_0001_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &cond), "b.ne");
        assert!(matches!(
            cond.operands.as_slice(),
            [Operand::Immediate(Expr::Integer(0))]
        ));

        let (adr, _) = decode(&mut module, &[0x20, 0x00, 0x00, 0x10]);
        assert_eq!(mnemonic(&module, &adr), "adr");
        assert!(matches!(
            adr.operands.as_slice(),
            [
                Operand::Register(Register { index: Some(0), .. }),
                Operand::Immediate(Expr::Integer(4))
            ]
        ));

        let (br, _) = decode(&mut module, &0xd61f_00c0_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &br), "br");
        assert!(matches!(
            br.operands.as_slice(),
            [Operand::Register(Register { index: Some(6), .. })]
        ));

        let (blr, _) = decode(&mut module, &0xd63f_00e0_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &blr), "blr");
        assert!(matches!(
            blr.operands.as_slice(),
            [Operand::Register(Register { index: Some(7), .. })]
        ));

        let ret_x30 = must!(super::decode_register_branch(
            &mut module,
            0xd65f_03c0,
            0xd65f_03c0_u32.to_le_bytes(),
        ));
        let ret_x30 = some!(ret_x30);
        assert_eq!(mnemonic(&module, &ret_x30), "ret");
        assert_eq!(ret_x30.operands.len(), 0);

        let (br_xzr, _) = decode(&mut module, &0xd61f_03e0_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &br_xzr), "br");
        assert!(matches!(
            br_xzr.operands.as_slice(),
            [Operand::Register(Register {
                index: Some(31),
                ..
            })]
        ));

        let (raw, _) = decode(&mut module, &[0xff; 4]);
        assert_eq!(mnemonic(&module, &raw), "insn");
        assert!(
            raw.features
                .iter()
                .any(|feature| must!(module.resolve(*feature)) == "raw")
        );
        assert!(matches!(
            raw.operands.as_slice(),
            [Operand::Immediate(Expr::Integer(4_294_967_295))]
        ));

        let (reserved_movz, _) = decode(&mut module, &0x52c0_0000_u32.to_le_bytes());
        assert_eq!(mnemonic(&module, &reserved_movz), "insn");
    }

    #[test]
    fn raw_and_common_instructions_encode_with_target_endianness() {
        let mut little = AsmModule::from_target_spec(TargetSpec::aarch64());
        assert_eq!(
            encode(&mut little, ".word", |_| vec![imm(0xd503_201f)]),
            [0x1f, 0x20, 0x03, 0xd5]
        );

        let mut preserved = Instruction::new(0, must!(little.intern("anything")));
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: true,
        });
        assert_eq!(
            must!(backend().encode_instruction(&little, &preserved)),
            [1, 2, 3, 4]
        );
        assert!(must!(backend().decode_instruction(&mut little, &[0x1f, 0x20, 0x03])).is_none());

        assert_eq!(
            encode(&mut little, "ret", |module| vec![reg(
                module,
                "x5",
                Some(5),
                None
            )]),
            [0xa0, 0x00, 0x5f, 0xd6]
        );
        assert_eq!(
            encode(&mut little, "br", |module| vec![reg(
                module,
                "x6",
                Some(6),
                None
            )]),
            [0xc0, 0x00, 0x1f, 0xd6]
        );
        assert_eq!(
            encode(&mut little, "blr", |module| vec![reg(
                module,
                "x7",
                Some(7),
                None
            )]),
            [0xe0, 0x00, 0x3f, 0xd6]
        );
        assert_eq!(
            encode(&mut little, "svc", |_| vec![imm(7)]),
            [0xe1, 0x00, 0x00, 0xd4]
        );
        assert_eq!(
            encode(&mut little, "b", |_| vec![imm(0)]),
            [0x00, 0x00, 0x00, 0x14]
        );
        assert_eq!(
            encode(&mut little, "bl", |_| vec![imm(0)]),
            [0x00, 0x00, 0x00, 0x94]
        );
        assert_eq!(
            encode(&mut little, "b.eq", |_| vec![imm(0)]),
            [0x00, 0x00, 0x00, 0x54]
        );
        assert_eq!(
            encode(&mut little, "adr", |module| {
                vec![reg(module, "x0", Some(0), None), imm(4)]
            }),
            [0x20, 0x00, 0x00, 0x10]
        );
        assert_eq!(
            encode(&mut little, "movz", |module| {
                vec![reg(module, "x1", None, Some("gpr64")), imm(0x1234), imm(16)]
            }),
            [0x81, 0x46, 0xa2, 0xd2]
        );
        assert_eq!(
            encode(&mut little, "movz", |module| {
                vec![reg(module, "w2", None, Some("gpr32")), imm(1)]
            }),
            [0x22, 0x00, 0x80, 0x52]
        );

        let mut big = AsmModule::from_target_spec(TargetSpec::aarch64_be());
        assert_eq!(
            encode(&mut big, "nop", |_| Vec::new()),
            [0xd5, 0x03, 0x20, 0x1f]
        );
        let (decoded, len) = decode(&mut big, &[0xd5, 0x03, 0x20, 0x1f]);
        assert_eq!(len, 4);
        assert_eq!(mnemonic(&big, &decoded), "nop");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "AArch64 helper and malformed-form coverage is table-sized"
    )]
    fn helper_edges_and_invalid_forms_are_rejected() {
        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());

        for value in 0..16 {
            let name = super::condition_name(value).unwrap_or("__missing_condition__");
            assert_eq!(super::condition_code(name), Some(value));
            assert_eq!(
                super::condition_code(&name.to_ascii_uppercase()),
                Some(value)
            );
        }
        assert_eq!(super::condition_name(16), None);
        assert_eq!(super::condition_code("bad"), None);
        assert_eq!(super::sign_extend(0x7f, 8), 127);
        assert_eq!(super::sign_extend(0xff, 8), -1);
        assert!(super::matches_ignore_ascii_case("SP", &["sp"]));
        assert!(!super::matches_ignore_ascii_case("x0", &["sp"]));

        let sp = reg(&mut module, "sp", None, None);
        assert_eq!(must!(super::register_index(&module, &sp)), 31);
        assert!(must!(super::is_64_register(&module, &sp)));
        let xzr = reg(&mut module, "xzr", None, None);
        assert!(must!(super::is_64_register(&module, &xzr)));
        let w3 = reg(&mut module, "W3", None, None);
        assert_eq!(must!(super::register_index(&module, &w3)), 3);
        assert_eq!(super::register_name_index("x5"), Some(5));
        assert_eq!(super::register_name_index("xabc"), None);
        assert_eq!(super::register_name_index("x31"), None);
        assert_eq!(super::register_name_index("bad"), None);
        assert_eq!(super::register_name_index("sp"), Some(31));
        assert!(super::register_index(&module, &imm(0)).is_err());
        let x0 = reg(&mut module, "x0", None, Some("x"));
        assert!(must!(super::is_64_register(&module, &x0)));
        let w0 = reg(&mut module, "w0", None, Some("w"));
        assert!(!must!(super::is_64_register(&module, &w0)));
        let gpr32 = reg(&mut module, "ignored", Some(0), Some("gpr32"));
        assert!(!must!(super::is_64_register(&module, &gpr32)));
        let unknown_class = reg(&mut module, "x9", None, Some("other"));
        assert!(must!(super::is_64_register(&module, &unknown_class)));
        let high_index = reg(&mut module, "ignored", Some(32), Some("gpr64"));
        assert!(super::register_index(&module, &high_index).is_err());
        assert!(super::is_64_register(&module, &imm(0)).is_err());

        let kind = must!(module.intern("wrapped"));
        let wrapped = Operand::TargetSpecific {
            kind,
            fields: vec![imm(9)],
        };
        assert_eq!(
            must!(super::immediate_value(&module, &wrapped, "wrapped")),
            9
        );
        let empty_wrapped = Operand::TargetSpecific {
            kind,
            fields: Vec::new(),
        };
        assert!(super::immediate_value(&module, &empty_wrapped, "wrapped").is_err());
        let sym = must!(module.intern("sym"));
        assert!(
            super::immediate_value(&module, &Operand::Expression(Expr::Symbol(sym)), "bad")
                .is_err()
        );
        assert!(super::raw_u32(&module, &[], "raw").is_err());
        assert!(super::raw_u32(&module, &[imm(-1)], "raw").is_err());
        assert!(super::unsigned_immediate(&module, &imm(-1), 1, "unsigned").is_err());
        assert!(super::unsigned_immediate(&module, &imm(2), 1, "unsigned").is_err());
        assert!(super::signed_immediate(&module, &imm(2), 1, "signed").is_err());
        assert!(super::scaled_signed_immediate(&module, &imm(2), 4, 4, "scaled").is_err());
        assert!(super::scaled_signed_immediate(&module, &imm(1 << 20), 4, 4, "scaled").is_err());
        assert!(super::expect_operands(&[imm(1)], 2, "operands").is_err());
        assert!(super::operand(&[], 0).is_err());

        let bad = Instruction::new(0, must!(module.intern("unknown")));
        assert!(backend().encode_instruction(&module, &bad).is_err());
        assert!(super::encode_ret(&module, &[imm(0), imm(1)]).is_err());
        let x32 = reg(&mut module, "x32", Some(32), None);
        assert!(super::encode_ret(&module, core::slice::from_ref(&x32)).is_err());
        assert!(
            super::encode_register_branch(
                &module,
                core::slice::from_ref(&x32),
                AssignmentKind::Br,
                "branch"
            )
            .is_err()
        );
        assert!(super::encode_movz(&module, &[]).is_err());
        assert!(super::encode_movz(&module, &[x32, imm(0)]).is_err());
        let x0 = reg(&mut module, "x0", Some(0), Some("gpr64"));
        assert!(super::encode_movz(&module, &[x0, imm(0), imm(1)]).is_err());
        let w0 = reg(&mut module, "w0", Some(0), Some("gpr32"));
        assert!(super::encode_movz(&module, &[w0, imm(0), imm(32)]).is_err());
        assert!(super::encode_cond_branch(&module, &[imm(0)], "bad").is_err());

        let w1 = reg(&mut module, "w1", None, None);
        assert!(super::encode_ret(&module, core::slice::from_ref(&w1)).is_err());
        assert!(
            super::encode_register_branch(
                &module,
                core::slice::from_ref(&w1),
                AssignmentKind::Br,
                "branch"
            )
            .is_err()
        );
        assert!(super::encode_adr(&module, &[w1, imm(0)]).is_err());
        let sp = reg(&mut module, "sp", None, None);
        assert!(super::encode_ret(&module, core::slice::from_ref(&sp)).is_err());
        assert!(super::encode_movz(&module, &[sp, imm(0)]).is_err());
        let wsp = reg(&mut module, "wsp", None, None);
        assert!(super::encode_movz(&module, &[wsp, imm(0)]).is_err());
        let mismatched_index = reg(&mut module, "x0", Some(1), None);
        assert!(super::register_index(&module, &mismatched_index).is_err());
        let mismatched_width = reg(&mut module, "x0", Some(0), Some("gpr32"));
        assert!(super::is_64_register(&module, &mismatched_width).is_err());
        let non_numeric_gpr = reg(&mut module, "xfoo", None, None);
        assert!(super::register_index(&module, &non_numeric_gpr).is_err());

        let mut foreign = AsmModule::from_target_spec(TargetSpec::aarch64());
        let mut foreign_class = must!(foreign.intern("foreign0"));
        for index in 1..64 {
            foreign_class = must!(foreign.intern(&alloc::format!("foreign{index}")));
        }
        let invalid_class = Operand::Register(Register {
            name: must!(module.intern("x0")),
            class: Some(foreign_class),
            index: Some(0),
        });
        assert!(super::register_index(&module, &invalid_class).is_err());
    }
}

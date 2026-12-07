#![doc = include_str!("../README.md")]
#![no_std]
#![expect(
    clippy::indexing_slicing,
    reason = "Alpha instruction fields and opcode tables are encoded in architectural bit positions"
)]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

mod generated;

const RAW_FORMS: usize = 1;
const NOP_WORD: u32 = 0x47ff_041f;
const RET_WORD: u32 = 0x6bfa_8001;
const REG_CLASS: &str = "gpr";
const FP_REG_CLASS: &str = "fpr";
const RAW_MNEMONICS: &[&str] = &["insn", ".word", ".inst"];

/// Total number of instruction forms exposed by the DEC Alpha backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + 2
    + generated::MEMORY_DEFS.len()
    + generated::BRANCH_DEFS.len()
    + generated::OPERATE_DEFS.len()
    + generated::FLOAT_DEFS.len()
    + generated::MISC_DEFS.len()
    + generated::JUMP_DEFS.len();

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (DEC Alpha neutral architecture facts; see docs/provenance/cleanroom/alpha.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 32-bit fixed-width Alpha common-architecture ISA specification covering 503 checked numeric assignments plus nop alias and raw 32-bit preservation form",
    },
    TableProvenance {
        source: "Stratum first-party Alpha backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained separately in docs/provenance/cleanroom/alpha.toml and docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "bwx",
    "cix",
    "fix",
    "mvi",
    "vax-floating",
    "ieee-floating",
    "pal",
    "nop-alias",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: NOP_WORD,
        mnemonic: "nop",
        operands: &[],
        little: &[0x1f, 0x04, 0xff, 0x47],
        big: Some(&[0x47, 0xff, 0x04, 0x1f]),
    },
    StaticInstructionDef {
        opcode: RET_WORD,
        mnemonic: "ret",
        operands: &[],
        little: &[0x01, 0x80, 0xfa, 0x6b],
        big: Some(&[0x6b, 0xfa, 0x80, 0x01]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for DEC Alpha.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Alpha,
    aliases: &["alpha", "alphaev56", "alphaev6"],
    modes: &["alpha"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized DEC Alpha assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Alpha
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
        let word = encode_word(module, mnemonic, &instruction.operands)?;
        Ok(word_bytes(module, word))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new DEC Alpha [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegClass {
    Gpr,
    Fpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperateKind {
    RaRbRc,
    RbRc,
    Rc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatKind {
    FaFbFc,
    FbFc,
    ItoF,
    FtoI,
    Fpcr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MiscKind {
    None_,
    Ra,
    RbMem,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MemoryDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) opcode: u8,
    pub(crate) reg_class: RegClass,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct BranchDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) opcode: u8,
    pub(crate) reg_class: RegClass,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperateDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) opcode: u8,
    pub(crate) function: u16,
    pub(crate) kind: OperateKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FloatDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) opcode: u8,
    pub(crate) function: u16,
    pub(crate) kind: FloatKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MiscDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) function: u16,
    pub(crate) kind: MiscKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct JumpDef {
    pub(crate) mnemonic: &'static str,
    pub(crate) function: u8,
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(raw) = bytes.get(..4) else {
        return Ok(None);
    };
    let raw: [u8; 4] = raw
        .try_into()
        .ok()
        .ok_or(Error::Malformed("alpha instruction width"))?;
    let word = match endian(module) {
        Endianness::Big => u32::from_be_bytes(raw),
        Endianness::Little => u32::from_le_bytes(raw),
    };
    let (mnemonic, operands) = decode_word(module, word)?;
    let mut instruction = Instruction::new(word, module.intern(mnemonic)?);
    instruction.operands = operands;
    if mnemonic == "insn" {
        instruction.features.push(module.intern("raw")?);
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, 4)))
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<(&'static str, Vec<Operand>)> {
    if word == NOP_WORD {
        return Ok(("nop", Vec::new()));
    }
    let opcode = u8::try_from(word >> 26)
        .ok()
        .ok_or(Error::ValueOutOfRange("alpha opcode"))?;
    if opcode == 0x00 {
        return Ok((
            "call_pal",
            vec![Operand::Immediate(Expr::Integer(i128::from(
                word & 0x03ff_ffff,
            )))],
        ));
    }
    if let Some(def) = generated::MEMORY_DEFS
        .iter()
        .find(|def| def.opcode == opcode)
    {
        return decode_memory(module, word, def);
    }
    if let Some(def) = generated::BRANCH_DEFS
        .iter()
        .find(|def| def.opcode == opcode)
    {
        return decode_branch(module, word, def);
    }
    match opcode {
        0x10..=0x13 => decode_operate(module, word, opcode),
        0x14..=0x17 => decode_float(module, word, opcode),
        0x18 => decode_misc(module, word),
        0x1a => decode_jump(module, word),
        0x1c => decode_mixed(module, word),
        _ => Ok(decoded_raw_word(word)),
    }
}

fn decoded_raw_word(word: u32) -> (&'static str, Vec<Operand>) {
    (
        "insn",
        vec![Operand::Immediate(Expr::Integer(i128::from(word)))],
    )
}

fn decode_memory(
    module: &mut AsmModule,
    word: u32,
    def: &MemoryDef,
) -> Result<(&'static str, Vec<Operand>)> {
    let ra = u8_field(word >> 21)?;
    let rb = u8_field(word >> 16)?;
    let displacement = sign_extend(word & 0xffff, 16);
    Ok((
        def.mnemonic,
        vec![
            reg_operand(module, def.reg_class, ra)?,
            memory_operand(module, rb, displacement)?,
        ],
    ))
}

fn decode_branch(
    module: &mut AsmModule,
    word: u32,
    def: &BranchDef,
) -> Result<(&'static str, Vec<Operand>)> {
    let ra = u8_field(word >> 21)?;
    let displacement = sign_extend(word & 0x001f_ffff, 21);
    Ok((
        def.mnemonic,
        vec![
            reg_operand(module, def.reg_class, ra)?,
            Operand::Immediate(Expr::Integer(displacement)),
        ],
    ))
}

fn decode_operate(
    module: &mut AsmModule,
    word: u32,
    opcode: u8,
) -> Result<(&'static str, Vec<Operand>)> {
    let function = u16_field((word >> 5) & 0x7f)?;
    let Some(def) = generated::OPERATE_DEFS
        .iter()
        .find(|def| def.opcode == opcode && def.function == function)
    else {
        return Ok(decoded_raw_word(word));
    };
    let ra = u8_field(word >> 21)?;
    let rc = u8_field(word)?;
    let literal = word & 0x0000_1000 != 0;
    if (!literal && word & 0x0000_e000 != 0)
        || (def.kind == OperateKind::RbRc && ra != 31)
        || (def.kind == OperateKind::Rc && (ra != 31 || !literal || ((word >> 13) & 0xff) != 1))
    {
        return Ok(decoded_raw_word(word));
    }
    let operands = match def.kind {
        OperateKind::RaRbRc => vec![
            reg_operand(module, RegClass::Gpr, ra)?,
            source_operand(module, word)?,
            reg_operand(module, RegClass::Gpr, rc)?,
        ],
        OperateKind::RbRc => vec![
            source_operand(module, word)?,
            reg_operand(module, RegClass::Gpr, rc)?,
        ],
        OperateKind::Rc => vec![reg_operand(module, RegClass::Gpr, rc)?],
    };
    Ok((def.mnemonic, operands))
}

fn decode_mixed(module: &mut AsmModule, word: u32) -> Result<(&'static str, Vec<Operand>)> {
    let function = u16_field((word >> 5) & 0x7ff)?;
    if generated::FLOAT_DEFS
        .iter()
        .any(|def| def.opcode == 0x1c && def.function == function)
    {
        return decode_float(module, word, 0x1c);
    }
    decode_operate(module, word, 0x1c)
}

fn decode_float(
    module: &mut AsmModule,
    word: u32,
    opcode: u8,
) -> Result<(&'static str, Vec<Operand>)> {
    let function = u16_field((word >> 5) & 0x7ff)?;
    let Some(def) = generated::FLOAT_DEFS
        .iter()
        .find(|def| def.opcode == opcode && def.function == function)
    else {
        return Ok(decoded_raw_word(word));
    };
    let fa = u8_field(word >> 21)?;
    let fb = u8_field(word >> 16)?;
    let fc = u8_field(word)?;
    let kind = effective_float_kind(def);
    if (kind == FloatKind::FbFc && fa != 31)
        || (matches!(kind, FloatKind::ItoF | FloatKind::FtoI) && fb != 31)
        || (kind == FloatKind::Fpcr
            && (fa != fb || fb != fc || (def.mnemonic == "mt_fpcr" && fc == 31)))
    {
        return Ok(decoded_raw_word(word));
    }
    let operands = match kind {
        FloatKind::FaFbFc => vec![
            reg_operand(module, RegClass::Fpr, fa)?,
            reg_operand(module, RegClass::Fpr, fb)?,
            reg_operand(module, RegClass::Fpr, fc)?,
        ],
        FloatKind::FbFc => vec![
            reg_operand(module, RegClass::Fpr, fb)?,
            reg_operand(module, RegClass::Fpr, fc)?,
        ],
        FloatKind::ItoF => vec![
            reg_operand(module, RegClass::Gpr, fa)?,
            reg_operand(module, RegClass::Fpr, fc)?,
        ],
        FloatKind::FtoI => vec![
            reg_operand(module, RegClass::Fpr, fa)?,
            reg_operand(module, RegClass::Gpr, fc)?,
        ],
        FloatKind::Fpcr => vec![reg_operand(module, RegClass::Fpr, fa)?],
    };
    Ok((def.mnemonic, operands))
}

fn decode_misc(module: &mut AsmModule, word: u32) -> Result<(&'static str, Vec<Operand>)> {
    let function = u16_field(word & 0xffff)?;
    let Some(def) = generated::MISC_DEFS
        .iter()
        .find(|def| def.function == function)
    else {
        return Ok(decoded_raw_word(word));
    };
    let ra = u8_field(word >> 21)?;
    let rb = u8_field(word >> 16)?;
    let unused = misc_unused_register(def);
    let fields_are_canonical = match def.kind {
        MiscKind::None_ => ra == unused && rb == unused,
        MiscKind::Ra => rb == unused,
        MiscKind::RbMem => ra == unused,
    };
    if !fields_are_canonical {
        return Ok(decoded_raw_word(word));
    }
    let operands = match def.kind {
        MiscKind::None_ => Vec::new(),
        MiscKind::Ra => vec![reg_operand(module, RegClass::Gpr, ra)?],
        MiscKind::RbMem => vec![memory_operand(module, rb, 0)?],
    };
    Ok((def.mnemonic, operands))
}

fn decode_jump(module: &mut AsmModule, word: u32) -> Result<(&'static str, Vec<Operand>)> {
    let function = u8_field((word >> 14) & 0x3)?;
    let def = &generated::JUMP_DEFS[usize::from(function)];
    let ra = u8_field(word >> 21)?;
    let rb = u8_field(word >> 16)?;
    let hint = i128::from(word & 0x3fff);
    Ok((
        def.mnemonic,
        vec![
            reg_operand(module, RegClass::Gpr, ra)?,
            memory_operand(module, rb, hint)?,
        ],
    ))
}

fn source_operand(module: &mut AsmModule, word: u32) -> Result<Operand> {
    if word & 0x0000_1000 != 0 {
        Ok(Operand::Immediate(Expr::Integer(i128::from(
            (word >> 13) & 0xff,
        ))))
    } else {
        reg_operand(module, RegClass::Gpr, u8_field(word >> 16)?)
    }
}

fn effective_float_kind(def: &FloatDef) -> FloatKind {
    if def.kind == FloatKind::FaFbFc && def.mnemonic.starts_with("cvt") {
        FloatKind::FbFc
    } else {
        def.kind
    }
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    if let Some(word) = encode_raw(mnemonic, operands)? {
        return Ok(word);
    }
    if matches_kind(mnemonic, &["nop"]) {
        require_len(operands, 0)?;
        return Ok(NOP_WORD);
    }
    if matches_kind(mnemonic, &["ret"]) && operands.is_empty() {
        return Ok(RET_WORD);
    }
    if matches_kind(mnemonic, &["call_pal"]) {
        require_len(operands, 1)?;
        let function = u32_n(
            operand_value(&operands[0], "alpha PAL function")?,
            0x03ff_ffff,
        )?;
        return Ok(function);
    }
    if let Some(def) = generated::MEMORY_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_memory(module, def, operands);
    }
    if let Some(def) = generated::BRANCH_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_branch(module, def, operands);
    }
    if let Some(def) = generated::OPERATE_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_operate(module, def, operands);
    }
    if let Some(def) = generated::FLOAT_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_float(module, def, operands);
    }
    if let Some(def) = generated::MISC_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_misc(module, def, operands);
    }
    if let Some(def) = generated::JUMP_DEFS
        .iter()
        .find(|def| matches_kind(mnemonic, &[def.mnemonic]))
    {
        return encode_jump(module, def, operands);
    }
    Err(Error::Unsupported("alpha instruction encoding"))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    if !matches_kind(mnemonic, RAW_MNEMONICS) {
        return Ok(None);
    }
    require_len(operands, 1)?;
    u32_value(operand_value(&operands[0], "alpha raw instruction")?).map(Some)
}

fn encode_memory(module: &AsmModule, def: &MemoryDef, operands: &[Operand]) -> Result<u32> {
    require_len(operands, 2)?;
    let ra = register_code(module, register_operand(&operands[0])?, def.reg_class)?;
    let (rb, displacement) = memory_base_disp(module, &operands[1], 16, "alpha displacement")?;
    Ok(
        (u32::from(def.opcode) << 26)
            | (u32::from(ra) << 21)
            | (u32::from(rb) << 16)
            | displacement,
    )
}

fn encode_branch(module: &AsmModule, def: &BranchDef, operands: &[Operand]) -> Result<u32> {
    require_len(operands, 2)?;
    let ra = register_code(module, register_operand(&operands[0])?, def.reg_class)?;
    let displacement = signed_n(
        operand_value(&operands[1], "alpha branch displacement")?,
        21,
    )?;
    Ok((u32::from(def.opcode) << 26) | (u32::from(ra) << 21) | displacement)
}

fn encode_operate(module: &AsmModule, def: &OperateDef, operands: &[Operand]) -> Result<u32> {
    let (ra, source, rc) = match def.kind {
        OperateKind::RaRbRc => {
            require_len(operands, 3)?;
            (
                register_code(module, register_operand(&operands[0])?, RegClass::Gpr)?,
                encode_source(module, &operands[1])?,
                register_code(module, register_operand(&operands[2])?, RegClass::Gpr)?,
            )
        }
        OperateKind::RbRc => {
            require_len(operands, 2)?;
            (
                31,
                encode_source(module, &operands[0])?,
                register_code(module, register_operand(&operands[1])?, RegClass::Gpr)?,
            )
        }
        OperateKind::Rc => {
            require_len(operands, 1)?;
            (
                31,
                Source::Immediate(1),
                register_code(module, register_operand(&operands[0])?, RegClass::Gpr)?,
            )
        }
    };
    Ok((u32::from(def.opcode) << 26)
        | (u32::from(ra) << 21)
        | source.bits()
        | (u32::from(def.function) << 5)
        | u32::from(rc))
}

fn encode_float(module: &AsmModule, def: &FloatDef, operands: &[Operand]) -> Result<u32> {
    let kind = effective_float_kind(def);
    let (fa, fb, fc) = match kind {
        FloatKind::FaFbFc => {
            require_len(operands, 3)?;
            (
                register_code(module, register_operand(&operands[0])?, RegClass::Fpr)?,
                register_code(module, register_operand(&operands[1])?, RegClass::Fpr)?,
                register_code(module, register_operand(&operands[2])?, RegClass::Fpr)?,
            )
        }
        FloatKind::FbFc => {
            require_len(operands, 2)?;
            (
                31,
                register_code(module, register_operand(&operands[0])?, RegClass::Fpr)?,
                register_code(module, register_operand(&operands[1])?, RegClass::Fpr)?,
            )
        }
        FloatKind::ItoF => {
            require_len(operands, 2)?;
            (
                register_code(module, register_operand(&operands[0])?, RegClass::Gpr)?,
                31,
                register_code(module, register_operand(&operands[1])?, RegClass::Fpr)?,
            )
        }
        FloatKind::FtoI => {
            require_len(operands, 2)?;
            (
                register_code(module, register_operand(&operands[0])?, RegClass::Fpr)?,
                31,
                register_code(module, register_operand(&operands[1])?, RegClass::Gpr)?,
            )
        }
        FloatKind::Fpcr => {
            require_len(operands, 1)?;
            let reg = register_code(module, register_operand(&operands[0])?, RegClass::Fpr)?;
            if def.mnemonic == "mt_fpcr" && reg == 31 {
                return Err(Error::ValueOutOfRange("alpha mt_fpcr register"));
            }
            (reg, reg, reg)
        }
    };
    Ok((u32::from(def.opcode) << 26)
        | (u32::from(fa) << 21)
        | (u32::from(fb) << 16)
        | (u32::from(def.function) << 5)
        | u32::from(fc))
}

fn encode_misc(module: &AsmModule, def: &MiscDef, operands: &[Operand]) -> Result<u32> {
    let unused = misc_unused_register(def);
    let (ra, rb) = match def.kind {
        MiscKind::None_ => {
            require_len(operands, 0)?;
            (unused, unused)
        }
        MiscKind::Ra => {
            require_len(operands, 1)?;
            (
                register_code(module, register_operand(&operands[0])?, RegClass::Gpr)?,
                unused,
            )
        }
        MiscKind::RbMem => {
            require_len(operands, 1)?;
            let (rb, displacement) = memory_base_disp(module, &operands[0], 16, "alpha address")?;
            if displacement != 0 {
                return Err(Error::ValueOutOfRange("alpha misc displacement"));
            }
            (unused, rb)
        }
    };
    Ok((0x18_u32 << 26) | (u32::from(ra) << 21) | (u32::from(rb) << 16) | u32::from(def.function))
}

fn misc_unused_register(def: &MiscDef) -> u8 {
    if def.kind == MiscKind::RbMem || (def.kind == MiscKind::Ra && def.mnemonic == "rpcc") {
        31
    } else {
        0
    }
}

fn encode_jump(module: &AsmModule, def: &JumpDef, operands: &[Operand]) -> Result<u32> {
    let (ra, rb, hint) = match operands {
        [] if matches_kind(def.mnemonic, &["ret"]) => (31, 26, 1),
        [ra, target] => {
            let ra = register_code(module, register_operand(ra)?, RegClass::Gpr)?;
            let (rb, hint) = jump_base_hint(module, target)?;
            (ra, rb, hint)
        }
        [ra, rb, hint] => {
            let ra = register_code(module, register_operand(ra)?, RegClass::Gpr)?;
            let rb = register_code(module, register_operand(rb)?, RegClass::Gpr)?;
            let hint = u32_n(operand_value(hint, "alpha jump hint")?, 0x3fff)?;
            (ra, rb, hint)
        }
        _ => return Err(Error::Unsupported("alpha operand form")),
    };
    Ok((0x1a_u32 << 26)
        | (u32::from(ra) << 21)
        | (u32::from(rb) << 16)
        | (u32::from(def.function) << 14)
        | hint)
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Register(u8),
    Immediate(u8),
}

impl Source {
    fn bits(self) -> u32 {
        match self {
            Self::Register(register) => u32::from(register) << 16,
            Self::Immediate(value) => (u32::from(value) << 13) | 0x0000_1000,
        }
    }
}

fn encode_source(module: &AsmModule, operand: &Operand) -> Result<Source> {
    match operand {
        Operand::Register(register) => {
            register_code(module, register, RegClass::Gpr).map(Source::Register)
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let value = u8_n(expr_value(expr, "alpha literal")?, 0xff)?;
            Ok(Source::Immediate(value))
        }
        _ => Err(Error::Unsupported("alpha source operand")),
    }
}

fn memory_base_disp(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<(u8, u32)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("alpha memory operand"));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("alpha memory operand"));
    }
    let Some(base) = memory.base.as_ref() else {
        return Err(Error::Malformed("alpha memory operand"));
    };
    let displacement = match memory.displacement.as_ref() {
        Some(expr) => expr_value(expr, what)?,
        None => 0,
    };
    Ok((
        register_code(module, base, RegClass::Gpr)?,
        signed_n(displacement, bits)?,
    ))
}

fn jump_base_hint(module: &AsmModule, operand: &Operand) -> Result<(u8, u32)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("alpha jump target"));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("alpha jump target"));
    }
    let Some(base) = memory.base.as_ref() else {
        return Err(Error::Malformed("alpha jump target"));
    };
    let hint = match memory.displacement.as_ref() {
        Some(expr) => expr_value(expr, "alpha jump hint")?,
        None => 0,
    };
    Ok((
        register_code(module, base, RegClass::Gpr)?,
        u32_n(hint, 0x3fff)?,
    ))
}

fn reg_operand(module: &mut AsmModule, class: RegClass, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register(module, class, index)?))
}

fn register(module: &mut AsmModule, class: RegClass, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(&register_name(class, index))?,
        class: Some(module.intern(class_name(class))?),
        index: Some(u16::from(index)),
    })
}

fn memory_operand(module: &mut AsmModule, base: u8, displacement: i128) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, RegClass::Gpr, base)?);
    if displacement != 0 {
        memory.displacement = Some(Expr::Integer(displacement));
    }
    Ok(Operand::Memory(memory))
}

fn register_operand(operand: &Operand) -> Result<&Register> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("alpha register operand"));
    };
    Ok(register)
}

fn register_code(module: &AsmModule, register: &Register, class: RegClass) -> Result<u8> {
    let name = module.resolve(register.name)?;
    if let Some((named_class, index)) = parse_register_name(name)
        && named_class == class
    {
        return Ok(index);
    }
    if let (Some(symbol), Some(index)) = (register.class, register.index)
        && module
            .resolve(symbol)?
            .eq_ignore_ascii_case(class_name(class))
    {
        return u8::try_from(index)
            .ok()
            .filter(|value| *value <= 31)
            .ok_or(Error::ValueOutOfRange("alpha register"));
    }
    Err(Error::Malformed("alpha register"))
}

fn parse_register_name(name: &str) -> Option<(RegClass, u8)> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["zero"]) {
        return Some((RegClass::Gpr, 31));
    }
    if matches_kind(name, &["fp"]) {
        return Some((RegClass::Gpr, 15));
    }
    if matches_kind(name, &["sp"]) {
        return Some((RegClass::Gpr, 30));
    }
    if let Some(index) = parse_u8_decimal(name)
        && index <= 31
    {
        return Some((RegClass::Gpr, index));
    }
    let (class, digits) =
        if let Some(digits) = name.strip_prefix('r').or_else(|| name.strip_prefix('R')) {
            (RegClass::Gpr, digits)
        } else {
            let digits = name.strip_prefix('f').or_else(|| name.strip_prefix('F'))?;
            (RegClass::Fpr, digits)
        };
    let index = parse_u8_decimal(digits)?;
    (index <= 31).then_some((class, index))
}

fn parse_u8_decimal(text: &str) -> Option<u8> {
    if text.is_empty() {
        return None;
    }
    let mut value = 0_u8;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(byte - b'0')?;
    }
    Some(value)
}

fn register_name(class: RegClass, index: u8) -> alloc::string::String {
    match class {
        RegClass::Gpr => alloc::format!("r{index}"),
        RegClass::Fpr => alloc::format!("f{index}"),
    }
}

const fn class_name(class: RegClass) -> &'static str {
    match class {
        RegClass::Gpr => REG_CLASS,
        RegClass::Fpr => FP_REG_CLASS,
    }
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

fn u8_n(value: i128, mask: u8) -> Result<u8> {
    let value = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("alpha field"))?;
    if value > mask {
        return Err(Error::ValueOutOfRange("alpha field"));
    }
    Ok(value)
}

fn u32_n(value: i128, mask: u32) -> Result<u32> {
    let value = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("alpha field"))?;
    if value > mask {
        return Err(Error::ValueOutOfRange("alpha field"));
    }
    Ok(value)
}

fn u8_field(value: u32) -> Result<u8> {
    u8::try_from(value & 0x1f)
        .ok()
        .ok_or(Error::ValueOutOfRange("alpha register field"))
}

fn u16_field(value: u32) -> Result<u16> {
    u16::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange("alpha function field"))
}

fn u32_value(value: i128) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange("alpha word"))
}

fn signed_n(value: i128, bits: u8) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange("alpha signed field"));
    }
    let mask = (1_u128 << bits) - 1;
    u32::try_from(value.cast_unsigned() & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange("alpha field"))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 32 - bits;
    i128::from((value << shift).cast_signed() >> shift)
}

fn require_len(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Unsupported("alpha operand form"))
    }
}

fn matches_kind(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

#[cfg(test)]
mod tests {
    use super::{backend, generated};
    use alloc::borrow::ToOwned;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSection, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand,
        Register, TargetBackend,
    };
    use stratum_oir::{Endianness, SectionFlags, SectionKind, TargetSpec};

    #[expect(
        clippy::expect_used,
        reason = "unit tests should fail at the call site"
    )]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("alpha test result")
    }

    #[expect(
        clippy::expect_used,
        reason = "unit tests should fail at the call site"
    )]
    fn some<T>(option: Option<T>) -> T {
        option.expect("alpha test option")
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Alpha))
    }

    fn module_be() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            stratum_oir::Architecture::Alpha,
            Endianness::Big,
            stratum_oir::PtrWidth::W64,
        ))
    }

    fn register(module: &mut AsmModule, class: super::RegClass, index: u16) -> Register {
        let prefix = match class {
            super::RegClass::Gpr => "r",
            super::RegClass::Fpr => "f",
        };
        Register {
            name: must(module.intern(&alloc::format!("{prefix}{index}"))),
            class: Some(must(module.intern(super::class_name(class)))),
            index: Some(index),
        }
    }

    fn reg(module: &mut AsmModule, class: super::RegClass, index: u16) -> Operand {
        Operand::Register(register(module, class, index))
    }

    fn mem(module: &mut AsmModule, base: u16, displacement: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register(module, super::RegClass::Gpr, base));
        if displacement != 0 {
            memory.displacement = Some(Expr::Integer(displacement));
        }
        Operand::Memory(memory)
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
        instruction.operands = operands;
        must(backend().encode_instruction(module, &instruction))
    }

    fn round_trip_word(module: &mut AsmModule, word: u32, mnemonic: &str) {
        let bytes = super::word_bytes(module, word);
        let (mut instruction, len) =
            some(must(backend().decode_instruction(module, bytes.as_slice())));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(instruction.mnemonic)), mnemonic);
        instruction.encoding = None;
        let encoded = backend().encode_instruction(module, &instruction);
        assert!(
            encoded.is_ok(),
            "word {word:08x} mnemonic {mnemonic}: {encoded:?}"
        );
        assert_eq!(must(encoded), bytes);
    }

    fn assert_raw_word(module: &mut AsmModule, word: u32) {
        let (mnemonic, _) = must(super::decode_word(module, word));
        assert_eq!(mnemonic, "insn", "word {word:08x}");
    }

    #[test]
    fn metadata_reports_raw_lossless_alpha_support() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Alpha);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(
            backend.metadata().instruction_forms,
            super::INSTRUCTION_FORMS
        );
    }

    #[test]
    fn handbook_numeric_manifest_matches_generated_tables_exactly() {
        use alloc::collections::BTreeSet;

        let mut actual = BTreeSet::new();
        actual.insert(("call_pal".to_owned(), "00".to_owned()));
        for def in generated::MEMORY_DEFS {
            actual.insert((
                def.mnemonic.to_owned(),
                alloc::format!("{:02x}", def.opcode),
            ));
        }
        for def in generated::BRANCH_DEFS {
            actual.insert((
                def.mnemonic.to_owned(),
                alloc::format!("{:02x}", def.opcode),
            ));
        }
        for def in generated::OPERATE_DEFS {
            actual.insert((
                def.mnemonic.to_owned(),
                alloc::format!("{:02x}.{:02x}", def.opcode, def.function),
            ));
        }
        for def in generated::FLOAT_DEFS {
            let assignment = if def.opcode == 0x1c {
                alloc::format!("{:02x}.{:02x}", def.opcode, def.function)
            } else {
                alloc::format!("{:02x}.{:03x}", def.opcode, def.function)
            };
            actual.insert((def.mnemonic.to_owned(), assignment));
        }
        for def in generated::MISC_DEFS {
            actual.insert((
                def.mnemonic.to_owned(),
                alloc::format!("18.{:04x}", def.function),
            ));
        }
        for def in generated::JUMP_DEFS {
            actual.insert((
                def.mnemonic.to_owned(),
                alloc::format!("1a.{:x}", def.function),
            ));
        }
        assert_eq!(actual.len(), 503);

        let mut expected = BTreeSet::new();
        for line in include_str!("../tests/alpha-v4-assignments.tsv").lines() {
            if line.starts_with('#') {
                continue;
            }
            let (mnemonic, assignment) = line.split_once('\t').unwrap();
            assert!(expected.insert((mnemonic.to_owned(), assignment.to_owned())));
        }
        assert_eq!(expected.len(), 503);
        assert_eq!(actual, expected);
        assert_eq!(super::INSTRUCTION_FORMS, 505);
    }

    #[test]
    fn seed_and_raw_forms_round_trip() {
        let mut module = module();
        round_trip_word(&mut module, super::NOP_WORD, "nop");
        round_trip_word(&mut module, super::RET_WORD, "ret");
        round_trip_word(&mut module, 0x0000_0080, "call_pal");
        round_trip_word(&mut module, 0x0400_0000, "insn");
        round_trip_word(&mut module, (0x10 << 26) | (0x7f << 5), "insn");
        round_trip_word(&mut module, (0x14 << 26) | (0x7ff << 5), "insn");
        round_trip_word(&mut module, (0x18 << 26) | 0x1234, "insn");
        round_trip_word(
            &mut module,
            (0x10 << 26) | (1 << 21) | (7 << 13) | 0x1000 | 3,
            "addl",
        );

        let mut module = module_be();
        let (decoded, len) = some(must(
            backend().decode_instruction(&mut module, &super::NOP_WORD.to_be_bytes()),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "nop");
        assert_eq!(
            encode(&mut module, "nop", Vec::new()),
            [0x47, 0xff, 0x04, 0x1f]
        );
        assert_eq!(
            encode(
                &mut module,
                ".word",
                vec![Operand::Immediate(Expr::Integer(0x1234_5678))]
            ),
            [0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn all_generated_tables_round_trip() {
        let mut module = module();
        for def in generated::MEMORY_DEFS {
            let word = (u32::from(def.opcode) << 26) | (1 << 21) | (2 << 16) | 0xfffc;
            round_trip_word(&mut module, word, def.mnemonic);
        }
        for def in generated::BRANCH_DEFS {
            let word = (u32::from(def.opcode) << 26) | (1 << 21) | 0x001f_fffc;
            round_trip_word(&mut module, word, def.mnemonic);
        }
        for def in generated::OPERATE_DEFS {
            let word = match def.kind {
                super::OperateKind::RaRbRc => {
                    (u32::from(def.opcode) << 26)
                        | (1 << 21)
                        | (2 << 16)
                        | (u32::from(def.function) << 5)
                        | 3
                }
                super::OperateKind::RbRc => {
                    (u32::from(def.opcode) << 26)
                        | (31 << 21)
                        | (2 << 16)
                        | (u32::from(def.function) << 5)
                        | 3
                }
                super::OperateKind::Rc => {
                    (u32::from(def.opcode) << 26)
                        | (31 << 21)
                        | (1 << 13)
                        | 0x1000
                        | (u32::from(def.function) << 5)
                        | 3
                }
            };
            round_trip_word(&mut module, word, def.mnemonic);
        }
        for def in generated::FLOAT_DEFS {
            let word = match super::effective_float_kind(def) {
                super::FloatKind::FaFbFc => {
                    (u32::from(def.opcode) << 26)
                        | (1 << 21)
                        | (2 << 16)
                        | (u32::from(def.function) << 5)
                        | 3
                }
                super::FloatKind::FbFc => {
                    (u32::from(def.opcode) << 26)
                        | (31 << 21)
                        | (2 << 16)
                        | (u32::from(def.function) << 5)
                        | 3
                }
                super::FloatKind::ItoF | super::FloatKind::FtoI => {
                    (u32::from(def.opcode) << 26)
                        | (1 << 21)
                        | (31 << 16)
                        | (u32::from(def.function) << 5)
                        | 3
                }
                super::FloatKind::Fpcr => {
                    (u32::from(def.opcode) << 26)
                        | (1 << 21)
                        | (1 << 16)
                        | (u32::from(def.function) << 5)
                        | 1
                }
            };
            round_trip_word(&mut module, word, def.mnemonic);
        }
        for def in generated::MISC_DEFS {
            let unused = u32::from(super::misc_unused_register(def));
            let word = match def.kind {
                super::MiscKind::None_ => {
                    (0x18 << 26) | (unused << 21) | (unused << 16) | u32::from(def.function)
                }
                super::MiscKind::Ra => {
                    (0x18 << 26) | (1 << 21) | (unused << 16) | u32::from(def.function)
                }
                super::MiscKind::RbMem => {
                    (0x18 << 26) | (unused << 21) | (2 << 16) | u32::from(def.function)
                }
            };
            round_trip_word(&mut module, word, def.mnemonic);
        }
        for def in generated::JUMP_DEFS {
            let word = (0x1a << 26) | (1 << 21) | (2 << 16) | (u32::from(def.function) << 14) | 4;
            round_trip_word(&mut module, word, def.mnemonic);
        }
    }

    #[test]
    fn fixed_and_reserved_operand_fields_are_enforced() {
        let mut module = module();
        let operate =
            |opcode: u32, ra: u32, rb_or_literal: u32, literal: bool, function: u32, rc| {
                (opcode << 26)
                    | (ra << 21)
                    | (rb_or_literal << if literal { 13 } else { 16 })
                    | (u32::from(literal) << 12)
                    | (function << 5)
                    | rc
            };
        let float = |opcode: u32, fa: u32, fb: u32, function: u32, fc| {
            (opcode << 26) | (fa << 21) | (fb << 16) | (function << 5) | fc
        };

        // Register-source Operate format bits 15:13 are SBZ.
        assert_raw_word(&mut module, operate(0x10, 1, 2, false, 0x00, 3) | (1 << 13));
        // Rb,Rc instructions require the unused Ra field to be R31.
        assert_raw_word(&mut module, operate(0x11, 0, 1, false, 0x61, 2));
        // IMPLVER requires Ra=R31 and the literal operand #1.
        assert_raw_word(&mut module, operate(0x11, 31, 2, true, 0x6c, 3));
        assert_raw_word(&mut module, operate(0x11, 31, 1, false, 0x6c, 3));

        // Floating conversions require Fa=F31; register-file moves require
        // their unused Fb field to be F31.
        assert_raw_word(&mut module, float(0x15, 0, 1, 0x0af, 2));
        assert_raw_word(&mut module, float(0x14, 1, 0, 0x004, 2));
        assert_raw_word(&mut module, float(0x1c, 1, 0, 0x070, 2));
        // FPCR moves require all three fields to name the same register, and
        // MT_FPCR F31 is explicitly UNPREDICTABLE.
        assert_raw_word(&mut module, float(0x17, 1, 2, 0x025, 1));
        assert_raw_word(&mut module, float(0x17, 31, 31, 0x024, 31));

        // Every unused register field in a MISC instruction has an architecturally fixed value.
        assert_raw_word(&mut module, (0x18 << 26) | (31 << 16) | 0x4000);
        assert_raw_word(&mut module, (0x18 << 26) | (1 << 16) | 0xe000);
        assert_raw_word(&mut module, (0x18 << 26) | (1 << 21) | 0x8000);
        assert_raw_word(&mut module, (0x18 << 26) | (1 << 21) | 0xc000);

        let source = reg(&mut module, super::RegClass::Fpr, 1);
        let destination = reg(&mut module, super::RegClass::Fpr, 2);
        let bytes = encode(&mut module, "cvtgq", vec![source, destination]);
        round_trip_word(
            &mut module,
            u32::from_le_bytes(must(bytes.as_slice().try_into())),
            "cvtgq",
        );
        let mt_fpcr_f31 = reg(&mut module, super::RegClass::Fpr, 31);
        assert!(encode_error(&mut module, "mt_fpcr", vec![mt_fpcr_f31]).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "all Alpha format boundaries are kept in one auditable matrix"
    )]
    fn every_assignment_round_trips_format_boundaries_in_both_byte_orders() {
        for big_endian in [false, true] {
            let mut module = if big_endian { module_be() } else { module() };
            for def in generated::MEMORY_DEFS {
                for (register, displacement) in [(0, 0), (31, 0x7fff), (31, 0x8000)] {
                    let word = (u32::from(def.opcode) << 26)
                        | (register << 21)
                        | (register << 16)
                        | displacement;
                    round_trip_word(&mut module, word, def.mnemonic);
                }
            }
            for def in generated::BRANCH_DEFS {
                for (register, displacement) in [(0, 0), (31, 0x0f_ffff), (31, 0x10_0000)] {
                    let word = (u32::from(def.opcode) << 26) | (register << 21) | displacement;
                    round_trip_word(&mut module, word, def.mnemonic);
                }
            }
            for def in generated::OPERATE_DEFS {
                let fixed = (u32::from(def.opcode) << 26) | (u32::from(def.function) << 5);
                match def.kind {
                    super::OperateKind::RaRbRc => {
                        for register in [0, 31] {
                            let word = fixed | (register << 21) | (register << 16) | register;
                            let mnemonic = if word == super::NOP_WORD {
                                "nop"
                            } else {
                                def.mnemonic
                            };
                            round_trip_word(&mut module, word, mnemonic);
                        }
                        for literal in [0, 255] {
                            let word = fixed | (31 << 21) | (literal << 13) | (1 << 12) | 31;
                            round_trip_word(&mut module, word, def.mnemonic);
                        }
                    }
                    super::OperateKind::RbRc => {
                        for register in [0, 31] {
                            round_trip_word(
                                &mut module,
                                fixed | (31 << 21) | (register << 16) | register,
                                def.mnemonic,
                            );
                        }
                        for literal in [0, 255] {
                            round_trip_word(
                                &mut module,
                                fixed | (31 << 21) | (literal << 13) | (1 << 12) | 31,
                                def.mnemonic,
                            );
                        }
                    }
                    super::OperateKind::Rc => {
                        for destination in [0, 31] {
                            round_trip_word(
                                &mut module,
                                fixed | (31 << 21) | (1 << 13) | (1 << 12) | destination,
                                def.mnemonic,
                            );
                        }
                    }
                }
            }
            for def in generated::FLOAT_DEFS {
                let fixed = (u32::from(def.opcode) << 26) | (u32::from(def.function) << 5);
                for high in [false, true] {
                    let varying = if high { 31 } else { 0 };
                    let (fa, fb, fc) = match super::effective_float_kind(def) {
                        super::FloatKind::FaFbFc => (varying, varying, varying),
                        super::FloatKind::FbFc => (31, varying, varying),
                        super::FloatKind::ItoF | super::FloatKind::FtoI => (varying, 31, varying),
                        super::FloatKind::Fpcr => {
                            let register = if high && def.mnemonic == "mt_fpcr" {
                                30
                            } else {
                                varying
                            };
                            (register, register, register)
                        }
                    };
                    round_trip_word(
                        &mut module,
                        fixed | (fa << 21) | (fb << 16) | fc,
                        def.mnemonic,
                    );
                }
            }
            for def in generated::MISC_DEFS {
                let fixed = (0x18 << 26) | u32::from(def.function);
                let unused = u32::from(super::misc_unused_register(def));
                match def.kind {
                    super::MiscKind::None_ => {
                        round_trip_word(
                            &mut module,
                            fixed | (unused << 21) | (unused << 16),
                            def.mnemonic,
                        );
                    }
                    super::MiscKind::Ra => {
                        for ra in [0, 31] {
                            round_trip_word(
                                &mut module,
                                fixed | (ra << 21) | (unused << 16),
                                def.mnemonic,
                            );
                        }
                    }
                    super::MiscKind::RbMem => {
                        for rb in [0, 31] {
                            round_trip_word(
                                &mut module,
                                fixed | (unused << 21) | (rb << 16),
                                def.mnemonic,
                            );
                        }
                    }
                }
            }
            for def in generated::JUMP_DEFS {
                for (register, hint) in [(0, 0), (31, 0x3fff)] {
                    let word = (0x1a << 26)
                        | (register << 21)
                        | (register << 16)
                        | (u32::from(def.function) << 14)
                        | hint;
                    round_trip_word(&mut module, word, def.mnemonic);
                }
            }
            round_trip_word(&mut module, 0, "call_pal");
            round_trip_word(&mut module, 0x03ff_ffff, "call_pal");
            round_trip_word(&mut module, super::NOP_WORD, "nop");
        }
    }

    #[test]
    fn every_function_selector_is_assigned_or_raw() {
        let mut module = module();
        let operate_word = |def: &super::OperateDef| {
            let fixed = (u32::from(def.opcode) << 26) | (u32::from(def.function) << 5);
            match def.kind {
                super::OperateKind::RaRbRc => fixed,
                super::OperateKind::RbRc => fixed | (31 << 21),
                super::OperateKind::Rc => fixed | (31 << 21) | (1 << 13) | (1 << 12),
            }
        };
        let float_word = |def: &super::FloatDef| {
            let fixed = (u32::from(def.opcode) << 26) | (u32::from(def.function) << 5);
            match super::effective_float_kind(def) {
                super::FloatKind::FaFbFc | super::FloatKind::Fpcr => fixed,
                super::FloatKind::FbFc => fixed | (31 << 21),
                super::FloatKind::ItoF | super::FloatKind::FtoI => fixed | (31 << 16),
            }
        };
        let assert_selector = |module: &mut AsmModule, word, expected: Option<&str>| {
            let (mnemonic, _) = must(super::decode_word(module, word));
            assert_eq!(mnemonic, expected.unwrap_or("insn"), "word {word:08x}");
        };

        for opcode in 0x10_u8..=0x13 {
            for function in 0_u16..=0x7f {
                let def = generated::OPERATE_DEFS
                    .iter()
                    .find(|def| def.opcode == opcode && def.function == function);
                let word = def.map_or_else(
                    || (u32::from(opcode) << 26) | (u32::from(function) << 5),
                    &operate_word,
                );
                assert_selector(&mut module, word, def.map(|def| def.mnemonic));
            }
        }
        for opcode in 0x14_u8..=0x17 {
            for function in 0_u16..=0x7ff {
                let def = generated::FLOAT_DEFS
                    .iter()
                    .find(|def| def.opcode == opcode && def.function == function);
                let word = def.map_or_else(
                    || (u32::from(opcode) << 26) | (u32::from(function) << 5),
                    &float_word,
                );
                assert_selector(&mut module, word, def.map(|def| def.mnemonic));
            }
        }
        for function in 0_u16..=0x7ff {
            let float = generated::FLOAT_DEFS
                .iter()
                .find(|def| def.opcode == 0x1c && def.function == function);
            let operate = generated::OPERATE_DEFS
                .iter()
                .find(|def| def.opcode == 0x1c && def.function == (function & 0x7f));
            let (word, expected) = if let Some(def) = float {
                (float_word(def), Some(def.mnemonic))
            } else if let Some(def) = operate
                && (function & 0x80 != 0 || function & 0x780 == 0)
            {
                let mut word = (0x1c << 26) | (u32::from(function) << 5);
                if def.kind == super::OperateKind::RbRc {
                    word |= 31 << 21;
                }
                (word, Some(def.mnemonic))
            } else {
                ((0x1c << 26) | (u32::from(function) << 5), None)
            };
            assert_selector(&mut module, word, expected);
        }
        for function in 0_u16..=u16::MAX {
            let def = generated::MISC_DEFS
                .iter()
                .find(|def| def.function == function);
            let fixed = (0x18 << 26) | u32::from(function);
            let word = def.map_or(fixed, |def| {
                let unused = u32::from(super::misc_unused_register(def));
                match def.kind {
                    super::MiscKind::None_ => fixed | (unused << 21) | (unused << 16),
                    super::MiscKind::Ra => fixed | (unused << 16),
                    super::MiscKind::RbMem => fixed | (unused << 21),
                }
            });
            assert_selector(&mut module, word, def.map(|def| def.mnemonic));
        }
    }

    #[test]
    fn hand_authored_forms_encode() {
        let mut module = module();
        let add_operands = {
            let source = reg(&mut module, super::RegClass::Gpr, 1);
            let destination = reg(&mut module, super::RegClass::Gpr, 3);
            vec![source, Operand::Immediate(Expr::Integer(7)), destination]
        };
        assert_eq!(
            encode(&mut module, "addl", add_operands),
            [0x03, 0xf0, 0x20, 0x40]
        );
        let load_operands = {
            let destination = reg(&mut module, super::RegClass::Gpr, 1);
            let address = mem(&mut module, 2, -8);
            vec![destination, address]
        };
        assert_eq!(
            encode(&mut module, "ldq", load_operands),
            [0xf8, 0xff, 0x22, 0xa4]
        );
        let compare_move_operands = {
            let predicate = reg(&mut module, super::RegClass::Fpr, 1);
            let candidate = reg(&mut module, super::RegClass::Fpr, 2);
            let destination = reg(&mut module, super::RegClass::Fpr, 3);
            vec![predicate, candidate, destination]
        };
        assert_eq!(
            encode(&mut module, "fcmovne", compare_move_operands),
            [0x63, 0x05, 0x22, 0x5c]
        );
        let convert_operands = {
            let source = reg(&mut module, super::RegClass::Fpr, 1);
            let destination = reg(&mut module, super::RegClass::Gpr, 3);
            vec![source, destination]
        };
        assert_eq!(
            encode(&mut module, "ftoit", convert_operands),
            [0x03, 0x0e, 0x3f, 0x70]
        );
        let jump_operands = {
            let destination = reg(&mut module, super::RegClass::Gpr, 26);
            let target = mem(&mut module, 27, 8);
            vec![destination, target]
        };
        assert_eq!(
            encode(&mut module, "jmp", jump_operands),
            [0x08, 0x00, 0x5b, 0x6b]
        );
        let direct_jump_operands = {
            let destination = reg(&mut module, super::RegClass::Gpr, 0);
            let target = reg(&mut module, super::RegClass::Gpr, 1);
            vec![destination, target, Operand::Immediate(Expr::Integer(4))]
        };
        assert_eq!(
            encode(&mut module, "jmp", direct_jump_operands),
            [0x04, 0x00, 0x01, 0x68]
        );
        assert_eq!(
            encode(&mut module, "ret", Vec::new()),
            [0x01, 0x80, 0xfa, 0x6b]
        );
        assert_eq!(
            encode(&mut module, "mb", Vec::new()),
            [0x00, 0x40, 0x00, 0x60]
        );
        assert_eq!(
            encode(
                &mut module,
                "call_pal",
                vec![Operand::Immediate(Expr::Integer(0x80))]
            ),
            [0x80, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn registers_aliases_sections_and_existing_encoding_work() {
        let mut module = module();
        let gpr = must(module.intern(super::REG_CLASS));
        let fpr = must(module.intern(super::FP_REG_CLASS));
        let mut instruction = Instruction::new(0, must(module.intern("bis")));
        instruction.operands = vec![
            Operand::Register(Register {
                name: must(module.intern("$31")),
                class: None,
                index: None,
            }),
            Operand::Register(Register {
                name: must(module.intern("zero")),
                class: None,
                index: None,
            }),
            Operand::Register(Register {
                name: must(module.intern("temporary")),
                class: Some(gpr),
                index: Some(0),
            }),
        ];
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0x00, 0x04, 0xff, 0x47]
        );

        let mut instruction = Instruction::new(0, must(module.intern("cpys")));
        instruction.operands = vec![
            Operand::Register(Register {
                name: must(module.intern("f1")),
                class: Some(fpr),
                index: Some(1),
            }),
            Operand::Register(Register {
                name: must(module.intern("%f2")),
                class: None,
                index: None,
            }),
            Operand::Register(Register {
                name: must(module.intern("f3")),
                class: Some(fpr),
                index: Some(3),
            }),
        ];
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0x03, 0x04, 0x22, 0x5c]
        );

        let text = must(module.intern(".text"));
        let section = must(module.add_section(AsmSection::new(
            text,
            SectionKind::Text,
            4,
            SectionFlags::code(),
        )));
        assert_eq!(
            encode(
                &mut module,
                ".word",
                vec![Operand::Immediate(Expr::SectionOffset {
                    section,
                    offset: 4
                })],
            ),
            [0x04, 0x00, 0x00, 0x00]
        );

        let mut instruction = Instruction::new(0, must(module.intern("addq")));
        instruction.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn invalid_forms_are_rejected_and_short_decode_waits() {
        let mut module = module();
        assert!(must(backend().decode_instruction(&mut module, &[0, 1, 2])).is_none());
        assert!(super::parse_register_name("r32").is_none());
        assert!(super::parse_register_name("fxx").is_none());
        assert_eq!(
            super::parse_register_name("fp"),
            Some((super::RegClass::Gpr, 15))
        );
        assert_eq!(
            super::parse_register_name("sp"),
            Some((super::RegClass::Gpr, 30))
        );
        assert!(super::parse_u8_decimal("").is_none());
        assert!(super::parse_u8_decimal("999").is_none());
        assert_eq!(super::sign_extend(0x1f_fffc, 21), -4);
        assert!(super::u8_n(2, 1).is_err());

        assert!(encode_error(&mut module, "unknown", Vec::new()).is_err());
        assert!(
            encode_error(
                &mut module,
                "nop",
                vec![Operand::Immediate(Expr::Integer(0))]
            )
            .is_err()
        );
        assert!(
            encode_error(
                &mut module,
                ".word",
                vec![Operand::Immediate(Expr::Integer(-1))]
            )
            .is_err()
        );
        let unresolved = must(module.intern("missing"));
        assert!(
            encode_error(
                &mut module,
                ".word",
                vec![Operand::Immediate(Expr::Symbol(unresolved))]
            )
            .is_err()
        );
        let pal_register = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "call_pal", vec![pal_register]).is_err());
        assert!(
            encode_error(
                &mut module,
                "call_pal",
                vec![Operand::Immediate(Expr::Integer(0x0400_0000))]
            )
            .is_err()
        );
    }

    #[test]
    fn operand_validation_errors_are_rejected() {
        let mut module = module();
        let branch_ra = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(
            encode_error(
                &mut module,
                "br",
                vec![branch_ra, Operand::Immediate(Expr::Integer(1 << 20))]
            )
            .is_err()
        );
        let addl_short = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "addl", vec![addl_short]).is_err());
        let memory_source_operands = {
            let source = reg(&mut module, super::RegClass::Gpr, 0);
            let memory_source = mem(&mut module, 1, 0);
            let destination = reg(&mut module, super::RegClass::Gpr, 2);
            vec![source, memory_source, destination]
        };
        assert!(encode_error(&mut module, "addl", memory_source_operands).is_err());
        let wrong_destination_operands = {
            let source = Operand::Immediate(Expr::Integer(0));
            let rhs = reg(&mut module, super::RegClass::Gpr, 1);
            let destination = reg(&mut module, super::RegClass::Gpr, 2);
            vec![source, rhs, destination]
        };
        assert!(encode_error(&mut module, "addl", wrong_destination_operands).is_err());
        let gpr = must(module.intern(super::REG_CLASS));
        let out_of_range_register = Operand::Register(Register {
            name: must(module.intern("temporary")),
            class: Some(gpr),
            index: Some(32),
        });
        let missing_register = Operand::Register(Register {
            name: must(module.intern("notareg")),
            class: None,
            index: None,
        });
        let valid_rhs = reg(&mut module, super::RegClass::Gpr, 1);
        let valid_destination = reg(&mut module, super::RegClass::Gpr, 2);
        assert!(
            encode_error(
                &mut module,
                "addl",
                vec![
                    out_of_range_register,
                    valid_rhs.clone(),
                    valid_destination.clone()
                ]
            )
            .is_err()
        );
        assert!(
            encode_error(
                &mut module,
                "addl",
                vec![missing_register, valid_rhs, valid_destination]
            )
            .is_err()
        );
        let bad_add_operands = {
            let source = reg(&mut module, super::RegClass::Gpr, 0);
            let destination = reg(&mut module, super::RegClass::Gpr, 1);
            vec![
                source,
                Operand::Immediate(Expr::Integer(0x100)),
                destination,
            ]
        };
        assert!(encode_error(&mut module, "addl", bad_add_operands).is_err());
    }

    #[test]
    fn memory_float_and_jump_validation_errors_are_rejected() {
        let mut module = module();
        let ldq_short = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "ldq", vec![ldq_short]).is_err());
        let ldq_destination = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(
            encode_error(
                &mut module,
                "ldq",
                vec![ldq_destination, Operand::Immediate(Expr::Integer(0))]
            )
            .is_err()
        );
        let bad_memory = Operand::Memory(MemoryOperand::new());
        let ldq_ra = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "ldq", vec![ldq_ra, bad_memory]).is_err());
        let mut indexed = MemoryOperand::new();
        let base = register(&mut module, super::RegClass::Gpr, 0);
        indexed.base = Some(base);
        indexed.index = Some(base);
        let ldq_ra = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "ldq", vec![ldq_ra, Operand::Memory(indexed)]).is_err());
        let mut misc_memory = MemoryOperand::new();
        misc_memory.base = Some(register(&mut module, super::RegClass::Gpr, 0));
        misc_memory.displacement = Some(Expr::Integer(1));
        assert!(encode_error(&mut module, "fetch", vec![Operand::Memory(misc_memory)]).is_err());
        let cpys_bad = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "cpys", vec![cpys_bad]).is_err());
        let jmp_short = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(encode_error(&mut module, "jmp", vec![jmp_short]).is_err());
        let bad_jump_operands = {
            let destination = reg(&mut module, super::RegClass::Gpr, 0);
            let target = reg(&mut module, super::RegClass::Gpr, 1);
            vec![
                destination,
                target,
                Operand::Immediate(Expr::Integer(0x4000)),
            ]
        };
        assert!(encode_error(&mut module, "jmp", bad_jump_operands).is_err());

        let destination = reg(&mut module, super::RegClass::Gpr, 0);
        let non_memory_target = reg(&mut module, super::RegClass::Gpr, 1);
        assert!(encode_error(&mut module, "jmp", vec![destination, non_memory_target]).is_err());

        let destination = reg(&mut module, super::RegClass::Gpr, 0);
        let mut indexed_target = MemoryOperand::new();
        let base = register(&mut module, super::RegClass::Gpr, 1);
        indexed_target.base = Some(base);
        indexed_target.index = Some(base);
        assert!(
            encode_error(
                &mut module,
                "jmp",
                vec![destination, Operand::Memory(indexed_target)]
            )
            .is_err()
        );
        let destination = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(
            encode_error(
                &mut module,
                "jmp",
                vec![destination, Operand::Memory(MemoryOperand::new())]
            )
            .is_err()
        );
        let negative_hint_operands = {
            let destination = reg(&mut module, super::RegClass::Gpr, 0);
            let target = reg(&mut module, super::RegClass::Gpr, 1);
            vec![destination, target, Operand::Immediate(Expr::Integer(-1))]
        };
        assert!(encode_error(&mut module, "jmp", negative_hint_operands).is_err());

        let ret_bytes = must(encode_error(&mut module, "ret", Vec::new()));
        assert_eq!(
            ret_bytes,
            ((0x1a_u32 << 26) | (31 << 21) | (26 << 16) | (2 << 14) | 1).to_le_bytes()
        );
        let ret_def = some(
            generated::JUMP_DEFS
                .iter()
                .find(|def| def.mnemonic == "ret"),
        );
        assert_eq!(
            must(super::encode_jump(&module, ret_def, &[])),
            super::RET_WORD
        );
    }

    #[test]
    fn decode_and_validation_edge_branches() {
        let mut module = module();
        // OperateKind::Rc (`implver`, 0x11.6c) with non-canonical ra != 31.
        round_trip_word(
            &mut module,
            (0x11 << 26) | (1 << 13) | (1 << 12) | (0x6c << 5),
            "insn",
        );
        // FloatKind::Fpcr (`mt_fpcr`, 0x17.024) with fa == fb but fb != fc.
        round_trip_word(
            &mut module,
            (0x17 << 26) | (1 << 21) | (1 << 16) | (0x024 << 5) | 2,
            "insn",
        );
        // MiscKind::None_ (`mb`, 0x18.4000) with ra != 0 and with ra == 0, rb != 0.
        round_trip_word(&mut module, (0x18 << 26) | (1 << 21) | 0x4000, "insn");
        round_trip_word(&mut module, (0x18 << 26) | (1 << 16) | 0x4000, "insn");

        // Empty operands rejected for non-ret jump mnemonics.
        assert!(encode_error(&mut module, "jmp", Vec::new()).is_err());

        // Non-unit memory scale rejected for both memory and jump target operands.
        let mut scaled_mem = MemoryOperand::new();
        scaled_mem.base = Some(register(&mut module, super::RegClass::Gpr, 0));
        scaled_mem.scale = 2;
        let ldq_ra = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(
            encode_error(
                &mut module,
                "ldq",
                vec![ldq_ra, Operand::Memory(scaled_mem)]
            )
            .is_err()
        );

        let mut scaled_target = MemoryOperand::new();
        scaled_target.base = Some(register(&mut module, super::RegClass::Gpr, 1));
        scaled_target.scale = 2;
        let jmp_ra = reg(&mut module, super::RegClass::Gpr, 0);
        assert!(
            encode_error(
                &mut module,
                "jmp",
                vec![jmp_ra, Operand::Memory(scaled_target)]
            )
            .is_err()
        );

        // Register class mismatch via parsed name and via explicit class symbol.
        let fpr_by_name = Register {
            name: must(module.intern("f0")),
            class: None,
            index: None,
        };
        assert!(super::register_code(&module, &fpr_by_name, super::RegClass::Gpr).is_err());
        let fpr_class = must(module.intern(super::FP_REG_CLASS));
        let wrong_class_reg = Register {
            name: must(module.intern("temporary")),
            class: Some(fpr_class),
            index: Some(0),
        };
        assert!(super::register_code(&module, &wrong_class_reg, super::RegClass::Gpr).is_err());

        // Numeric register index above 31 is rejected.
        assert!(super::parse_register_name("$32").is_none());
    }

    fn encode_error(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }
}

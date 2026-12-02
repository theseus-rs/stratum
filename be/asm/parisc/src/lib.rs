#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod extended;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const NOP_WORD: u32 = 0x0800_0240;
const SYNC_WORD: u32 = 0x0000_0400;

/// SHA-256 of `spec/pa11-declared.tsv`.
pub const MANIFEST_SHA256: &str =
    "ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0";

/// Total number of instruction forms exposed by the PA-RISC backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + FIXED_DEFS.len()
    + GPR3_DEFS.len()
    + GPR2_DEFS.len()
    + CONTROL_DEFS.len()
    + extended::EXTENDED_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Hewlett-Packard PA-RISC 1.1 Architecture and Instruction Set Reference Manual, Third Edition",
        license: "Public vendor specification terms; neutral facts only; source copyright and terms remain with Hewlett-Packard",
        baseline: "February 1994, HP part 09740-90039; PDF SHA-256 9ebb5eb9a178202027f26d415ade387710f0800fa10aa932662227f8b0510949; 14-row manifest SHA-256 ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0",
    },
    TableProvenance {
        source: "Stratum first-party PA-RISC backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Generated exclusively from be/asm/parisc/spec/pa11-declared.tsv; exact selector-union proof; all 265,217 structured words round-trip without cached bytes; exact raw fallback",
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
    "pa11-declared-subset",
    "default-completers",
    "integer",
    "system",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: NOP_WORD,
        mnemonic: "nop",
        operands: &[],
        little: &[0x40, 0x02, 0x00, 0x08],
        big: Some(&[0x08, 0x00, 0x02, 0x40]),
    },
    StaticInstructionDef {
        opcode: SYNC_WORD,
        mnemonic: "sync",
        operands: &[],
        little: &[0x00, 0x04, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: NOP_WORD,
        mnemonic: "copy",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x40, 0x02, 0x00, 0x08],
        big: Some(&[0x08, 0x00, 0x02, 0x40]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for PA-RISC.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::PaRisc,
    aliases: &[
        "parisc", "pa-risc", "hppa", "hppa1.0", "hppa1.1", "hppa2.0", "hppa2.0w", "hppa64",
    ],
    modes: &["pa11"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized PA-RISC assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::PaRisc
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
            return encode_preserved(&encoding.bytes);
        }
        let mnemonic = normalize_mnemonic(module.resolve(instruction.mnemonic)?);
        let word = encode_word(module, &mnemonic, &instruction.operands)?;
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
            .ok_or(Error::Malformed("parisc instruction width"))?;
        let word = match endian(module) {
            Endianness::Big => u32::from_be_bytes(raw),
            Endianness::Little => u32::from_le_bytes(raw),
        };
        Ok(Some((decode_word(module, word, raw)?, 4)))
    }
}

/// Constructs a new PA-RISC [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterClass {
    Gpr,
    Control,
}

#[derive(Debug, Clone, Copy)]
enum Form {
    Fixed,
    Gpr2,
    Gpr3,
    ControlMove(ControlKind),
}

#[derive(Debug, Clone, Copy)]
enum ControlKind {
    ToControl,
    FromControl,
    LoadSpaceId,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    match_bits: u32,
    mask: u32,
    form: Form,
    feature: &'static str,
}

impl Def {
    const fn new(mnemonic: &'static str, match_bits: u32, mask: u32, form: Form) -> Self {
        Self {
            mnemonic,
            match_bits,
            mask,
            form,
            feature: "base",
        }
    }

    const fn feature(mut self, feature: &'static str) -> Self {
        self.feature = feature;
        self
    }
}

const FIXED_DEFS: &[Def] = &[
    Def::new("nop", NOP_WORD, u32::MAX, Form::Fixed),
    Def::new("sync", SYNC_WORD, u32::MAX, Form::Fixed).feature("system"),
];

const GPR2_DEFS: &[Def] = &[Def::new("copy", NOP_WORD, 0xffe0_ffe0, Form::Gpr2)];

const GPR3_DEFS: &[Def] = &[
    Def::new("and", 0x0800_0200, 0xfc00_ffe0, Form::Gpr3),
    Def::new("or", 0x0800_0240, 0xfc00_ffe0, Form::Gpr3),
    Def::new("xor", 0x0800_0280, 0xfc00_ffe0, Form::Gpr3),
    Def::new("add", 0x0800_0600, 0xfc00_ffe0, Form::Gpr3),
    Def::new("sub", 0x0800_0400, 0xfc00_ffe0, Form::Gpr3),
    Def::new("ldbx", 0x0c00_0000, 0xfc00_ffe0, Form::Gpr3).feature("integer"),
    Def::new("ldhx", 0x0c00_0040, 0xfc00_ffe0, Form::Gpr3).feature("integer"),
    Def::new("ldwx", 0x0c00_0080, 0xfc00_ffe0, Form::Gpr3).feature("integer"),
];

const CONTROL_DEFS: &[Def] = &[
    Def::new(
        "mtctl",
        0x0000_1840,
        0xfc00_ffff,
        Form::ControlMove(ControlKind::ToControl),
    )
    .feature("system"),
    Def::new(
        "mfctl",
        0x0000_08a0,
        0xfc1f_ffe0,
        Form::ControlMove(ControlKind::FromControl),
    )
    .feature("system"),
    Def::new(
        "ldsid",
        0x0000_10a0,
        0xfc1f_ffe0,
        Form::ControlMove(ControlKind::LoadSpaceId),
    )
    .feature("system"),
];

fn encode_preserved(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() == 4 {
        Ok(bytes.to_vec())
    } else {
        Err(Error::Malformed("parisc instruction width"))
    }
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    if matches!(mnemonic, "insn" | ".inst" | ".word") {
        return encode_raw(module, operands);
    }
    if let Some(word) = encode_named(module, mnemonic, operands)? {
        return Ok(word);
    }
    if let Some(word) = extended::encode_extended(module, mnemonic, operands)? {
        return Ok(word);
    }
    Err(Error::Unsupported("parisc instruction encoding"))
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    for def in all_defs() {
        if mnemonic != def.mnemonic {
            continue;
        }
        return encode_def(module, *def, operands).map(Some);
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: Def, operands: &[Operand]) -> Result<u32> {
    let mut word = def.match_bits;
    match def.form {
        Form::Fixed => encode_fixed(def, operands).map(|()| word),
        Form::Gpr2 => {
            let [source, target] = expect_operands(operands, "parisc two-register instruction")?;
            set_hp5(
                &mut word,
                15,
                register_index(module, source, RegisterClass::Gpr)?,
            );
            set_hp5(
                &mut word,
                31,
                register_index(module, target, RegisterClass::Gpr)?,
            );
            Ok(word)
        }
        Form::Gpr3 => {
            let [left, right, target] =
                expect_operands(operands, "parisc three-register instruction")?;
            set_hp5(
                &mut word,
                15,
                register_index(module, left, RegisterClass::Gpr)?,
            );
            set_hp5(
                &mut word,
                10,
                register_index(module, right, RegisterClass::Gpr)?,
            );
            set_hp5(
                &mut word,
                31,
                register_index(module, target, RegisterClass::Gpr)?,
            );
            Ok(word)
        }
        Form::ControlMove(kind) => encode_control(module, kind, operands, word),
    }
}

fn encode_fixed(def: Def, operands: &[Operand]) -> Result<()> {
    if operands.is_empty() {
        Ok(())
    } else {
        Err(Error::Malformed(def.mnemonic))
    }
}

fn encode_control(
    module: &AsmModule,
    kind: ControlKind,
    operands: &[Operand],
    mut word: u32,
) -> Result<u32> {
    match kind {
        ControlKind::ToControl => {
            let [source, control] = expect_operands(operands, "parisc mtctl")?;
            set_hp5(
                &mut word,
                15,
                register_index(module, source, RegisterClass::Gpr)?,
            );
            set_hp5(
                &mut word,
                10,
                register_index(module, control, RegisterClass::Control)?,
            );
        }
        ControlKind::FromControl => {
            let [control, target] = expect_operands(operands, "parisc mfctl")?;
            set_hp5(
                &mut word,
                10,
                register_index(module, control, RegisterClass::Control)?,
            );
            set_hp5(
                &mut word,
                31,
                register_index(module, target, RegisterClass::Gpr)?,
            );
        }
        ControlKind::LoadSpaceId => {
            let [memory, target] = expect_operands(operands, "parisc ldsid")?;
            set_hp5(&mut word, 10, memory_base(module, memory)?);
            set_hp5(
                &mut word,
                31,
                register_index(module, target, RegisterClass::Gpr)?,
            );
        }
    }
    Ok(word)
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let [operand] = expect_operands(operands, "parisc raw instruction")?;
    immediate_u32(module, operand)
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    for def in all_defs() {
        if word & def.mask == def.match_bits {
            return decode_def(module, *def, word, raw);
        }
    }
    if let Some(instruction) = extended::decode_extended(module, word, raw)? {
        return Ok(instruction);
    }
    decoded_raw(module, word, raw)
}

fn decode_def(module: &mut AsmModule, def: Def, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = decoded(module, def.mnemonic, raw)?;
    instruction.features.push(module.intern(def.feature)?);
    match def.form {
        Form::Fixed => {}
        Form::Gpr2 => {
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 15))?);
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 31))?);
        }
        Form::Gpr3 => {
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 15))?);
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 10))?);
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 31))?);
        }
        Form::ControlMove(kind) => decode_control(module, kind, word, &mut instruction)?,
    }
    Ok(instruction)
}

fn decode_control(
    module: &mut AsmModule,
    kind: ControlKind,
    word: u32,
    instruction: &mut Instruction,
) -> Result<()> {
    match kind {
        ControlKind::ToControl => {
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 15))?);
            let control = decoded_register(module, RegisterClass::Control, hp5(word, 10))?;
            instruction.operands.push(control);
        }
        ControlKind::FromControl => {
            let control = decoded_register(module, RegisterClass::Control, hp5(word, 10))?;
            instruction.operands.push(control);
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 31))?);
        }
        ControlKind::LoadSpaceId => {
            instruction
                .operands
                .push(decoded_memory(module, hp5(word, 10))?);
            instruction
                .operands
                .push(decoded_register(module, RegisterClass::Gpr, hp5(word, 31))?);
        }
    }
    Ok(())
}

fn decoded(module: &mut AsmModule, mnemonic: &'static str, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = decoded(module, "insn", raw)?;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn decoded_register_value(
    module: &mut AsmModule,
    class: RegisterClass,
    index: u8,
) -> Result<Register> {
    let name = module.intern(&register_name(class, index))?;
    let class = Some(module.intern(register_class_name(class))?);
    Ok(Register {
        name,
        class,
        index: Some(u16::from(index)),
    })
}

fn decoded_register(module: &mut AsmModule, class: RegisterClass, index: u8) -> Result<Operand> {
    let register = decoded_register_value(module, class, index)?;
    Ok(Operand::Register(register))
}

fn decoded_memory(module: &mut AsmModule, base_index: u8) -> Result<Operand> {
    let base = decoded_register_value(module, RegisterClass::Gpr, base_index)?;
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: None,
    }))
}

fn expect_operands<'a, const N: usize>(
    operands: &'a [Operand],
    what: &'static str,
) -> Result<&'a [Operand; N]> {
    match operands.try_into() {
        Ok(operands) => Ok(operands),
        Err(_) => Err(Error::Malformed(what)),
    }
}

fn register_index(module: &AsmModule, operand: &Operand, class: RegisterClass) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("parisc register operand"));
    };
    if let Some(actual_class) = register.class
        && module.resolve(actual_class)? != register_class_name(class)
    {
        return Err(Error::Malformed("parisc register class"));
    }
    let named = register_name_index(module.resolve(register.name)?, class)?;
    if let Some(index) = register.index {
        let indexed =
            u8::try_from(index).map_err(|_| Error::ValueOutOfRange("parisc register index"))?;
        if indexed >= 32 {
            return Err(Error::ValueOutOfRange("parisc register index"));
        }
        if indexed != named {
            return Err(Error::Malformed("parisc register name/index mismatch"));
        }
    }
    Ok(named)
}

fn register_name_index(name: &str, class: RegisterClass) -> Result<u8> {
    let trimmed = name.trim_start_matches('%');
    match class {
        RegisterClass::Gpr => gpr_name_index(trimmed),
        RegisterClass::Control => control_name_index(trimmed),
    }
}

fn gpr_name_index(name: &str) -> Result<u8> {
    match name {
        "flags" => Ok(0),
        "rp" => Ok(2),
        "arg3" => Ok(23),
        "arg2" => Ok(24),
        "arg1" => Ok(25),
        "arg0" => Ok(26),
        "dp" => Ok(27),
        "ret0" => Ok(28),
        "ret1" => Ok(29),
        "sp" => Ok(30),
        _ => numbered_register(name, 'r', "parisc general register"),
    }
}

fn control_name_index(name: &str) -> Result<u8> {
    match name {
        "rctr" => Ok(0),
        "pidr1" => Ok(8),
        "pidr2" => Ok(9),
        "ccr" => Ok(10),
        "sar" => Ok(11),
        "iva" => Ok(14),
        "eiem" => Ok(15),
        "itmr" => Ok(16),
        "pcsq" => Ok(17),
        "pcoq" => Ok(18),
        "iir" => Ok(19),
        "isr" => Ok(20),
        "ior" => Ok(21),
        "ipsw" => Ok(22),
        "eirr" => Ok(23),
        _ => {
            let number = name
                .strip_prefix("cr")
                .or_else(|| name.strip_prefix('c'))
                .ok_or(Error::Unsupported("parisc control register"))?;
            parsed_register_number(number, "parisc control register")
        }
    }
}

fn numbered_register(name: &str, prefix: char, what: &'static str) -> Result<u8> {
    let Some(number) = name.strip_prefix(prefix) else {
        return Err(Error::Unsupported(what));
    };
    parsed_register_number(number, what)
}

fn parsed_register_number(number: &str, what: &'static str) -> Result<u8> {
    let value = number.parse::<u8>().map_err(|_| Error::Unsupported(what))?;
    if value < 32 {
        Ok(value)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn memory_base(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("parisc memory operand"));
    };
    if memory.index.is_some() || memory.displacement.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("parisc memory operand"));
    }
    let Some(base) = &memory.base else {
        return Err(Error::Malformed("parisc memory operand"));
    };
    register_index(module, &Operand::Register(*base), RegisterClass::Gpr)
}

fn immediate_u32(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let value = match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr)?,
        _ => return Err(Error::Malformed("parisc immediate operand")),
    };
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange("parisc raw instruction"))
}

fn expr_value(module: &AsmModule, expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Symbol(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported("parisc symbolic immediate")),
        _ => Err(Error::Unsupported("parisc immediate expression")),
    }
}

fn hp5(word: u32, hp_lsb: u8) -> u8 {
    u8::try_from((word >> u32::from(31 - hp_lsb)) & 0x1f).unwrap_or(0)
}

fn set_hp5(word: &mut u32, hp_lsb: u8, value: u8) {
    *word |= u32::from(value) << u32::from(31 - hp_lsb);
}

fn register_class_name(class: RegisterClass) -> &'static str {
    match class {
        RegisterClass::Gpr => "gpr",
        RegisterClass::Control => "control",
    }
}

fn register_name(class: RegisterClass, index: u8) -> String {
    match class {
        RegisterClass::Gpr => format!("r{index}"),
        RegisterClass::Control => control_register_name(index),
    }
}

fn control_register_name(index: u8) -> String {
    match index {
        0 => String::from("rctr"),
        8 => String::from("pidr1"),
        9 => String::from("pidr2"),
        10 => String::from("ccr"),
        11 => String::from("sar"),
        14 => String::from("iva"),
        15 => String::from("eiem"),
        16 => String::from("itmr"),
        17 => String::from("pcsq"),
        18 => String::from("pcoq"),
        19 => String::from("iir"),
        20 => String::from("isr"),
        21 => String::from("ior"),
        22 => String::from("ipsw"),
        23 => String::from("eirr"),
        _ => format!("cr{index}"),
    }
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match endian(module) {
        Endianness::Big => word.to_be_bytes().to_vec(),
        Endianness::Little => word.to_le_bytes().to_vec(),
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Big, |spec| spec.endian)
}

fn normalize_mnemonic(mnemonic: &str) -> String {
    mnemonic.trim_start_matches('_').to_ascii_lowercase()
}

fn all_defs() -> impl Iterator<Item = &'static Def> {
    FIXED_DEFS
        .iter()
        .chain(GPR2_DEFS)
        .chain(GPR3_DEFS)
        .chain(CONTROL_DEFS)
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, CONTROL_DEFS, ControlKind, Def, Expr, FIXED_DEFS, Form, GPR2_DEFS, GPR3_DEFS,
        INSTRUCTION_FORMS, INSTRUCTIONS, MANIFEST_SHA256, METADATA, MemoryOperand, NOP_WORD,
        Operand, RAW_FORMS, Register, RegisterClass, SYNC_WORD, all_defs, backend,
        control_name_index, control_register_name, encode_word, expr_value, gpr_name_index, hp5,
        memory_base, register_class_name, register_index, register_name, register_name_index,
        set_hp5, word_bytes,
    };
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{AsmModule, AsmTarget, Instruction, IsaFamily, TargetBackend, UnaryOp};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    #[cfg(coverage)]
    fn must<T, E>(result: Result<T, E>) -> T {
        result.ok().unwrap()
    }

    #[cfg(not(coverage))]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => std::process::abort(),
        }
    }

    #[cfg(coverage)]
    fn some<T>(option: Option<T>) -> T {
        option.unwrap()
    }

    #[cfg(not(coverage))]
    fn some<T>(option: Option<T>) -> T {
        match option {
            Some(value) => value,
            None => std::process::abort(),
        }
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::PaRisc))
    }

    fn little_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::PaRisc,
            Endianness::Little,
            PtrWidth::W32,
        ))
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern("gpr"))),
            index: None,
        })
    }

    fn control(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern("control"))),
            index: None,
        })
    }

    fn indexed(module: &mut AsmModule, base: &str) -> Operand {
        let name = must(module.intern(base));
        let class = Some(must(module.intern("gpr")));
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name,
                class,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: None,
        })
    }

    #[test]
    fn metadata_describes_parisc_backend() {
        let backend = core::hint::black_box(backend());
        assert_eq!(backend.family(), IsaFamily::PaRisc);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(METADATA.modes, &["pa11"]);
        assert_eq!(MANIFEST_SHA256.len(), 64);
        assert_eq!(
            INSTRUCTION_FORMS,
            RAW_FORMS
                + FIXED_DEFS.len()
                + GPR3_DEFS.len()
                + GPR2_DEFS.len()
                + CONTROL_DEFS.len()
                + super::extended::EXTENDED_FORMS
        );
        assert_eq!(INSTRUCTIONS.len(), 3);
    }

    #[test]
    fn manifest_exactly_matches_production_selectors() {
        let manifest = include_str!("../spec/pa11-declared.tsv");
        let mut lines = manifest.lines();
        assert_eq!(
            some(lines.next()),
            "source_row\tmnemonic\tmask\tvalue\tform\tvariables\tfeature\tpdf_page\tsource_scope\tpriority"
        );
        let defs = all_defs().collect::<Vec<_>>();
        let rows = lines.collect::<Vec<_>>();
        assert_eq!(rows.len(), defs.len());
        for (index, (row, def)) in rows.iter().zip(defs).enumerate() {
            let columns = row.split('\t').collect::<Vec<_>>();
            assert_eq!(columns.len(), 10, "{row}");
            assert_ne!(*some(columns.first()), "");
            assert_eq!(*some(columns.get(1)), def.mnemonic);
            assert_eq!(
                must(u32::from_str_radix(some(columns.get(2).copied()), 16)),
                def.mask
            );
            assert_eq!(
                must(u32::from_str_radix(some(columns.get(3).copied()), 16)),
                def.match_bits
            );
            let form = match def.form {
                Form::Fixed => "fixed",
                Form::Gpr2 => "gpr2",
                Form::Gpr3 => "gpr3",
                Form::ControlMove(ControlKind::ToControl) => "control-to",
                Form::ControlMove(ControlKind::FromControl) => "control-from",
                Form::ControlMove(ControlKind::LoadSpaceId) => "ldsid",
            };
            assert_eq!(*some(columns.get(4)), form);
            assert_eq!(*some(columns.get(6)), def.feature);
            assert_eq!(must(some(columns.get(9)).parse::<usize>()), index + 1);
        }
    }

    #[test]
    fn every_declared_word_classifies_and_round_trips_without_cached_bytes() {
        const STRUCTURED_WORDS: usize = 265_217;

        let defs = all_defs().collect::<Vec<_>>();
        let mut words = BTreeSet::new();
        for def in &defs {
            let positions = (0_u32..32)
                .filter(|bit| def.mask & (1_u32 << bit) == 0)
                .collect::<Vec<_>>();
            for assignment in 0_u32..(1_u32 << positions.len()) {
                let mut word = def.match_bits;
                for (selector, position) in positions.iter().enumerate() {
                    if assignment & (1_u32 << selector) != 0 {
                        word |= 1_u32 << position;
                    }
                }
                words.insert(word);
            }
        }
        assert_eq!(words.len(), STRUCTURED_WORDS);
        assert_eq!((1_u64 << 32) - words.len() as u64, 4_294_702_079);

        let backend = Backend;
        let mut module = module();
        for word in words {
            let bytes = word.to_be_bytes();
            let (mut instruction, consumed) =
                some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, 4);
            assert_ne!(must(module.resolve(instruction.mnemonic)), "insn");
            instruction.encoding = None;
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
    }

    #[test]
    fn fixed_and_raw_forms_round_trip() {
        let backend = Backend;
        let mut module = module();
        let nop = must(module.intern("nop"));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, nop))),
            [0x08, 0x00, 0x02, 0x40]
        );

        let (decoded, len) = some(must(
            backend.decode_instruction(&mut module, &[0x08, 0x00, 0x02, 0x40, 0xff]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "nop");
        assert_eq!(
            must(backend.encode_instruction(&module, &decoded)),
            [0x08, 0x00, 0x02, 0x40]
        );

        let sync = must(module.intern("sync"));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, sync))),
            [0x00, 0x00, 0x04, 0x00]
        );
        let (decoded, _) = some(must(backend.decode_instruction(&mut module, &[0, 0, 4, 0])));
        assert_eq!(must(module.resolve(decoded.mnemonic)), "sync");

        let raw_bytes = [0xff, 0xff, 0xff, 0xff];
        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &raw_bytes)));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        assert!(!some(decoded.encoding.as_ref()).canonical);
        assert_eq!(
            must(backend.encode_instruction(&module, &decoded)),
            raw_bytes
        );

        let mut raw = Instruction::new(0, must(module.intern(".word")));
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0x1234_5678)));
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn little_endian_target_uses_little_endian_words() {
        let backend = Backend;
        let mut module = little_module();
        let nop = must(module.intern("nop"));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, nop))),
            [0x40, 0x02, 0x00, 0x08]
        );
        let (decoded, len) = some(must(
            backend.decode_instruction(&mut module, &[0x40, 0x02, 0x00, 0x08]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "nop");
        assert_eq!(word_bytes(&module, NOP_WORD), [0x40, 0x02, 0x00, 0x08]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style test keeps PA-RISC register/control forms visible"
    )]
    fn register_and_control_forms_encode_and_decode() {
        let backend = Backend;
        let mut module = module();

        for (mnemonic, operands, expected) in [
            (
                "copy",
                vec![reg(&mut module, "r4"), reg(&mut module, "sp")],
                0x0804_025e,
            ),
            (
                "or",
                vec![
                    reg(&mut module, "r1"),
                    reg(&mut module, "rp"),
                    reg(&mut module, "r3"),
                ],
                0x0841_0243,
            ),
            (
                "xor",
                vec![
                    reg(&mut module, "r5"),
                    reg(&mut module, "r6"),
                    reg(&mut module, "r7"),
                ],
                0x08c5_0287,
            ),
            (
                "and",
                vec![
                    reg(&mut module, "flags"),
                    reg(&mut module, "r8"),
                    reg(&mut module, "r9"),
                ],
                0x0900_0209,
            ),
            (
                "add",
                vec![
                    reg(&mut module, "r10"),
                    reg(&mut module, "r11"),
                    reg(&mut module, "r12"),
                ],
                0x096a_060c,
            ),
            (
                "sub",
                vec![
                    reg(&mut module, "ret0"),
                    reg(&mut module, "ret1"),
                    reg(&mut module, "r31"),
                ],
                0x0bbc_041f,
            ),
            (
                "ldbx",
                vec![
                    reg(&mut module, "r13"),
                    reg(&mut module, "r14"),
                    reg(&mut module, "r15"),
                ],
                0x0dcd_000f,
            ),
            (
                "ldhx",
                vec![
                    reg(&mut module, "r16"),
                    reg(&mut module, "r17"),
                    reg(&mut module, "r18"),
                ],
                0x0e30_0052,
            ),
            (
                "ldwx",
                vec![
                    reg(&mut module, "r19"),
                    reg(&mut module, "r20"),
                    reg(&mut module, "r21"),
                ],
                0x0e93_0095,
            ),
        ] {
            let expected: u32 = expected;
            let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
            instruction.operands = operands;
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, expected.to_be_bytes());
            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(len, 4);
            assert_eq!(must(module.resolve(decoded.mnemonic)), mnemonic);
        }

        let mut move_to_control = Instruction::new(0, must(module.intern("mtctl")));
        move_to_control.operands = vec![reg(&mut module, "r4"), control(&mut module, "sar")];
        assert_eq!(
            must(backend.encode_instruction(&module, &move_to_control)),
            [0x01, 0x64, 0x18, 0x40]
        );
        let (decoded, len) = some(must(
            backend.decode_instruction(&mut module, &[0x01, 0x64, 0x18, 0x40]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "mtctl");
        assert_eq!(decoded.operands.len(), 2);

        let mut move_from_control = Instruction::new(0, must(module.intern("mfctl")));
        move_from_control.operands = vec![control(&mut module, "ccr"), reg(&mut module, "r5")];
        assert_eq!(
            must(backend.encode_instruction(&module, &move_from_control)),
            [0x01, 0x40, 0x08, 0xa5]
        );
        let (decoded, len) = some(must(
            backend.decode_instruction(&mut module, &[0x01, 0x40, 0x08, 0xa5]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "mfctl");
        assert_eq!(decoded.operands.len(), 2);

        let mut ldsid = Instruction::new(0, must(module.intern("ldsid")));
        ldsid.operands = vec![indexed(&mut module, "dp"), reg(&mut module, "ret0")];
        let encoded = must(backend.encode_instruction(&module, &ldsid));
        assert_eq!(encoded, [0x03, 0x60, 0x10, 0xbc]);
        let (decoded, _) = some(must(backend.decode_instruction(&mut module, &encoded)));
        assert_eq!(must(module.resolve(decoded.mnemonic)), "ldsid");
    }

    #[test]
    fn malformed_inputs_report_errors() {
        let backend = Backend;
        let mut module = module();
        let nop = must(module.intern("nop"));
        let mut bad_fixed = Instruction::new(0, nop);
        bad_fixed
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &bad_fixed).is_err());

        let unknown = Instruction::new(0, must(module.intern("bad")));
        assert!(backend.encode_instruction(&module, &unknown).is_err());
        assert!(must(backend.decode_instruction(&mut module, &[0x08, 0x00, 0x02])).is_none());

        let mut preserved = Instruction::new(0, nop);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![1, 2, 3],
            canonical: false,
        });
        assert!(backend.encode_instruction(&module, &preserved).is_err());

        let mut raw = Instruction::new(0, must(module.intern("insn")));
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands.push(Operand::Immediate(Expr::Integer(-1)));
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands.clear();
        raw.operands.push(Operand::Opaque(must(module.intern("x"))));
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands.clear();
        raw.operands.push(Operand::Expression(Expr::unary(
            UnaryOp::Neg,
            Expr::Integer(1),
        )));
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let mut symbolic = Instruction::new(0, must(module.intern(".inst")));
        symbolic
            .operands
            .push(Operand::Expression(Expr::Symbol(must(
                module.intern("123"),
            ))));
        assert_eq!(
            must(backend.encode_instruction(&module, &symbolic)),
            [0, 0, 0, 123]
        );
        symbolic.operands.clear();
        symbolic
            .operands
            .push(Operand::Expression(Expr::Symbol(must(
                module.intern("abc"),
            ))));
        assert!(backend.encode_instruction(&module, &symbolic).is_err());

        let mut copy = Instruction::new(0, must(module.intern("copy")));
        copy.operands = vec![reg(&mut module, "r32"), reg(&mut module, "r1")];
        assert!(backend.encode_instruction(&module, &copy).is_err());
        copy.operands = vec![Operand::Immediate(Expr::Integer(1)), reg(&mut module, "r1")];
        assert!(backend.encode_instruction(&module, &copy).is_err());

        let mut mtctl = Instruction::new(0, must(module.intern("mtctl")));
        mtctl.operands = vec![reg(&mut module, "r1"), control(&mut module, "cr32")];
        assert!(backend.encode_instruction(&module, &mtctl).is_err());

        let mut ldsid = Instruction::new(0, must(module.intern("ldsid")));
        ldsid.operands = vec![reg(&mut module, "r1"), reg(&mut module, "r2")];
        assert!(backend.encode_instruction(&module, &ldsid).is_err());
        ldsid.operands = vec![indexed(&mut module, "bad"), reg(&mut module, "r2")];
        assert!(backend.encode_instruction(&module, &ldsid).is_err());
        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: must(module.intern("r1")),
            class: Some(must(module.intern("gpr"))),
            index: None,
        });
        memory.index = memory.base;
        ldsid.operands = vec![Operand::Memory(memory), reg(&mut module, "r2")];
        assert!(backend.encode_instruction(&module, &ldsid).is_err());
        ldsid.operands = vec![
            Operand::Memory(MemoryOperand::new()),
            reg(&mut module, "r2"),
        ];
        assert!(backend.encode_instruction(&module, &ldsid).is_err());
    }

    #[test]
    fn helper_edges_are_covered() {
        let def = Def::new("unit", NOP_WORD, u32::MAX, Form::Fixed).feature("unit");
        assert_eq!(def.mnemonic, "unit");
        assert_eq!(def.mask, u32::MAX);
        assert_eq!(def.feature, "unit");

        assert_eq!(must(gpr_name_index("rp")), 2);
        assert_eq!(must(gpr_name_index("dp")), 27);
        assert_eq!(must(gpr_name_index("ret0")), 28);
        assert_eq!(must(gpr_name_index("ret1")), 29);
        assert_eq!(must(gpr_name_index("sp")), 30);
        assert_eq!(must(gpr_name_index("r31")), 31);
        assert!(gpr_name_index("x1").is_err());
        assert!(gpr_name_index("r255").is_err());
        assert!(super::parsed_register_number("bad", "register").is_err());
        assert_eq!(must(control_name_index("sar")), 11);
        assert_eq!(must(control_name_index("c31")), 31);
        assert_eq!(must(control_name_index("cr1")), 1);
        for (name, index) in [
            ("rctr", 0),
            ("pidr1", 8),
            ("pidr2", 9),
            ("ccr", 10),
            ("sar", 11),
            ("iva", 14),
            ("eiem", 15),
            ("itmr", 16),
            ("pcsq", 17),
            ("pcoq", 18),
            ("iir", 19),
            ("isr", 20),
            ("ior", 21),
            ("ipsw", 22),
            ("eirr", 23),
        ] {
            assert_eq!(must(control_name_index(name)), index);
            assert_eq!(control_register_name(index), name);
        }
        assert_eq!(must(register_name_index("%rp", RegisterClass::Gpr)), 2);
        assert_eq!(register_class_name(RegisterClass::Gpr), "gpr");
        assert_eq!(register_class_name(RegisterClass::Control), "control");
        assert_eq!(register_name(RegisterClass::Gpr, 7), "r7");
        assert_eq!(register_name(RegisterClass::Control, 11), "sar");
        assert_eq!(control_register_name(24), "cr24");

        let mut word = 0_u32;
        set_hp5(&mut word, 15, 17);
        assert_eq!(hp5(word, 15), 17);

        let def = some(GPR3_DEFS.first());
        assert_eq!(def.mnemonic, "and");
        assert!(matches!(def.form, Form::Gpr3));
        assert!(matches!(
            some(CONTROL_DEFS.first()).form,
            Form::ControlMove(ControlKind::ToControl)
        ));
        assert_eq!(some(FIXED_DEFS.first()).match_bits, NOP_WORD);
        assert_eq!(some(FIXED_DEFS.get(1)).match_bits, SYNC_WORD);

        let mut module = module();
        assert_eq!(word_bytes(&module, 0x0102_0304), [1, 2, 3, 4]);
        assert!(encode_word(&module, "unknown", &[]).is_err());
        assert!(memory_base(&module, &Operand::Memory(MemoryOperand::new())).is_err());
        assert!(expr_value(&module, &Expr::unary(UnaryOp::Neg, Expr::Integer(1))).is_err());

        let indexed = Operand::Register(Register {
            name: must(module.intern("r7")),
            class: Some(must(module.intern("gpr"))),
            index: Some(7),
        });
        assert_eq!(
            must(register_index(&module, &indexed, RegisterClass::Gpr)),
            7
        );
        let out_of_range = Operand::Register(Register {
            name: must(module.intern("r6")),
            class: Some(must(module.intern("gpr"))),
            index: Some(32),
        });
        assert!(register_index(&module, &out_of_range, RegisterClass::Gpr).is_err());
        let inconsistent = Operand::Register(Register {
            name: must(module.intern("r6")),
            class: Some(must(module.intern("gpr"))),
            index: Some(7),
        });
        assert!(register_index(&module, &inconsistent, RegisterClass::Gpr).is_err());
        let wrong_class = Operand::Register(Register {
            name: must(module.intern("r6")),
            class: Some(must(module.intern("control"))),
            index: Some(6),
        });
        assert!(register_index(&module, &wrong_class, RegisterClass::Gpr).is_err());
        let too_large = Operand::Register(Register {
            name: must(module.intern("r6")),
            class: Some(must(module.intern("gpr"))),
            index: Some(300),
        });
        assert!(register_index(&module, &too_large, RegisterClass::Gpr).is_err());
    }

    fn mem_disp(module: &mut AsmModule, base: &str, disp: Option<i128>) -> Operand {
        let mut mem = MemoryOperand::new();
        mem.base = Some(Register {
            name: must(module.intern(base)),
            class: Some(must(module.intern("gpr"))),
            index: None,
        });
        mem.displacement = disp.map(Expr::Integer);
        Operand::Memory(mem)
    }

    fn space(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern("space"))),
            index: None,
        })
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn round_trip_ext(module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> Vec<u8> {
        let mut insn = Instruction::new(0, must(module.intern(mnem)));
        insn.operands = ops;
        let encoded = must(backend().encode_instruction(module, &insn));
        let (mut decoded, len) = some(must(backend().decode_instruction(module, &encoded)));
        assert_eq!(len, 4, "{mnem}");
        decoded.encoding = None;
        assert_eq!(
            must(backend().encode_instruction(module, &decoded)),
            encoded,
            "{mnem}"
        );
        encoded
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive PA-RISC 1.1/2.0 extended round-trip fixture"
    )]
    fn extended_parisc_instructions_round_trip() {
        let mut m = module();
        let r1 = reg(&mut m, "%r1");
        let r2 = reg(&mut m, "%r2");
        let arg0 = reg(&mut m, "%arg0");
        let arg1 = reg(&mut m, "%arg1");
        let arg2 = reg(&mut m, "%arg2");
        let arg3 = reg(&mut m, "%arg3");
        let sp = reg(&mut m, "%sp");
        let rp = reg(&mut m, "%rp");
        let sr2 = space(&mut m, "%sr2");

        round_trip_ext(&mut m, "ldi", vec![imm(-16), arg0.clone()]);
        round_trip_ext(&mut m, "ldil", vec![imm(0x12000), r1.clone()]);
        round_trip_ext(&mut m, "ldil", vec![imm(3), r1.clone()]);
        round_trip_ext(&mut m, "addil", vec![imm(0x4000), r2.clone()]);
        for mnem in ["ldo", "ldb", "ldh", "ldw", "ldwm"] {
            let mem = mem_disp(&mut m, "%sp", Some(-16));
            round_trip_ext(&mut m, mnem, vec![mem, arg1.clone()]);
        }
        let zero_mem = mem_disp(&mut m, "%sp", None);
        round_trip_ext(&mut m, "ldo", vec![zero_mem, arg2]);
        for mnem in ["stb", "sth", "stw", "stwm"] {
            let mem = mem_disp(&mut m, "%sp", Some(32));
            round_trip_ext(&mut m, mnem, vec![arg3.clone(), mem]);
        }
        for mnem in [
            "addl", "sh1add", "sh2add", "sh3add", "sh1addl", "sh2addl", "sh3addl",
        ] {
            round_trip_ext(&mut m, mnem, vec![r1.clone(), r2.clone(), arg0.clone()]);
        }
        round_trip_ext(
            &mut m,
            "shladd",
            vec![r1.clone(), imm(2), r2.clone(), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "shladd,l",
            vec![r1.clone(), imm(3), r2.clone(), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "zdep",
            vec![r1.clone(), imm(27), imm(4), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "depwz",
            vec![r1.clone(), imm(27), imm(4), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "dep",
            vec![r1.clone(), imm(15), imm(8), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "extru",
            vec![r1.clone(), imm(31), imm(8), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "extrs",
            vec![r1.clone(), imm(31), imm(8), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "extrw,u",
            vec![r1.clone(), imm(31), imm(8), arg0.clone()],
        );
        round_trip_ext(
            &mut m,
            "extrw,s",
            vec![r1.clone(), imm(31), imm(8), arg0.clone()],
        );
        round_trip_ext(&mut m, "extrw", vec![r1.clone(), imm(31), imm(8), arg0]);

        for cond in [
            "never", "=", "<", "<=", "<<", "<<=", "sv", "od", "tr", "<>", ">=", ">", ">>=", ">>",
            "nsv", "ev",
        ] {
            let mnem_t = alloc::format!("combt,{cond}");
            let mnem_f = alloc::format!("combf,{cond},n");
            round_trip_ext(&mut m, &mnem_t, vec![r1.clone(), r2.clone(), imm(-16)]);
            round_trip_ext(&mut m, &mnem_f, vec![r1.clone(), r2.clone(), imm(24)]);
        }
        round_trip_ext(&mut m, "comib,=", vec![imm(-5), r1.clone(), imm(-24)]);
        round_trip_ext(&mut m, "comibt,<>,n", vec![imm(5), r1.clone(), imm(12)]);
        round_trip_ext(&mut m, "comibf,=,n", vec![imm(0), r1.clone(), imm(-20)]);
        round_trip_ext(&mut m, "b", vec![imm(-12)]);
        round_trip_ext(&mut m, "b", vec![imm(32), rp.clone()]);
        round_trip_ext(&mut m, "b,n", vec![imm(16)]);
        round_trip_ext(&mut m, "bl", vec![imm(32), rp.clone()]);
        round_trip_ext(&mut m, "bl,n", vec![imm(-32), rp.clone()]);
        round_trip_ext(&mut m, "bv", vec![r1, rp]);
        let rp_mem = mem_disp(&mut m, "%rp", None);
        round_trip_ext(&mut m, "bv,n", vec![rp_mem]);
        let mut idx_bv = MemoryOperand::new();
        idx_bv.base = Some(Register {
            name: must(m.intern("%rp")),
            class: Some(must(m.intern("gpr"))),
            index: None,
        });
        idx_bv.index = Some(Register {
            name: must(m.intern("%r1")),
            class: Some(must(m.intern("gpr"))),
            index: None,
        });
        round_trip_ext(&mut m, "bv", vec![Operand::Memory(idx_bv)]);
        round_trip_ext(&mut m, "ble", vec![imm(0x100), sr2, sp.clone()]);
        round_trip_ext(&mut m, "ble,n", vec![imm(0x100), imm(2), sp]);
        round_trip_ext(&mut m, "break", vec![imm(4), imm(8)]);
    }

    #[test]
    fn extended_parisc_errors_and_raw_fallbacks_are_covered() {
        let mut m = module();
        let r1 = reg(&mut m, "%r1");
        let r2 = reg(&mut m, "%r2");
        let sr_bad = space(&mut m, "%bad");
        let sr_num_bad = space(&mut m, "%srx");
        let sr_oob = space(&mut m, "%sr8");

        assert!(encode_word(&m, "ldi", &[]).is_err());
        assert!(encode_word(&m, "ldi,n", &[imm(0), r1.clone()]).is_err());
        assert!(encode_word(&m, "ldil", &[imm(-4), r1.clone()]).is_err());
        assert!(encode_word(&m, "ldil", &[imm(-2048), r1.clone()]).is_err());
        assert!(encode_word(&m, "addl,n", &[r1.clone(), r2.clone(), r1.clone()]).is_err());
        assert!(encode_word(&m, "zdep,n", &[r1.clone(), imm(27), imm(4), r2.clone()]).is_err());
        assert!(encode_word(&m, "break,n", &[imm(0), imm(0)]).is_err());
        assert!(
            encode_word(
                &m,
                "shladd,bad",
                &[r1.clone(), imm(1), r2.clone(), r1.clone()]
            )
            .is_err()
        );
        assert!(encode_word(&m, "extrw,bad", &[r1.clone(), imm(0), imm(1), r2.clone()]).is_err());
        assert!(encode_word(&m, "combt,bad", &[r1.clone(), r2.clone(), imm(0)]).is_err());
        assert!(encode_word(&m, "bl,bad", &[imm(0), r1.clone()]).is_err());
        assert!(encode_word(&m, "bv", core::slice::from_ref(&r1)).is_err());
        assert!(encode_word(&m, "bv", &[Operand::Memory(MemoryOperand::new())]).is_err());
        assert!(encode_word(&m, "ble", &[imm(0), sr_bad, r1.clone()]).is_err());
        assert!(encode_word(&m, "ble", &[imm(0), sr_num_bad, r1.clone()]).is_err());
        assert!(encode_word(&m, "ble", &[imm(0), sr_oob, r1.clone()]).is_err());
        let r1_mem = mem_disp(&mut m, "%r1", None);
        assert!(encode_word(&m, "ble", &[imm(0), r1_mem, r1.clone()]).is_err());
        assert!(encode_word(&m, "ldw", &[r1.clone(), r2.clone()]).is_err());
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(Register {
            name: must(m.intern("r1")),
            class: None,
            index: None,
        });
        idx_mem.index = Some(Register {
            name: must(m.intern("r2")),
            class: None,
            index: None,
        });
        assert!(encode_word(&m, "ldw", &[Operand::Memory(idx_mem), r1.clone()]).is_err());
        let mut scaled_ldw = MemoryOperand::new();
        scaled_ldw.base = Some(Register {
            name: must(m.intern("r1")),
            class: None,
            index: None,
        });
        scaled_ldw.scale = 2;
        assert!(encode_word(&m, "ldw", &[Operand::Memory(scaled_ldw), r1.clone()]).is_err());
        assert!(
            encode_word(
                &m,
                "ldw",
                &[Operand::Memory(MemoryOperand::new()), r1.clone()]
            )
            .is_err()
        );
        let oob_mem = mem_disp(&mut m, "r1", Some(16384));
        assert!(encode_word(&m, "ldw", &[oob_mem, r1.clone()]).is_err());
        assert!(encode_word(&m, "ldi", &[r1.clone(), r2.clone()]).is_err());
        assert!(encode_word(&m, "ldi", &[imm(16384), r1.clone()]).is_err());
        assert!(encode_word(&m, "shladd", &[r1.clone(), imm(4), r2, r1.clone()]).is_err());
        assert!(encode_word(&m, "break", &[imm(0), imm(9000)]).is_err());
        assert!(encode_word(&m, "bl", &[imm(3), r1.clone()]).is_err());
        assert!(encode_word(&m, "bl", &[imm(1 << 20), r1]).is_err());

        for word in [
            0x0000_0020_u32,
            0x0800_0000,
            0x4800_4000,
            0x6800_4000,
            0xd000_0000,
            0xd400_0000,
            0xe800_2000,
            0xe800_c004,
            0xfc00_0000,
        ] {
            let raw = word.to_be_bytes();
            let (decoded, len) = some(must(backend().decode_instruction(&mut m, &raw)));
            assert_eq!(len, 4);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn", "{word:#010x}");
        }
    }

    #[test]
    fn memory_base_and_classless_register_edges_are_covered() {
        let mut module = module();
        let mut displaced_mem = MemoryOperand::new();
        displaced_mem.displacement = Some(Expr::Integer(4));
        assert!(memory_base(&module, &Operand::Memory(displaced_mem)).is_err());
        let mut scaled_mem = MemoryOperand::new();
        scaled_mem.scale = 2;
        assert!(memory_base(&module, &Operand::Memory(scaled_mem)).is_err());

        let classless = Operand::Register(Register {
            name: must(module.intern("r7")),
            class: None,
            index: None,
        });
        assert_eq!(
            must(register_index(&module, &classless, RegisterClass::Gpr)),
            7
        );
    }
}

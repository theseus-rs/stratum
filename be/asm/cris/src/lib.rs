#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind as StaticOperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};

const RAW_MNEMONICS: &[&str] = &["insn", ".insn", ".short", ".word", ".inst"];
const RAW_FORMS: usize = 1;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Thirty-six reviewed CRIS v32 selector families plus one raw halfword form.
pub const INSTRUCTION_FORMS: usize = SELECTORS.len() + RAW_FORMS;

/// Digest of the exact 36-row neutral selector manifest.
pub const MANIFEST_SHA256: &str =
    "dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c";

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Axis Communications AB ETRAX FS Designer's Reference, CRIS v32 CPU tables",
        license: "Public vendor specification; neutral facts only",
        baseline: "21 August 2007; PDF SHA-256 6bb9cb0d1c67c66f83129b2e33fc199f83074de435e3cc98c75ff5af91e3e88e; 36 declared selector families; manifest SHA-256 dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c",
    },
    TableProvenance {
        source: "Stratum first-party CRIS v32 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Generated exclusively from be/asm/cris/spec/cris-v32-scope.tsv; typed quick-immediate and register codecs; exhaustive 65,536-first-word proof; exact raw fallback",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "branch", "flags", "raw"];

const FEATURES: &[&str] = &[
    "cris-v32-fixed16",
    "quick-immediate",
    "register-variable-size",
    "condition-flags",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x05b0,
        mnemonic: "nop",
        operands: &[],
        little: &[0xb0, 0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x5603,
        mnemonic: "add.b",
        operands: &[StaticOperandKind::Register, StaticOperandKind::Register],
        little: &[0x03, 0x56],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xe930,
        mnemonic: "break",
        operands: &[StaticOperandKind::Immediate],
        little: &[0x30, 0xe9],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Axis CRIS.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Cris,
    aliases: &["cris", "cris-unknown-elf", "crisv32", "etrax-fs"],
    modes: &["v32"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Axis CRIS assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Cris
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
        if RAW_MNEMONICS
            .iter()
            .any(|raw| mnemonic.eq_ignore_ascii_case(raw))
        {
            return encode_raw(&instruction.operands);
        }
        let word = encode_word(module, mnemonic, &instruction.operands)?;
        Ok(word.to_le_bytes().to_vec())
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        let Some(raw) = bytes.get(..2) else {
            return Ok(None);
        };
        let raw: [u8; 2] = raw
            .try_into()
            .ok()
            .ok_or(Error::Malformed("cris instruction width"))?;
        let word = u16::from_le_bytes(raw);
        let instruction = match classify(word) {
            Some(kind) => decode_structured(module, word, raw, kind)?,
            None => decode_raw(module, word, raw)?,
        };
        Ok(Some((instruction, 2)))
    }
}

/// Constructs a new Axis CRIS [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SizeRule {
    None,
    Z,
    M,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Size {
    Byte,
    Word,
    Dword,
}

impl Size {
    const fn code(self) -> u16 {
        match self {
            Self::Byte => 0,
            Self::Word => 1,
            Self::Dword => 2,
        }
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Byte => "b",
            Self::Word => "w",
            Self::Dword => "d",
        }
    }

    const fn from_code(code: u16) -> Option<Self> {
        match code {
            0 => Some(Self::Byte),
            1 => Some(Self::Word),
            2 => Some(Self::Dword),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorKind {
    Bcc,
    Addoq,
    Break,
    Addq,
    Moveq,
    Subq,
    Cmpq,
    Andq,
    Orq,
    Btstq,
    Asrq,
    Lslq,
    Lsrq,
    Addu,
    Adds,
    Movu,
    Movs,
    Subu,
    Subs,
    Lsl,
    Addi,
    Mulu,
    Muls,
    AddiAcr,
    Neg,
    Bound,
    Add,
    Move,
    Sub,
    Cmp,
    And,
    Or,
    Asr,
    Lsr,
    Setf,
    Clearf,
}

#[derive(Debug, Clone, Copy)]
struct SelectorSpec {
    kind: SelectorKind,
    source_row: &'static str,
    mnemonic: &'static str,
    mask: u16,
    value: u16,
    size_rule: SizeRule,
}

const fn selector(
    kind: SelectorKind,
    source_row: &'static str,
    mnemonic: &'static str,
    mask: u16,
    value: u16,
    size_rule: SizeRule,
) -> SelectorSpec {
    SelectorSpec {
        kind,
        source_row,
        mnemonic,
        mask,
        value,
        size_rule,
    }
}

const SELECTORS: &[SelectorSpec] = &[
    selector(
        SelectorKind::Bcc,
        "BCC",
        "bcc",
        0x0f00,
        0x0000,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Addoq,
        "ADDOQ",
        "addoq",
        0x0f00,
        0x0100,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Break,
        "BREAK",
        "break",
        0xfff0,
        0xe930,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Addq,
        "ADDQ",
        "addq",
        0x0fc0,
        0x0200,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Moveq,
        "MOVEQ",
        "moveq",
        0x0fc0,
        0x0240,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Subq,
        "SUBQ",
        "subq",
        0x0fc0,
        0x0280,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Cmpq,
        "CMPQ",
        "cmpq",
        0x0fc0,
        0x02c0,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Andq,
        "ANDQ",
        "andq",
        0x0fc0,
        0x0300,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Orq,
        "ORQ",
        "orq",
        0x0fc0,
        0x0340,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Btstq,
        "BTSTQ",
        "btstq",
        0x0fe0,
        0x0380,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Asrq,
        "ASRQ",
        "asrq",
        0x0fe0,
        0x03a0,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Lslq,
        "LSLQ",
        "lslq",
        0x0fe0,
        0x03c0,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Lsrq,
        "LSRQ",
        "lsrq",
        0x0fe0,
        0x03e0,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Addu,
        "ADDU",
        "addu",
        0x0fe0,
        0x0400,
        SizeRule::Z,
    ),
    selector(
        SelectorKind::Adds,
        "ADDS",
        "adds",
        0x0fe0,
        0x0420,
        SizeRule::Z,
    ),
    selector(
        SelectorKind::Movu,
        "MOVU",
        "movu",
        0x0fe0,
        0x0440,
        SizeRule::Z,
    ),
    selector(
        SelectorKind::Movs,
        "MOVS",
        "movs",
        0x0fe0,
        0x0460,
        SizeRule::Z,
    ),
    selector(
        SelectorKind::Subu,
        "SUBU",
        "subu",
        0x0fe0,
        0x0480,
        SizeRule::Z,
    ),
    selector(
        SelectorKind::Subs,
        "SUBS",
        "subs",
        0x0fe0,
        0x04a0,
        SizeRule::Z,
    ),
    selector(SelectorKind::Lsl, "LSL", "lsl", 0x0fc0, 0x04c0, SizeRule::M),
    selector(
        SelectorKind::Addi,
        "ADDI",
        "addi",
        0x0fc0,
        0x0500,
        SizeRule::M,
    ),
    selector(
        SelectorKind::Mulu,
        "MULU",
        "mulu",
        0x0fc0,
        0x0900,
        SizeRule::M,
    ),
    selector(
        SelectorKind::Muls,
        "MULS",
        "muls",
        0x0fc0,
        0x0d00,
        SizeRule::M,
    ),
    selector(
        SelectorKind::AddiAcr,
        "ADDI_ACR",
        "addi",
        0x0fc0,
        0x0540,
        SizeRule::M,
    ),
    selector(SelectorKind::Neg, "NEG", "neg", 0x0fc0, 0x0580, SizeRule::M),
    selector(
        SelectorKind::Bound,
        "BOUND",
        "bound",
        0x0fc0,
        0x05c0,
        SizeRule::M,
    ),
    selector(SelectorKind::Add, "ADD", "add", 0x0fc0, 0x0600, SizeRule::M),
    selector(
        SelectorKind::Move,
        "MOVE",
        "move",
        0x0fc0,
        0x0640,
        SizeRule::M,
    ),
    selector(SelectorKind::Sub, "SUB", "sub", 0x0fc0, 0x0680, SizeRule::M),
    selector(SelectorKind::Cmp, "CMP", "cmp", 0x0fc0, 0x06c0, SizeRule::M),
    selector(SelectorKind::And, "AND", "and", 0x0fc0, 0x0700, SizeRule::M),
    selector(SelectorKind::Or, "OR", "or", 0x0fc0, 0x0740, SizeRule::M),
    selector(SelectorKind::Asr, "ASR", "asr", 0x0fc0, 0x0780, SizeRule::M),
    selector(SelectorKind::Lsr, "LSR", "lsr", 0x0fc0, 0x07c0, SizeRule::M),
    selector(
        SelectorKind::Setf,
        "SETF",
        "setf",
        0x0ff0,
        0x05b0,
        SizeRule::None,
    ),
    selector(
        SelectorKind::Clearf,
        "CLEARF",
        "clearf",
        0x0ff0,
        0x05f0,
        SizeRule::None,
    ),
];

fn selector_is_legal(spec: &SelectorSpec, word: u16) -> bool {
    spec.size_rule != SizeRule::M || size_code(word) != 3
}

fn classify(word: u16) -> Option<SelectorKind> {
    SELECTORS
        .iter()
        .find(|spec| {
            debug_assert_ne!(spec.source_row, "");
            word & spec.mask == spec.value && selector_is_legal(spec, word)
        })
        .map(|spec| spec.kind)
}

fn spec_for_kind(kind: SelectorKind) -> Result<&'static SelectorSpec> {
    SELECTORS
        .iter()
        .find(|spec| spec.kind == kind)
        .ok_or(Error::Malformed("cris internal selector kind"))
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u16> {
    let mnemonic = mnemonic.to_ascii_lowercase();
    if mnemonic == "nop" {
        exact_operands::<0>(operands)?;
        return Ok(0x05b0);
    }
    if let Some(condition) = condition_code(&mnemonic) {
        return encode_branch(operands, condition);
    }
    match mnemonic.as_str() {
        "addoq" => return encode_addoq(module, operands),
        "break" => return encode_break(operands),
        "setf" => return encode_flags(operands, SelectorKind::Setf),
        "clearf" => return encode_flags(operands, SelectorKind::Clearf),
        _ => {}
    }
    if let Some(kind) = quick_kind(&mnemonic) {
        return encode_quick(module, operands, kind);
    }
    let Some((base, size)) = split_sized(&mnemonic) else {
        return Err(Error::Unsupported("cris instruction"));
    };
    encode_register_form(module, base, size, operands)
}

fn encode_branch(operands: &[Operand], condition: u16) -> Result<u16> {
    let [target] = exact_operands::<1>(operands)?;
    let displacement = immediate_value(target, "cris branch displacement")?;
    if !(-256..=254).contains(&displacement) || displacement & 1 != 0 {
        return Err(Error::ValueOutOfRange("cris branch displacement"));
    }
    let encoded = displacement & 0x1ff;
    let field = (encoded & 0xfe) | ((encoded >> 8) & 1);
    let field = u16::try_from(field)
        .ok()
        .ok_or(Error::ValueOutOfRange("cris branch"))?;
    Ok((condition << 12) | field)
}

fn encode_addoq(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    let [offset, source, acr] = exact_operands::<3>(operands)?;
    require_acr(module, acr)?;
    let offset = signed_field(offset, 8, "cris addoq offset")?;
    let source = gpr_operand(module, source)?;
    Ok((u16::from(source) << 12) | 0x0100 | offset)
}

fn encode_break(operands: &[Operand]) -> Result<u16> {
    let [number] = exact_operands::<1>(operands)?;
    Ok(0xe930 | unsigned_field(number, 4, "cris break vector")?)
}

fn encode_flags(operands: &[Operand], kind: SelectorKind) -> Result<u16> {
    let [flags] = exact_operands::<1>(operands)?;
    let flags = unsigned_field(flags, 8, "cris flag mask")?;
    let base = spec_for_kind(kind)?.value;
    Ok(base | ((flags & 0xf0) << 8) | (flags & 0x0f))
}

fn encode_quick(module: &AsmModule, operands: &[Operand], kind: SelectorKind) -> Result<u16> {
    let [immediate, destination] = exact_operands::<2>(operands)?;
    let destination = gpr_operand(module, destination)?;
    let bits = match kind {
        SelectorKind::Addq | SelectorKind::Subq => {
            unsigned_field(immediate, 6, "cris unsigned quick immediate")?
        }
        SelectorKind::Moveq | SelectorKind::Cmpq | SelectorKind::Andq | SelectorKind::Orq => {
            signed_field(immediate, 6, "cris signed quick immediate")?
        }
        SelectorKind::Btstq | SelectorKind::Asrq | SelectorKind::Lslq | SelectorKind::Lsrq => {
            unsigned_field(immediate, 5, "cris quick bit or shift count")?
        }
        _ => return Err(Error::Malformed("cris internal quick selector")),
    };
    Ok((u16::from(destination) << 12) | spec_for_kind(kind)?.value | bits)
}

fn encode_register_form(
    module: &AsmModule,
    mnemonic: &str,
    size: Size,
    operands: &[Operand],
) -> Result<u16> {
    let kind = if mnemonic == "addi" && operands.len() == 3 {
        SelectorKind::AddiAcr
    } else {
        register_kind(mnemonic).ok_or(Error::Unsupported("cris register instruction"))?
    };
    let spec = spec_for_kind(kind)?;
    if !size_allowed(spec.size_rule, size) {
        return Err(Error::Unsupported("cris instruction size"));
    }
    let (source, destination) = if kind == SelectorKind::AddiAcr {
        let [source, destination, acr] = exact_operands::<3>(operands)?;
        require_acr(module, acr)?;
        (source, destination)
    } else {
        let [source, destination] = exact_operands::<2>(operands)?;
        (source, destination)
    };
    let source = gpr_operand(module, source)?;
    let destination = gpr_operand(module, destination)?;
    let (high, low) = if matches!(kind, SelectorKind::Addi | SelectorKind::AddiAcr) {
        (source, destination)
    } else {
        (destination, source)
    };
    Ok((u16::from(high) << 12) | spec.value | (size.code() << 4) | u16::from(low))
}

fn decode_structured(
    module: &mut AsmModule,
    word: u16,
    raw: [u8; 2],
    kind: SelectorKind,
) -> Result<Instruction> {
    match kind {
        SelectorKind::Bcc => decode_branch(module, word, raw),
        SelectorKind::Addoq => decode_addoq(module, word, raw),
        SelectorKind::Break => decoded_immediate(module, "break", word & 0xf, raw),
        SelectorKind::Addq
        | SelectorKind::Moveq
        | SelectorKind::Subq
        | SelectorKind::Cmpq
        | SelectorKind::Andq
        | SelectorKind::Orq
        | SelectorKind::Btstq
        | SelectorKind::Asrq
        | SelectorKind::Lslq
        | SelectorKind::Lsrq => decode_quick(module, word, raw, kind),
        SelectorKind::Setf | SelectorKind::Clearf => decode_flags(module, word, raw, kind),
        _ => decode_register_form(module, word, raw, kind),
    }
}

fn decode_branch(module: &mut AsmModule, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    let condition = ((word >> 12) & 0xf) as usize;
    let mnemonic = CONDITION_MNEMONICS
        .get(condition)
        .copied()
        .ok_or(Error::Malformed("cris condition code"))?;
    let encoded = word & 0xff;
    let displacement = sign_extend((encoded & 0xfe) | ((encoded & 1) << 8), 9);
    decoded_with_operands(
        module,
        mnemonic,
        vec![Operand::Immediate(Expr::Integer(displacement))],
        raw,
    )
}

fn decode_addoq(module: &mut AsmModule, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    let offset = sign_extend(word & 0xff, 8);
    let source = decoded_gpr(module, high_register(word))?;
    let acr = decoded_acr(module)?;
    decoded_with_operands(
        module,
        "addoq",
        vec![Operand::Immediate(Expr::Integer(offset)), source, acr],
        raw,
    )
}

fn decode_quick(
    module: &mut AsmModule,
    word: u16,
    raw: [u8; 2],
    kind: SelectorKind,
) -> Result<Instruction> {
    let spec = spec_for_kind(kind)?;
    let immediate = match kind {
        SelectorKind::Moveq | SelectorKind::Cmpq | SelectorKind::Andq | SelectorKind::Orq => {
            sign_extend(word & 0x3f, 6)
        }
        SelectorKind::Addq | SelectorKind::Subq => i128::from(word & 0x3f),
        SelectorKind::Btstq | SelectorKind::Asrq | SelectorKind::Lslq | SelectorKind::Lsrq => {
            i128::from(word & 0x1f)
        }
        _ => return Err(Error::Malformed("cris internal quick decode")),
    };
    let destination = decoded_gpr(module, high_register(word))?;
    decoded_with_operands(
        module,
        spec.mnemonic,
        vec![Operand::Immediate(Expr::Integer(immediate)), destination],
        raw,
    )
}

fn decode_flags(
    module: &mut AsmModule,
    word: u16,
    raw: [u8; 2],
    kind: SelectorKind,
) -> Result<Instruction> {
    let flags = ((word >> 8) & 0xf0) | (word & 0x0f);
    if kind == SelectorKind::Setf && flags == 0 {
        return decoded_with_operands(module, "nop", Vec::new(), raw);
    }
    decoded_immediate(module, spec_for_kind(kind)?.mnemonic, flags, raw)
}

fn decode_register_form(
    module: &mut AsmModule,
    word: u16,
    raw: [u8; 2],
    kind: SelectorKind,
) -> Result<Instruction> {
    let spec = spec_for_kind(kind)?;
    let size = match spec.size_rule {
        SizeRule::Z if word & 0x10 == 0 => Size::Byte,
        SizeRule::Z => Size::Word,
        SizeRule::M => Size::from_code(size_code(word))
            .ok_or(Error::Malformed("cris structured size selector"))?,
        SizeRule::None => return Err(Error::Malformed("cris structured size rule")),
    };
    let high = high_register(word);
    let low = low_register(word);
    let (source, destination) = if matches!(kind, SelectorKind::Addi | SelectorKind::AddiAcr) {
        (high, low)
    } else {
        (low, high)
    };
    let mut operands = vec![
        decoded_gpr(module, source)?,
        decoded_gpr(module, destination)?,
    ];
    if kind == SelectorKind::AddiAcr {
        operands.push(decoded_acr(module)?);
    }
    let mnemonic = format!("{}.{}", spec.mnemonic, size.suffix());
    decoded_with_operands(module, &mnemonic, operands, raw)
}

fn decoded_immediate(
    module: &mut AsmModule,
    mnemonic: &str,
    value: u16,
    raw: [u8; 2],
) -> Result<Instruction> {
    decoded_with_operands(
        module,
        mnemonic,
        vec![Operand::Immediate(Expr::Integer(i128::from(value)))],
        raw,
    )
}

fn decoded_with_operands(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: [u8; 2],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_raw(module: &mut AsmModule, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok(instruction)
}

const CONDITION_MNEMONICS: &[&str; 16] = &[
    "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bls", "bhi", "bge", "blt", "bgt",
    "ble", "ba", "bsb",
];

fn condition_code(mnemonic: &str) -> Option<u16> {
    Some(match mnemonic {
        "bcc" | "bhs" => 0,
        "bcs" | "blo" => 1,
        "bne" => 2,
        "beq" => 3,
        "bvc" => 4,
        "bvs" => 5,
        "bpl" => 6,
        "bmi" => 7,
        "bls" => 8,
        "bhi" => 9,
        "bge" => 10,
        "blt" => 11,
        "bgt" => 12,
        "ble" => 13,
        "ba" => 14,
        "bsb" => 15,
        _ => return None,
    })
}

fn quick_kind(mnemonic: &str) -> Option<SelectorKind> {
    Some(match mnemonic {
        "addq" => SelectorKind::Addq,
        "moveq" => SelectorKind::Moveq,
        "subq" => SelectorKind::Subq,
        "cmpq" => SelectorKind::Cmpq,
        "andq" => SelectorKind::Andq,
        "orq" => SelectorKind::Orq,
        "btstq" => SelectorKind::Btstq,
        "asrq" => SelectorKind::Asrq,
        "lslq" => SelectorKind::Lslq,
        "lsrq" => SelectorKind::Lsrq,
        _ => return None,
    })
}

fn register_kind(mnemonic: &str) -> Option<SelectorKind> {
    Some(match mnemonic {
        "addu" => SelectorKind::Addu,
        "adds" => SelectorKind::Adds,
        "movu" => SelectorKind::Movu,
        "movs" => SelectorKind::Movs,
        "subu" => SelectorKind::Subu,
        "subs" => SelectorKind::Subs,
        "lsl" => SelectorKind::Lsl,
        "addi" => SelectorKind::Addi,
        "mulu" => SelectorKind::Mulu,
        "muls" => SelectorKind::Muls,
        "neg" => SelectorKind::Neg,
        "bound" => SelectorKind::Bound,
        "add" => SelectorKind::Add,
        "move" => SelectorKind::Move,
        "sub" => SelectorKind::Sub,
        "cmp" => SelectorKind::Cmp,
        "and" => SelectorKind::And,
        "or" => SelectorKind::Or,
        "asr" => SelectorKind::Asr,
        "lsr" => SelectorKind::Lsr,
        _ => return None,
    })
}

fn split_sized(mnemonic: &str) -> Option<(&str, Size)> {
    if let Some(base) = mnemonic.strip_suffix(".b") {
        return Some((base, Size::Byte));
    }
    if let Some(base) = mnemonic.strip_suffix(".w") {
        return Some((base, Size::Word));
    }
    mnemonic.strip_suffix(".d").map(|base| (base, Size::Dword))
}

const fn size_allowed(rule: SizeRule, size: Size) -> bool {
    match rule {
        SizeRule::Z => !matches!(size, Size::Dword),
        SizeRule::M => true,
        SizeRule::None => false,
    }
}

const fn size_code(word: u16) -> u16 {
    (word >> 4) & 0x3
}

const fn high_register(word: u16) -> u8 {
    ((word >> 12) & 0xf) as u8
}

const fn low_register(word: u16) -> u8 {
    (word & 0xf) as u8
}

fn gpr_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("cris general register operand"));
    };
    if let Some(class) = register.class
        && module.resolve(class)? != "gpr"
    {
        return Err(Error::Malformed("cris general register class"));
    }
    let name = module.resolve(register.name)?;
    let named = parse_gpr(name).ok_or(Error::Malformed("cris general register name"))?;
    let Some(index) = register.index else {
        return Ok(named);
    };
    let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("cris register"))?;
    if index >= 16 {
        return Err(Error::ValueOutOfRange("cris register"));
    }
    if named != index {
        return Err(Error::Malformed("cris register name/index mismatch"));
    }
    Ok(index)
}

fn parse_gpr(name: &str) -> Option<u8> {
    let name = name.trim_start_matches(['%', '$']);
    let value = name.strip_prefix('r')?.parse::<u8>().ok()?;
    (value < 16).then_some(value)
}

fn require_acr(module: &AsmModule, operand: &Operand) -> Result<()> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("cris acr operand"));
    };
    if let Some(class) = register.class
        && module.resolve(class)? != "special"
    {
        return Err(Error::Malformed("cris acr register class"));
    }
    if !module.resolve(register.name)?.eq_ignore_ascii_case("acr") {
        return Err(Error::Malformed("cris acr register name"));
    }
    if let Some(index) = register.index
        && index != 15
    {
        return Err(Error::Malformed("cris acr register index"));
    }
    Ok(())
}

fn decoded_gpr(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}

fn decoded_acr(module: &mut AsmModule) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern("acr")?,
        class: Some(module.intern("special")?),
        index: Some(15),
    }))
}

fn exact_operands<const N: usize>(operands: &[Operand]) -> Result<&[Operand; N]> {
    operands
        .try_into()
        .map_err(|_| Error::Malformed("cris operand count"))
}

fn immediate_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        Operand::Immediate(_) | Operand::Expression(_) => Err(Error::Unsupported(what)),
        _ => Err(Error::Malformed(what)),
    }
}

fn unsigned_field(operand: &Operand, bits: u8, what: &'static str) -> Result<u16> {
    let value = immediate_value(operand, what)?;
    let max = (1_i128 << bits) - 1;
    if !(0..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn signed_field(operand: &Operand, bits: u8, what: &'static str) -> Result<u16> {
    let value = immediate_value(operand, what)?;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let encoded = value & ((1_i128 << bits) - 1);
    u16::try_from(encoded).map_err(|_| Error::ValueOutOfRange(what))
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = exact_operands::<1>(operands)?;
    let word = unsigned_field(operand, 16, "cris raw halfword")?;
    Ok(word.to_le_bytes().to_vec())
}

fn sign_extend(value: u16, bits: u8) -> i128 {
    let shift = 128_u8 - bits;
    (i128::from(value) << shift) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_oir::TargetSpec;

    const STRUCTURED_WORDS: usize = 31_504;
    const RAW_WORDS: usize = 34_032;

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => panic!("unexpected error: {error:?}"),
            }
        };
    }

    macro_rules! some {
        ($option:expr) => {
            match $option {
                Some(value) => value,
                None => std::process::abort(),
            }
        };
    }

    fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn register(module: &mut AsmModule, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(&alloc::format!("r{index}"))),
            class: None,
            index: Some(index),
        })
    }

    fn acr(module: &mut AsmModule) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern("acr")),
            class: Some(must!(module.intern("special"))),
            index: Some(15),
        })
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> [u8; 2] {
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        let bytes = must!(Backend.encode_instruction(module, &instruction));
        must!(bytes.try_into())
    }

    #[test]
    fn metadata_reports_precise_v32_scope() {
        let metadata = backend().metadata();
        assert_eq!(metadata.modes, &["v32"]);
        assert_eq!(
            metadata.aliases,
            &["cris", "cris-unknown-elf", "crisv32", "etrax-fs"]
        );
        assert_eq!(SELECTORS.len(), 36);
        assert_eq!(INSTRUCTION_FORMS, 37);
        assert_eq!(metadata.instruction_forms, 37);
        assert_eq!(metadata.provenance.len(), 2);
        assert_eq!(
            some!(metadata.provenance.first()).license,
            "Public vendor specification; neutral facts only"
        );
        assert_eq!(
            some!(metadata.provenance.get(1)).license,
            "Apache-2.0 OR MIT"
        );
    }

    #[test]
    fn manifest_exactly_matches_production_selectors() {
        let manifest = include_str!("../spec/cris-v32-scope.tsv");
        let mut lines = manifest.lines();
        assert_eq!(
            some!(lines.next()),
            "source_row\tmnemonic\tpattern\tsize_rule\tfield_order\timmediate_rule\toperand_contract\tsource_pages"
        );
        let rows = lines.collect::<Vec<_>>();
        assert_eq!(rows.len(), SELECTORS.len());
        for (row, spec) in rows.iter().zip(SELECTORS) {
            let columns = row.split('\t').collect::<Vec<_>>();
            assert_eq!(columns.len(), 8, "{row}");
            assert_eq!(*some!(columns.first()), spec.source_row);
            assert_eq!(*some!(columns.get(1)), spec.mnemonic);
            let pattern = *some!(columns.get(2));
            let mut mask = 0_u16;
            let mut value = 0_u16;
            for bit in pattern.bytes() {
                mask <<= 1;
                value <<= 1;
                if bit != b'x' {
                    mask |= 1;
                    value |= u16::from(bit - b'0');
                }
            }
            assert_eq!(mask, spec.mask);
            assert_eq!(value, spec.value);
            assert_eq!(
                *some!(columns.get(3)),
                match spec.size_rule {
                    SizeRule::None => "none",
                    SizeRule::Z => "z",
                    SizeRule::M => "m",
                }
            );
        }
    }

    #[test]
    fn all_first_words_are_uniquely_classified_and_structurally_round_trip() {
        let mut module = AsmModule::from_target_spec(TargetSpec::cris());
        let mut structured = 0_usize;
        let mut raw_count = 0_usize;
        for word in 0_u16..=u16::MAX {
            let matches = SELECTORS
                .iter()
                .filter(|spec| word & spec.mask == spec.value && selector_is_legal(spec, word))
                .map(|spec| spec.kind)
                .collect::<Vec<_>>();
            assert!(matches.len() <= 1, "0x{word:04x}: {matches:?}");
            assert_eq!(classify(word), matches.first().copied());

            let bytes = word.to_le_bytes();
            let decoded = must!(Backend.decode_instruction(&mut module, &bytes));
            let (mut instruction, consumed) = some!(decoded);
            assert_eq!(consumed, 2);
            let mnemonic = must!(module.resolve(instruction.mnemonic));
            if matches.is_empty() {
                raw_count += 1;
                assert_eq!(mnemonic, "insn");
            } else {
                structured += 1;
                assert_ne!(mnemonic, "insn");
            }
            instruction.encoding = None;
            assert_eq!(
                must!(Backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
        assert_eq!(structured, STRUCTURED_WORDS);
        assert_eq!(raw_count, RAW_WORDS);
    }

    #[test]
    fn every_selector_has_the_proven_word_count() {
        for spec in SELECTORS {
            let count = (0_u16..=u16::MAX)
                .filter(|word| *word & spec.mask == spec.value && selector_is_legal(spec, *word))
                .count();
            let expected = match spec.kind {
                SelectorKind::Bcc | SelectorKind::Addoq => 4096,
                SelectorKind::Break => 16,
                SelectorKind::Addq
                | SelectorKind::Moveq
                | SelectorKind::Subq
                | SelectorKind::Cmpq
                | SelectorKind::Andq
                | SelectorKind::Orq => 1024,
                SelectorKind::Btstq
                | SelectorKind::Asrq
                | SelectorKind::Lslq
                | SelectorKind::Lsrq
                | SelectorKind::Addu
                | SelectorKind::Adds
                | SelectorKind::Movu
                | SelectorKind::Movs
                | SelectorKind::Subu
                | SelectorKind::Subs => 512,
                SelectorKind::Setf | SelectorKind::Clearf => 256,
                _ => 768,
            };
            assert_eq!(count, expected, "{}", spec.source_row);
        }
    }

    #[test]
    fn typed_parameterized_forms_encode_boundaries_and_aliases() {
        let mut module = AsmModule::from_target_spec(TargetSpec::cris());
        assert_eq!(encode(&mut module, "nop", vec![]), [0xb0, 0x05]);
        let r3 = register(&mut module, 3);
        assert_eq!(
            encode(&mut module, "addq", vec![immediate(1), r3.clone()]),
            [0x01, 0x32]
        );
        assert_eq!(
            encode(&mut module, "addq", vec![immediate(63), r3.clone()]),
            [0x3f, 0x32]
        );
        assert_eq!(
            encode(&mut module, "moveq", vec![immediate(-32), r3.clone()]),
            [0x60, 0x32]
        );
        assert_eq!(
            encode(&mut module, "bne", vec![immediate(-2)]),
            [0xff, 0x20]
        );
        assert_eq!(
            encode(&mut module, "bhs", vec![immediate(254)]),
            [0xfe, 0x00]
        );
        assert_eq!(
            encode(&mut module, "break", vec![immediate(15)]),
            [0x3f, 0xe9]
        );
        assert_eq!(
            encode(&mut module, "setf", vec![immediate(0xff)]),
            [0xbf, 0xf5]
        );

        let r5 = register(&mut module, 5);
        assert_eq!(
            encode(&mut module, "add.b", vec![r3.clone(), r5.clone()]),
            [0x03, 0x56]
        );
        assert_eq!(
            encode(&mut module, "add.d", vec![r3.clone(), r5.clone()]),
            [0x23, 0x56]
        );
        assert_eq!(
            encode(&mut module, "addi.d", vec![r3.clone(), r5.clone()]),
            [0x25, 0x35]
        );
        let acr = acr(&mut module);
        assert_eq!(
            encode(&mut module, "addi.d", vec![r3.clone(), r5, acr.clone()]),
            [0x65, 0x35]
        );
        assert_eq!(
            encode(&mut module, "addoq", vec![immediate(-128), r3, acr]),
            [0x80, 0x31]
        );
    }

    #[test]
    fn invalid_operands_sizes_and_old_sample_only_forms_are_rejected() {
        let mut module = AsmModule::from_target_spec(TargetSpec::cris());
        let r3 = register(&mut module, 3);
        for (mnemonic, operands) in [
            ("nop", vec![immediate(0)]),
            ("break", vec![]),
            ("addoq", vec![]),
            ("jump", vec![r3.clone()]),
            ("addu.d", vec![r3.clone(), r3.clone()]),
            ("addq", vec![immediate(64), r3.clone()]),
            ("moveq", vec![immediate(-33), r3.clone()]),
            ("btstq", vec![immediate(32), r3.clone()]),
            ("bne", vec![immediate(3)]),
            ("bne", vec![immediate(256)]),
            ("break", vec![immediate(16)]),
            ("setf", vec![immediate(256)]),
            ("insn", vec![immediate(65_536)]),
            ("addi.d", vec![r3.clone(), r3.clone(), r3.clone()]),
            (
                "add.b",
                vec![Operand::Opaque(must!(module.intern("r3,r5")))],
            ),
        ] {
            let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
            instruction.operands = operands;
            assert!(Backend.encode_instruction(&module, &instruction).is_err());
        }

        let wrong_name = must!(module.intern("r4"));
        let mut mismatch = Instruction::new(0, must!(module.intern("add.b")));
        mismatch.operands = vec![
            Operand::Register(Register {
                name: wrong_name,
                class: None,
                index: Some(3),
            }),
            r3,
        ];
        assert!(Backend.encode_instruction(&module, &mismatch).is_err());
    }

    #[test]
    fn incomplete_input_returns_none() {
        let mut module = AsmModule::from_target_spec(TargetSpec::cris());
        assert!(must!(Backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must!(Backend.decode_instruction(&mut module, &[0xb0])).is_none());
    }

    #[test]
    fn constructors_and_defensive_operand_paths_are_exercised() {
        assert_eq!(Backend.family(), IsaFamily::Cris);
        assert_eq!(Backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(Size::from_code(3), None);

        let runtime_selector = selector(
            SelectorKind::Break,
            core::hint::black_box("BREAK"),
            "break",
            0xfff0,
            0xe930,
            SizeRule::None,
        );
        assert_eq!(runtime_selector.kind, SelectorKind::Break);
        assert_eq!(runtime_selector.source_row, "BREAK");

        let mut module = AsmModule::from_target_spec(TargetSpec::cris());
        let mut cached = Instruction::new(0, must!(module.intern("nop")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(Backend.encode_instruction(&module, &cached)),
            [0xaa, 0xbb]
        );

        let r0 = register(&mut module, 0);
        assert!(encode_quick(&module, &[immediate(0), r0], SelectorKind::Add,).is_err());
        assert!(decode_quick(&mut module, 0, [0; 2], SelectorKind::Add).is_err());
        assert!(decode_register_form(&mut module, 0, [0; 2], SelectorKind::Setf).is_err());
        assert_eq!(register_kind("unknown"), None);
        assert!(!size_allowed(
            core::hint::black_box(SizeRule::None),
            Size::Byte
        ));

        assert!(gpr_operand(&module, &Operand::VectorLane(0)).is_err());
        let wrong_class = Operand::Register(Register {
            name: must!(module.intern("r0")),
            class: Some(must!(module.intern("special"))),
            index: Some(0),
        });
        assert!(gpr_operand(&module, &wrong_class).is_err());
        let no_index = Operand::Register(Register {
            name: must!(module.intern("r1")),
            class: None,
            index: None,
        });
        assert_eq!(must!(gpr_operand(&module, &no_index)), 1);
        let out_of_range = Operand::Register(Register {
            name: must!(module.intern("r15")),
            class: None,
            index: Some(16),
        });
        assert!(gpr_operand(&module, &out_of_range).is_err());
        let wide_index = Operand::Register(Register {
            name: must!(module.intern("r15")),
            class: None,
            index: Some(300),
        });
        assert!(gpr_operand(&module, &wide_index).is_err());

        assert!(require_acr(&module, &Operand::VectorLane(0)).is_err());
        let acr_wrong_class = Operand::Register(Register {
            name: must!(module.intern("acr")),
            class: Some(must!(module.intern("gpr"))),
            index: Some(15),
        });
        assert!(require_acr(&module, &acr_wrong_class).is_err());
        let acr_wrong_index = Operand::Register(Register {
            name: must!(module.intern("acr")),
            class: None,
            index: Some(14),
        });
        assert!(require_acr(&module, &acr_wrong_index).is_err());
        let acr_no_index = Operand::Register(Register {
            name: must!(module.intern("acr")),
            class: None,
            index: None,
        });
        assert!(require_acr(&module, &acr_no_index).is_ok());

        assert!(
            immediate_value(
                &Operand::Expression(Expr::Symbol(stratum_asm::Symbol::default())),
                "relocatable",
            )
            .is_err()
        );
        assert!(immediate_value(&Operand::VectorLane(0), "shape").is_err());
        assert!(unsigned_field(&immediate(65_536), 17, "wide unsigned field").is_err());
        assert!(signed_field(&immediate(-65_536), 17, "wide signed field").is_err());
    }
}

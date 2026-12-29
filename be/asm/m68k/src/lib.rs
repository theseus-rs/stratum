#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 3;
const COMPLETION_FORMS: usize = 41;
const NOP_WORD: u16 = 0x4e71;
const RTS_WORD: u16 = 0x4e75;
const ILLEGAL_WORD: u16 = 0x4afc;

/// Total number of instruction forms exposed by the Motorola 68000 backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + FIXED_DEFS.len()
    + SIZED_EA_DEFS.len()
    + IMM_EA_DEFS.len()
    + SINGLE_EA_DEFS.len()
    + REG_EA_DEFS.len()
    + BINARY_DEFS.len()
    + 44
    + COMPLETION_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Motorola M68000 Family Programmer's Reference Manual, 1992, official NXP-hosted PDF at https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf (SHA-256 06e4864b78da0e815054cead9326b7ec9914661f240fd39a455f2061ff47c4e8)",
        license: "Motorola copyright; public specification access; neutral instruction-encoding facts transcribed; Stratum implementation rights recorded separately",
        baseline: "MC68000/MC68008 instruction inventory in Appendix A Table A-3 (printed pages A-12 to A-13; PDF pages 608-609), base addressing modes in Table A-5 (printed page A-16; PDF page 612), integer instruction formats and EA tables in Section 4 (PDF pages 106-298), and privileged formats in Section 6 (PDF pages 456-481)",
    },
    TableProvenance {
        source: "Stratum first-party M68K backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Checked-in handwritten encoders, raw-word handling, and validation evidence maintained separately in docs/provenance",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "condition_code",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &["base", "m68000", "integer", "supervisor", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x4e, 0x71],
        big: Some(&[0x4e, 0x71]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "rts",
        operands: &[],
        little: &[0x4e, 0x75],
        big: Some(&[0x4e, 0x75]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "illegal",
        operands: &[],
        little: &[0x4a, 0xfc],
        big: Some(&[0x4a, 0xfc]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Motorola 68000.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M68k,
    aliases: &["m68k", "m68000"],
    modes: &["m68000"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Motorola 68000 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M68k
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
        let words = encode_words(module, mnemonic, &instruction.operands)?;
        Ok(words_to_bytes(&words))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(word) = read_word(bytes, 0) else {
            return Ok(None);
        };
        Ok(Some(decode_word(module, bytes, word)?))
    }
}

/// Constructs a new Motorola 68000 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Size {
    Byte,
    Word,
    Long,
}

impl Size {
    const fn standard_bits(self) -> u16 {
        match self {
            Self::Byte => 0,
            Self::Word => 1,
            Self::Long => 2,
        }
    }

    const fn move_group(self) -> u16 {
        match self {
            Self::Byte => 1,
            Self::Long => 2,
            Self::Word => 3,
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Self::Byte => 8,
            Self::Word => 16,
            Self::Long => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterClass {
    Data,
    Address,
}

#[derive(Debug, Clone)]
struct EncodedEa {
    mode: u8,
    reg: u8,
    extensions: Vec<u16>,
}

impl EncodedEa {
    const fn field(&self) -> u16 {
        (self.mode as u16) << 3 | self.reg as u16
    }

    const fn move_dst_field(&self) -> u16 {
        (self.reg as u16) << 9 | (self.mode as u16) << 6
    }
}

#[derive(Debug, Clone, Copy)]
struct FixedDef {
    mnemonic: &'static str,
    word: u16,
}

#[derive(Debug, Clone, Copy)]
struct SizedEaDef {
    mnemonic: &'static str,
    base: u16,
    accepts_destination: EaClass,
}

#[derive(Debug, Clone, Copy)]
struct ImmEaDef {
    mnemonic: &'static str,
    base: u16,
    accepts_destination: EaClass,
}

#[derive(Debug, Clone, Copy)]
struct SingleEaDef {
    mnemonic: &'static str,
    base: u16,
    accepts: EaClass,
}

#[derive(Debug, Clone, Copy)]
struct RegEaDef {
    mnemonic: &'static str,
    base: u16,
    reg_class: RegisterClass,
    ea_class: EaClass,
}

#[derive(Debug, Clone, Copy)]
struct BinaryDef {
    mnemonic: &'static str,
    group: u16,
    kind: BinaryKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryKind {
    TwoWay,
    Compare,
    Eor,
}

#[derive(Debug, Clone, Copy)]
enum EaClass {
    All,
    AnyData,
    DataNoImmediate,
    Alterable,
    DataAlterable,
    MemoryAlterable,
    Control,
    ControlAlterable,
}

const FIXED_DEFS: &[FixedDef] = &[
    FixedDef {
        mnemonic: "reset",
        word: 0x4e70,
    },
    FixedDef {
        mnemonic: "nop",
        word: NOP_WORD,
    },
    FixedDef {
        mnemonic: "rte",
        word: 0x4e73,
    },
    FixedDef {
        mnemonic: "rts",
        word: RTS_WORD,
    },
    FixedDef {
        mnemonic: "trapv",
        word: 0x4e76,
    },
    FixedDef {
        mnemonic: "rtr",
        word: 0x4e77,
    },
    FixedDef {
        mnemonic: "illegal",
        word: ILLEGAL_WORD,
    },
];

const SIZED_EA_DEFS: &[SizedEaDef] = &[
    SizedEaDef {
        mnemonic: "negx",
        base: 0x4000,
        accepts_destination: EaClass::DataAlterable,
    },
    SizedEaDef {
        mnemonic: "clr",
        base: 0x4200,
        accepts_destination: EaClass::DataAlterable,
    },
    SizedEaDef {
        mnemonic: "neg",
        base: 0x4400,
        accepts_destination: EaClass::DataAlterable,
    },
    SizedEaDef {
        mnemonic: "not",
        base: 0x4600,
        accepts_destination: EaClass::DataAlterable,
    },
    SizedEaDef {
        mnemonic: "tst",
        base: 0x4a00,
        accepts_destination: EaClass::DataAlterable,
    },
];

const IMM_EA_DEFS: &[ImmEaDef] = &[
    ImmEaDef {
        mnemonic: "ori",
        base: 0x0000,
        accepts_destination: EaClass::DataAlterable,
    },
    ImmEaDef {
        mnemonic: "andi",
        base: 0x0200,
        accepts_destination: EaClass::DataAlterable,
    },
    ImmEaDef {
        mnemonic: "subi",
        base: 0x0400,
        accepts_destination: EaClass::DataAlterable,
    },
    ImmEaDef {
        mnemonic: "addi",
        base: 0x0600,
        accepts_destination: EaClass::DataAlterable,
    },
    ImmEaDef {
        mnemonic: "eori",
        base: 0x0a00,
        accepts_destination: EaClass::DataAlterable,
    },
    ImmEaDef {
        mnemonic: "cmpi",
        base: 0x0c00,
        accepts_destination: EaClass::DataAlterable,
    },
];

const SINGLE_EA_DEFS: &[SingleEaDef] = &[
    SingleEaDef {
        mnemonic: "nbcd",
        base: 0x4800,
        accepts: EaClass::DataAlterable,
    },
    SingleEaDef {
        mnemonic: "pea",
        base: 0x4840,
        accepts: EaClass::Control,
    },
    SingleEaDef {
        mnemonic: "tas",
        base: 0x4ac0,
        accepts: EaClass::DataAlterable,
    },
    SingleEaDef {
        mnemonic: "jsr",
        base: 0x4e80,
        accepts: EaClass::Control,
    },
    SingleEaDef {
        mnemonic: "jmp",
        base: 0x4ec0,
        accepts: EaClass::Control,
    },
];

const REG_EA_DEFS: &[RegEaDef] = &[
    RegEaDef {
        mnemonic: "chk",
        base: 0x4180,
        reg_class: RegisterClass::Data,
        ea_class: EaClass::AnyData,
    },
    RegEaDef {
        mnemonic: "lea",
        base: 0x41c0,
        reg_class: RegisterClass::Address,
        ea_class: EaClass::Control,
    },
    RegEaDef {
        mnemonic: "divu",
        base: 0x80c0,
        reg_class: RegisterClass::Data,
        ea_class: EaClass::AnyData,
    },
    RegEaDef {
        mnemonic: "divs",
        base: 0x81c0,
        reg_class: RegisterClass::Data,
        ea_class: EaClass::AnyData,
    },
    RegEaDef {
        mnemonic: "mulu",
        base: 0xc0c0,
        reg_class: RegisterClass::Data,
        ea_class: EaClass::AnyData,
    },
    RegEaDef {
        mnemonic: "muls",
        base: 0xc1c0,
        reg_class: RegisterClass::Data,
        ea_class: EaClass::AnyData,
    },
];

const BINARY_DEFS: &[BinaryDef] = &[
    BinaryDef {
        mnemonic: "or",
        group: 0x8000,
        kind: BinaryKind::TwoWay,
    },
    BinaryDef {
        mnemonic: "sub",
        group: 0x9000,
        kind: BinaryKind::TwoWay,
    },
    BinaryDef {
        mnemonic: "cmp",
        group: 0xb000,
        kind: BinaryKind::Compare,
    },
    BinaryDef {
        mnemonic: "eor",
        group: 0xb000,
        kind: BinaryKind::Eor,
    },
    BinaryDef {
        mnemonic: "and",
        group: 0xc000,
        kind: BinaryKind::TwoWay,
    },
    BinaryDef {
        mnemonic: "add",
        group: 0xd000,
        kind: BinaryKind::TwoWay,
    },
];

#[expect(
    clippy::too_many_lines,
    reason = "the top-level MC68000 encoder dispatch is intentionally explicit"
)]
fn encode_words(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u16>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw_words(module, operands);
    }

    let (base, suffix) = split_size_suffix(mnemonic);
    if let Some(fixed) = FIXED_DEFS
        .iter()
        .find(|fixed| mnemonic_eq(base, fixed.mnemonic) && operands.is_empty())
    {
        return Ok(vec_from_word(fixed.word));
    }
    if mnemonic_eq(base, "trap") {
        return encode_trap(module, operands);
    }
    if mnemonic_eq(base, "stop") {
        return encode_stop(module, operands);
    }
    if mnemonic_eq(base, "link") {
        return encode_link(module, operands);
    }
    if mnemonic_eq(base, "unlk") {
        return encode_unlk(module, operands);
    }
    if mnemonic_eq(base, "swap") {
        return encode_one_register(module, operands, RegisterClass::Data, 0x4840, "m68k swap");
    }
    if mnemonic_eq(base, "ext") {
        return encode_ext(module, suffix, operands);
    }
    if let Some(words) = encode_special_immediate(base, operands)? {
        return Ok(words);
    }
    if mnemonic_eq(base, "moveq") {
        ensure_long_or_unsized_suffix(suffix, "m68k moveq size")?;
        return encode_moveq(module, operands);
    }
    if mnemonic_eq(base, "move") || mnemonic_eq(base, "movea") {
        if mnemonic_eq(base, "move")
            && let Some(words) = encode_special_move(module, suffix, operands)?
        {
            return Ok(words);
        }
        return encode_move(module, base, suffix, operands);
    }
    if mnemonic_eq(base, "movep") {
        return encode_movep(module, suffix, operands);
    }
    if mnemonic_eq(base, "movem") {
        return encode_movem(module, suffix, operands);
    }
    if mnemonic_eq(base, "exg") {
        return encode_exg(module, suffix, operands);
    }
    if mnemonic_eq(base, "cmpm") {
        return encode_cmpm(module, suffix, operands);
    }
    if let Some(words) = encode_branch(module, base, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_dbcc(module, base, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_scc(module, base, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_addq_subq(module, base, suffix, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_bit_op(module, base, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_shift(module, base, suffix, operands)? {
        return Ok(words);
    }
    if let Some(def) = SIZED_EA_DEFS
        .iter()
        .find(|def| mnemonic_eq(base, def.mnemonic))
    {
        return encode_sized_ea(module, *def, suffix, operands);
    }
    if let Some(def) = IMM_EA_DEFS
        .iter()
        .find(|def| mnemonic_eq(base, def.mnemonic))
    {
        return encode_imm_ea(module, *def, suffix, operands);
    }
    if let Some(def) = SINGLE_EA_DEFS
        .iter()
        .find(|def| mnemonic_eq(base, def.mnemonic))
    {
        return encode_single_ea(module, *def, suffix, operands);
    }
    if let Some(def) = REG_EA_DEFS
        .iter()
        .find(|def| mnemonic_eq(base, def.mnemonic))
    {
        return encode_reg_ea(module, *def, suffix, operands);
    }
    if let Some(words) = encode_adda_suba_cmpa(module, base, suffix, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_binary(module, base, suffix, operands)? {
        return Ok(words);
    }
    if let Some(words) = encode_x_bcd(module, base, suffix, operands)? {
        return Ok(words);
    }

    Err(Error::Unsupported("m68k instruction encoding"))
}

fn decode_word(module: &mut AsmModule, bytes: &[u8], word: u16) -> Result<(Instruction, usize)> {
    if let Some(def) = FIXED_DEFS.iter().find(|def| def.word == word) {
        return instruction(module, def.mnemonic, Vec::new(), bytes, 2);
    }
    if let Some(decoded) = decode_move(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_branch(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_group_5(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_moveq(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_special_imm(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_movep(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_imm_ea(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_bit_op(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_group_4(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_binary_groups(module, bytes, word)? {
        return Ok(decoded);
    }
    if let Some(decoded) = decode_shift(module, bytes, word)? {
        return Ok(decoded);
    }
    raw_instruction(module, bytes, word)
}

fn encode_raw_words(_module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    if operands.is_empty() {
        return Err(Error::Malformed("m68k raw instruction"));
    }
    let mut words = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "m68k raw instruction")?;
        words.push(masked_unsigned(value, 16, "m68k raw instruction")?);
    }
    Ok(words)
}

fn encode_trap(_module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1, "m68k trap")?;
    let vector = operand_value(operand(operands, 0)?, "m68k trap vector")?;
    let vector = masked_unsigned(vector, 4, "m68k trap vector")?;
    Ok(vec_from_word(0x4e40 | vector))
}

fn encode_stop(_module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1, "m68k stop")?;
    let value = operand_value(operand(operands, 0)?, "m68k stop immediate")?;
    Ok(vec![
        0x4e72,
        masked_integer(value, 16, "m68k stop immediate")?,
    ])
}

fn encode_link(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k link")?;
    let reg = register_index(module, operand(operands, 0)?, RegisterClass::Address)?;
    let displacement = operand_value(operand(operands, 1)?, "m68k link displacement")?;
    Ok(vec![
        0x4e50 | u16::from(reg),
        masked_integer(displacement, 16, "m68k link displacement")?,
    ])
}

fn encode_unlk(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    encode_one_register(
        module,
        operands,
        RegisterClass::Address,
        0x4e58,
        "m68k unlk",
    )
}

fn encode_one_register(
    module: &AsmModule,
    operands: &[Operand],
    class: RegisterClass,
    base: u16,
    what: &'static str,
) -> Result<Vec<u16>> {
    expect_operands(operands, 1, what)?;
    let reg = register_index(module, operand(operands, 0)?, class)?;
    Ok(vec_from_word(base | u16::from(reg)))
}

fn encode_ext(module: &AsmModule, suffix: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1, "m68k ext")?;
    let reg = register_index(module, operand(operands, 0)?, RegisterClass::Data)?;
    let base = match suffix.unwrap_or(Size::Word) {
        Size::Word => 0x4880,
        Size::Long => 0x48c0,
        Size::Byte => return Err(Error::Unsupported("m68k ext size")),
    };
    Ok(vec_from_word(base | u16::from(reg)))
}

fn encode_special_immediate(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u16>>> {
    let (opcode, bits, what) = if mnemonic_eq(mnemonic, "ori.ccr") {
        (0x003c, 8, "m68k ori to ccr")
    } else if mnemonic_eq(mnemonic, "ori.sr") {
        (0x007c, 16, "m68k ori to sr")
    } else if mnemonic_eq(mnemonic, "andi.ccr") {
        (0x023c, 8, "m68k andi to ccr")
    } else if mnemonic_eq(mnemonic, "andi.sr") {
        (0x027c, 16, "m68k andi to sr")
    } else if mnemonic_eq(mnemonic, "eori.ccr") {
        (0x0a3c, 8, "m68k eori to ccr")
    } else if mnemonic_eq(mnemonic, "eori.sr") {
        (0x0a7c, 16, "m68k eori to sr")
    } else {
        return Ok(None);
    };
    expect_operands(operands, 1, what)?;
    let immediate = operand_value(operand(operands, 0)?, what)?;
    Ok(Some(vec![opcode, masked_integer(immediate, bits, what)?]))
}

fn encode_special_move(
    module: &AsmModule,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    if operands.len() != 2 {
        return Ok(None);
    }
    let src = operand(operands, 0)?;
    let dst = operand(operands, 1)?;
    if named_operand(module, dst, "ccr")? {
        ensure_word_suffix(suffix, "m68k move to ccr")?;
        let ea = encode_ea(module, src, Size::Word)?;
        ensure_ea_class(&ea, EaClass::AnyData, "m68k move to ccr source")?;
        return Ok(Some(words_with_ea(0x44c0 | ea.field(), &ea)));
    }
    if named_operand(module, src, "sr")? {
        ensure_word_suffix(suffix, "m68k move from sr")?;
        let ea = encode_ea(module, dst, Size::Word)?;
        ensure_ea_class(&ea, EaClass::DataAlterable, "m68k move from sr destination")?;
        return Ok(Some(words_with_ea(0x40c0 | ea.field(), &ea)));
    }
    if named_operand(module, dst, "sr")? {
        ensure_word_suffix(suffix, "m68k move to sr")?;
        let ea = encode_ea(module, src, Size::Word)?;
        ensure_ea_class(&ea, EaClass::AnyData, "m68k move to sr source")?;
        return Ok(Some(words_with_ea(0x46c0 | ea.field(), &ea)));
    }
    if named_operand(module, dst, "usp")? {
        ensure_long_or_unsized_suffix(suffix, "m68k move to usp")?;
        let reg = register_index(module, src, RegisterClass::Address)?;
        return Ok(Some(vec_from_word(0x4e60 | u16::from(reg))));
    }
    if named_operand(module, src, "usp")? {
        ensure_long_or_unsized_suffix(suffix, "m68k move from usp")?;
        let reg = register_index(module, dst, RegisterClass::Address)?;
        return Ok(Some(vec_from_word(0x4e68 | u16::from(reg))));
    }
    Ok(None)
}

fn encode_movep(
    module: &AsmModule,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k movep")?;
    let size = suffix.unwrap_or(Size::Word);
    if !matches!(size, Size::Word | Size::Long) {
        return Err(Error::Unsupported("m68k movep size"));
    }
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    let (data, memory, register_to_memory) =
        if let Ok(data) = register_index(module, first, RegisterClass::Data) {
            (data, second, true)
        } else {
            (
                register_index(module, second, RegisterClass::Data)?,
                first,
                false,
            )
        };
    let (address, displacement) = movep_memory(module, memory)?;
    let opmode = 4 + (u16::from(register_to_memory) << 1) + u16::from(size == Size::Long);
    Ok(vec![
        (u16::from(data) << 9) | (opmode << 6) | 0x0008 | u16::from(address),
        signed_word(displacement, "m68k movep displacement")?,
    ])
}

fn encode_movem(
    module: &AsmModule,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k movem")?;
    let size = suffix.unwrap_or(Size::Word);
    if !matches!(size, Size::Word | Size::Long) {
        return Err(Error::Unsupported("m68k movem size"));
    }
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    let (mut mask, memory, memory_to_register) =
        if let Some(mask) = register_list_mask(module, first)? {
            (mask, second, false)
        } else {
            (
                register_list_mask(module, second)?
                    .ok_or(Error::Malformed("m68k movem register list"))?,
                first,
                true,
            )
        };
    let ea = encode_ea(module, memory, size)?;
    if memory_to_register {
        if ea.mode == 4 {
            return Err(Error::Unsupported(
                "m68k movem memory-to-register predecrement",
            ));
        }
        if ea.mode != 3 {
            ensure_ea_class(&ea, EaClass::Control, "m68k movem source")?;
        }
    } else {
        if ea.mode == 3 {
            return Err(Error::Unsupported(
                "m68k movem register-to-memory postincrement",
            ));
        }
        if ea.mode == 4 {
            mask = mask.reverse_bits();
        } else {
            ensure_ea_class(&ea, EaClass::ControlAlterable, "m68k movem destination")?;
        }
    }
    let opcode = 0x4880
        | (u16::from(memory_to_register) << 10)
        | (u16::from(size == Size::Long) << 6)
        | ea.field();
    let mut words = vec![opcode, mask];
    words.extend(ea.extensions.iter().copied());
    Ok(words)
}

fn encode_exg(module: &AsmModule, suffix: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    ensure_long_or_unsized_suffix(suffix, "m68k exg")?;
    expect_operands(operands, 2, "m68k exg")?;
    let (first_class, first) = register_parts_from_operand(module, operand(operands, 0)?)?;
    let (second_class, second) = register_parts_from_operand(module, operand(operands, 1)?)?;
    let (rx, ry, base) = match (first_class, second_class) {
        (RegisterClass::Data, RegisterClass::Data) => (first, second, 0xc140),
        (RegisterClass::Address, RegisterClass::Address) => (first, second, 0xc148),
        (RegisterClass::Data, RegisterClass::Address) => (first, second, 0xc188),
        (RegisterClass::Address, RegisterClass::Data) => (second, first, 0xc188),
    };
    Ok(vec_from_word(base | (u16::from(rx) << 9) | u16::from(ry)))
}

fn encode_cmpm(module: &AsmModule, suffix: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k cmpm")?;
    let size = suffix.unwrap_or(Size::Word);
    let src = autoupdate_register(module, operand(operands, 0)?, "m68k_postinc")?;
    let dst = autoupdate_register(module, operand(operands, 1)?, "m68k_postinc")?;
    Ok(vec_from_word(
        0xb108 | (u16::from(dst) << 9) | (size.standard_bits() << 6) | u16::from(src),
    ))
}

fn encode_moveq(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k moveq")?;
    let value = operand_value(operand(operands, 0)?, "m68k moveq immediate")?;
    let value = masked_integer(value, 8, "m68k moveq immediate")?;
    let reg = register_index(module, operand(operands, 1)?, RegisterClass::Data)?;
    Ok(vec_from_word(0x7000 | (u16::from(reg) << 9) | value))
}

fn encode_move(
    module: &AsmModule,
    base: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k move")?;
    let size = suffix.unwrap_or(Size::Word);
    if size == Size::Byte && mnemonic_eq(base, "movea") {
        return Err(Error::Unsupported("m68k movea byte"));
    }
    let src = encode_ea(module, operand(operands, 0)?, size)?;
    let dst = encode_ea(module, operand(operands, 1)?, size)?;
    ensure_ea_class(&src, EaClass::All, "m68k move source")?;
    if size == Size::Byte && src.mode == 1 {
        return Err(Error::Unsupported("m68k byte move address-register source"));
    }
    if mnemonic_eq(base, "movea") {
        ensure_register_ea(&dst, RegisterClass::Address, "m68k movea destination")?;
    } else {
        ensure_ea_class(&dst, EaClass::Alterable, "m68k move destination")?;
        if size == Size::Byte && dst.mode == 1 {
            return Err(Error::Unsupported(
                "m68k byte move address-register destination",
            ));
        }
    }
    let opcode = (size.move_group() << 12) | dst.move_dst_field() | src.field();
    let mut words = vec_from_word(opcode);
    words.extend(src.extensions.iter().copied());
    words.extend(dst.extensions.iter().copied());
    Ok(words)
}

fn encode_branch(
    _module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some(cond) = branch_condition(mnemonic) else {
        return Ok(None);
    };
    expect_operands(operands, 1, "m68k branch")?;
    let displacement = operand_value(operand(operands, 0)?, "m68k branch displacement")?;
    let mut opcode = 0x6000 | (u16::from(cond) << 8);
    if let Ok(short) = branch_short(displacement) {
        opcode |= u16::from(short);
        return Ok(Some(vec_from_word(opcode)));
    }
    let word = signed_word(displacement, "m68k branch displacement")?;
    Ok(Some(vec![opcode, word]))
}

fn encode_dbcc(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some(cond) = dbcc_condition(mnemonic) else {
        return Ok(None);
    };
    expect_operands(operands, 2, "m68k dbcc")?;
    let reg = register_index(module, operand(operands, 0)?, RegisterClass::Data)?;
    let displacement = operand_value(operand(operands, 1)?, "m68k dbcc displacement")?;
    Ok(Some(vec![
        0x50c8 | (u16::from(cond) << 8) | u16::from(reg),
        signed_word(displacement, "m68k dbcc displacement")?,
    ]))
}

fn encode_scc(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some(cond) = scc_condition(mnemonic) else {
        return Ok(None);
    };
    expect_operands(operands, 1, "m68k scc")?;
    let ea = encode_ea(module, operand(operands, 0)?, Size::Byte)?;
    ensure_ea_class(&ea, EaClass::DataAlterable, "m68k scc destination")?;
    let mut words = vec_from_word(0x50c0 | (u16::from(cond) << 8) | ea.field());
    words.extend(ea.extensions.iter().copied());
    Ok(Some(words))
}

fn encode_addq_subq(
    module: &AsmModule,
    mnemonic: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let sub = if mnemonic_eq(mnemonic, "addq") {
        false
    } else if mnemonic_eq(mnemonic, "subq") {
        true
    } else {
        return Ok(None);
    };
    expect_operands(operands, 2, "m68k quick arithmetic")?;
    let size = suffix.unwrap_or(Size::Word);
    let data = operand_value(operand(operands, 0)?, "m68k quick immediate")?;
    let data = match data {
        1..=7 => u16::try_from(data)
            .ok()
            .ok_or(Error::ValueOutOfRange("m68k quick immediate"))?,
        8 => 0,
        _ => return Err(Error::ValueOutOfRange("m68k quick immediate")),
    };
    let ea = encode_ea(module, operand(operands, 1)?, size)?;
    ensure_ea_class(&ea, EaClass::Alterable, "m68k quick destination")?;
    if size == Size::Byte && ea.mode == 1 {
        return Err(Error::Unsupported(
            "m68k byte quick address-register destination",
        ));
    }
    let mut words = vec_from_word(
        0x5000 | (data << 9) | (u16::from(sub) << 8) | (size.standard_bits() << 6) | ea.field(),
    );
    words.extend(ea.extensions.iter().copied());
    Ok(Some(words))
}

fn encode_bit_op(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some(op_bits) = bit_op_bits(mnemonic) else {
        return Ok(None);
    };
    expect_operands(operands, 2, "m68k bit operation")?;
    let ea = encode_ea(module, operand(operands, 1)?, Size::Byte)?;
    let mut words =
        if let Ok(reg) = register_index(module, operand(operands, 0)?, RegisterClass::Data) {
            ensure_bit_ea(mnemonic, &ea, true)?;
            vec_from_word(0x0100 | (u16::from(reg) << 9) | op_bits | ea.field())
        } else {
            let count = operand_value(operand(operands, 0)?, "m68k bit count")?;
            ensure_bit_ea(mnemonic, &ea, false)?;
            vec![
                0x0800 | op_bits | ea.field(),
                masked_integer(count, 8, "m68k bit count")?,
            ]
        };
    words.extend(ea.extensions.iter().copied());
    Ok(Some(words))
}

fn encode_shift(
    module: &AsmModule,
    mnemonic: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some((kind, left)) = shift_kind(mnemonic) else {
        return Ok(None);
    };
    if operands.len() == 1 {
        ensure_word_suffix(suffix, "m68k memory shift size")?;
        let ea = encode_ea(module, operand(operands, 0)?, Size::Word)?;
        ensure_ea_class(
            &ea,
            EaClass::MemoryAlterable,
            "m68k memory shift destination",
        )?;
        return Ok(Some(words_with_ea(
            0xe0c0 | (u16::from(kind) << 9) | (u16::from(left) << 8) | ea.field(),
            &ea,
        )));
    }
    expect_operands(operands, 2, "m68k shift")?;
    let size = suffix.unwrap_or(Size::Word);
    let dest = register_index(module, operand(operands, 1)?, RegisterClass::Data)?;
    let (ir, count) =
        if let Ok(reg) = register_index(module, operand(operands, 0)?, RegisterClass::Data) {
            (true, u16::from(reg))
        } else {
            let count = operand_value(operand(operands, 0)?, "m68k shift count")?;
            let count = match count {
                1..=7 => u16::try_from(count)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("m68k shift count"))?,
                8 => 0,
                _ => return Err(Error::ValueOutOfRange("m68k shift count")),
            };
            (false, count)
        };
    Ok(Some(vec_from_word(
        0xe000
            | (count << 9)
            | (u16::from(left) << 8)
            | (size.standard_bits() << 6)
            | (u16::from(ir) << 5)
            | (u16::from(kind) << 3)
            | u16::from(dest),
    )))
}

fn encode_sized_ea(
    module: &AsmModule,
    def: SizedEaDef,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    expect_operands(operands, 1, "m68k sized effective-address instruction")?;
    let size = suffix.unwrap_or(Size::Word);
    let ea = encode_ea(module, operand(operands, 0)?, size)?;
    ensure_ea_class(
        &ea,
        def.accepts_destination,
        "m68k sized effective-address operand",
    )?;
    let mut words = vec_from_word(def.base | (size.standard_bits() << 6) | ea.field());
    words.extend(ea.extensions.iter().copied());
    Ok(words)
}

fn encode_imm_ea(
    module: &AsmModule,
    def: ImmEaDef,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    expect_operands(operands, 2, "m68k immediate effective-address instruction")?;
    let size = suffix.unwrap_or(Size::Word);
    let immediate = operand_value(operand(operands, 0)?, "m68k immediate operand")?;
    let ea = encode_ea(module, operand(operands, 1)?, size)?;
    ensure_ea_class(&ea, def.accepts_destination, "m68k immediate destination")?;
    let mut words = vec_from_word(def.base | (size.standard_bits() << 6) | ea.field());
    append_immediate(&mut words, immediate, size, "m68k immediate operand")?;
    words.extend(ea.extensions.iter().copied());
    Ok(words)
}

fn encode_single_ea(
    module: &AsmModule,
    def: SingleEaDef,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    if matches!(def.mnemonic, "nbcd" | "tas") {
        if !matches!(suffix, None | Some(Size::Byte)) {
            return Err(Error::Unsupported("m68k byte effective-address size"));
        }
    } else if def.mnemonic == "pea" {
        ensure_long_or_unsized_suffix(suffix, "m68k pea size")?;
    } else if matches!(def.mnemonic, "jsr" | "jmp") && suffix.is_some() {
        return Err(Error::Unsupported("m68k unsized control instruction"));
    }
    expect_operands(operands, 1, "m68k effective-address instruction")?;
    let ea = encode_ea(module, operand(operands, 0)?, Size::Word)?;
    ensure_ea_class(&ea, def.accepts, "m68k effective-address operand")?;
    let mut words = vec_from_word(def.base | ea.field());
    words.extend(ea.extensions.iter().copied());
    Ok(words)
}

fn encode_reg_ea(
    module: &AsmModule,
    def: RegEaDef,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Vec<u16>> {
    if mnemonic_eq(def.mnemonic, "lea") {
        ensure_long_or_unsized_suffix(suffix, "m68k lea size")?;
    } else {
        ensure_word_suffix(suffix, "m68k register/effective-address size")?;
    }
    expect_operands(operands, 2, "m68k register/effective-address instruction")?;
    let ea = encode_ea(module, operand(operands, 0)?, suffix.unwrap_or(Size::Word))?;
    ensure_ea_class(&ea, def.ea_class, "m68k register/effective-address source")?;
    let reg = register_index(module, operand(operands, 1)?, def.reg_class)?;
    let mut words = vec_from_word(def.base | (u16::from(reg) << 9) | ea.field());
    words.extend(ea.extensions.iter().copied());
    Ok(words)
}

fn encode_adda_suba_cmpa(
    module: &AsmModule,
    mnemonic: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let group = if mnemonic_eq(mnemonic, "adda") {
        0xd000
    } else if mnemonic_eq(mnemonic, "suba") {
        0x9000
    } else if mnemonic_eq(mnemonic, "cmpa") {
        0xb000
    } else {
        return Ok(None);
    };
    let size = suffix.unwrap_or(Size::Word);
    if size == Size::Byte {
        return Err(Error::Unsupported("m68k address arithmetic byte size"));
    }
    expect_operands(operands, 2, "m68k address arithmetic")?;
    let ea = encode_ea(module, operand(operands, 0)?, size)?;
    ensure_ea_class(&ea, EaClass::All, "m68k address arithmetic source")?;
    let reg = register_index(module, operand(operands, 1)?, RegisterClass::Address)?;
    let opmode = if size == Size::Long { 7 } else { 3 };
    let mut words = vec_from_word(group | (u16::from(reg) << 9) | (opmode << 6) | ea.field());
    words.extend(ea.extensions.iter().copied());
    Ok(Some(words))
}

fn encode_binary(
    module: &AsmModule,
    mnemonic: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let Some(def) = BINARY_DEFS
        .iter()
        .find(|def| mnemonic_eq(mnemonic, def.mnemonic))
        .copied()
    else {
        return Ok(None);
    };
    let size = suffix.unwrap_or(Size::Word);
    expect_operands(operands, 2, "m68k binary instruction")?;
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    match def.kind {
        BinaryKind::Compare => {
            let ea = encode_ea(module, first, size)?;
            ensure_ea_class(&ea, EaClass::AnyData, "m68k compare source")?;
            let reg = register_index(module, second, RegisterClass::Data)?;
            let mut words = vec_from_word(
                def.group | (u16::from(reg) << 9) | (size.standard_bits() << 6) | ea.field(),
            );
            words.extend(ea.extensions.iter().copied());
            Ok(Some(words))
        }
        BinaryKind::Eor => {
            let reg = register_index(module, first, RegisterClass::Data)?;
            let ea = encode_ea(module, second, size)?;
            ensure_ea_class(&ea, EaClass::DataAlterable, "m68k eor destination")?;
            let mut words = vec_from_word(
                def.group | (u16::from(reg) << 9) | ((size.standard_bits() + 4) << 6) | ea.field(),
            );
            words.extend(ea.extensions.iter().copied());
            Ok(Some(words))
        }
        BinaryKind::TwoWay => {
            if let Ok(reg) = register_index(module, second, RegisterClass::Data) {
                let ea = encode_ea(module, first, size)?;
                ensure_ea_class(&ea, EaClass::AnyData, "m68k binary source")?;
                let mut words = vec_from_word(
                    def.group | (u16::from(reg) << 9) | (size.standard_bits() << 6) | ea.field(),
                );
                words.extend(ea.extensions.iter().copied());
                return Ok(Some(words));
            }
            let reg = register_index(module, first, RegisterClass::Data)?;
            let ea = encode_ea(module, second, size)?;
            ensure_ea_class(&ea, EaClass::DataAlterable, "m68k binary destination")?;
            let mut words = vec_from_word(
                def.group | (u16::from(reg) << 9) | ((size.standard_bits() + 4) << 6) | ea.field(),
            );
            words.extend(ea.extensions.iter().copied());
            Ok(Some(words))
        }
    }
}

fn encode_x_bcd(
    module: &AsmModule,
    mnemonic: &str,
    suffix: Option<Size>,
    operands: &[Operand],
) -> Result<Option<Vec<u16>>> {
    let base = if mnemonic_eq(mnemonic, "abcd") {
        0xc100
    } else if mnemonic_eq(mnemonic, "sbcd") {
        0x8100
    } else if mnemonic_eq(mnemonic, "addx") {
        0xd100
    } else if mnemonic_eq(mnemonic, "subx") {
        0x9100
    } else {
        return Ok(None);
    };
    let bcd = mnemonic_eq(mnemonic, "abcd") || mnemonic_eq(mnemonic, "sbcd");
    if bcd && !matches!(suffix, None | Some(Size::Byte)) {
        return Err(Error::Unsupported("m68k bcd size"));
    }
    let size = if bcd {
        Size::Byte
    } else {
        suffix.unwrap_or(Size::Word)
    };
    expect_operands(operands, 2, "m68k extend/bcd instruction")?;
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    let (src, dst, memory) = if let (Ok(src), Ok(dst)) = (
        register_index(module, first, RegisterClass::Data),
        register_index(module, second, RegisterClass::Data),
    ) {
        (src, dst, false)
    } else {
        (
            autoupdate_register(module, first, "m68k_predec")?,
            autoupdate_register(module, second, "m68k_predec")?,
            true,
        )
    };
    Ok(Some(vec_from_word(
        base | (u16::from(dst) << 9)
            | (size.standard_bits() << 6)
            | (u16::from(memory) << 3)
            | u16::from(src),
    )))
}

fn decode_move(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let group = (word >> 12) & 0xf;
    let size = match group {
        1 => Size::Byte,
        2 => Size::Long,
        3 => Size::Word,
        _ => return Ok(None),
    };
    let src_mode = ((word >> 3) & 7) as u8;
    let src_reg = (word & 7) as u8;
    let dst_mode = ((word >> 6) & 7) as u8;
    let dst_reg = ((word >> 9) & 7) as u8;
    let Some((src, src_words)) = decode_ea(module, src_mode, src_reg, size, bytes, 1)? else {
        return Ok(None);
    };
    let Some((dst, dst_words)) = decode_ea(module, dst_mode, dst_reg, size, bytes, 1 + src_words)?
    else {
        return Ok(None);
    };
    if size == Size::Byte && src_mode == 1 {
        return Ok(None);
    }
    let len = words_len(1 + src_words + dst_words)?;
    let mnemonic = if dst_mode == 1 {
        if size == Size::Byte {
            return Ok(None);
        }
        sized_mnemonic("movea", size)
    } else {
        let dst_encoded = encode_ea(module, &dst, size)?;
        if ensure_ea_class(
            &dst_encoded,
            EaClass::DataAlterable,
            "m68k move destination",
        )
        .is_err()
        {
            return Ok(None);
        }
        sized_mnemonic("move", size)
    };
    instruction(module, mnemonic, vec![src, dst], bytes, len).map(Some)
}

fn decode_branch(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf000) != 0x6000 {
        return Ok(None);
    }
    let cond = ((word >> 8) & 0xf) as u8;
    let disp8 = (word & 0xff) as u8;
    let (disp, len) = if disp8 == 0 {
        let Some(extension) = read_word(bytes, 1) else {
            return Ok(None);
        };
        (i128::from(i16::from_be_bytes(extension.to_be_bytes())), 4)
    } else {
        (i128::from(i8::from_be_bytes([disp8])), 2)
    };
    instruction(
        module,
        branch_mnemonic(cond),
        vec![Operand::Immediate(Expr::Integer(disp))],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_group_5(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf000) != 0x5000 {
        return Ok(None);
    }
    let cond_or_data = ((word >> 9) & 7) as u8;
    let bit8 = ((word >> 8) & 1) != 0;
    let size_bits = (word >> 6) & 3;
    let mode = ((word >> 3) & 7) as u8;
    let reg = (word & 7) as u8;
    if size_bits == 3 {
        let cond = ((word >> 8) & 0xf) as u8;
        if mode == 1 {
            let Some(extension) = read_word(bytes, 1) else {
                return Ok(None);
            };
            let disp = i128::from(i16::from_be_bytes(extension.to_be_bytes()));
            let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
            return instruction(
                module,
                dbcc_mnemonic(cond),
                vec![reg_operand, Operand::Immediate(Expr::Integer(disp))],
                bytes,
                4,
            )
            .map(Some);
        }
        let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Byte, bytes, 1)? else {
            return Ok(None);
        };
        let encoded = encode_ea(module, &ea, Size::Byte)?;
        if ensure_ea_class(&encoded, EaClass::DataAlterable, "m68k scc destination").is_err() {
            return Ok(None);
        }
        let len = words_len(1 + ea_words)?;
        return instruction(module, scc_mnemonic(cond), vec![ea], bytes, len).map(Some);
    }
    let size = standard_size(size_bits);
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, size, bytes, 1)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, size)?;
    if ensure_ea_class(&encoded, EaClass::Alterable, "m68k quick destination").is_err()
        || (size == Size::Byte && mode == 1)
    {
        return Ok(None);
    }
    let data = if cond_or_data == 0 { 8 } else { cond_or_data };
    let mnemonic = if bit8 { "subq" } else { "addq" };
    let len = words_len(1 + ea_words)?;
    instruction(
        module,
        sized_mnemonic(mnemonic, size),
        vec![Operand::Immediate(Expr::Integer(i128::from(data))), ea],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_moveq(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf100) != 0x7000 {
        return Ok(None);
    }
    let reg = ((word >> 9) & 7) as u8;
    let low = (word & 0xff) as u8;
    let value = i128::from(i8::from_be_bytes([low]));
    let dst = register_operand(module, RegisterClass::Data, reg)?;
    instruction(
        module,
        "moveq",
        vec![Operand::Immediate(Expr::Integer(value)), dst],
        bytes,
        2,
    )
    .map(Some)
}

fn decode_special_imm(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = match word {
        0x003c => "ori.ccr",
        0x007c => "ori.sr",
        0x023c => "andi.ccr",
        0x027c => "andi.sr",
        0x0a3c => "eori.ccr",
        0x0a7c => "eori.sr",
        _ => return Ok(None),
    };
    let Some(imm) = read_word(bytes, 1) else {
        return Ok(None);
    };
    if mnemonic
        .rsplit_once('.')
        .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("ccr"))
        && imm > 0xff
    {
        return Ok(None);
    }
    instruction(
        module,
        mnemonic,
        vec![Operand::Immediate(Expr::Integer(i128::from(imm)))],
        bytes,
        4,
    )
    .map(Some)
}

fn decode_movep(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf038) != 0x0008 {
        return Ok(None);
    }
    let opmode = (word >> 6) & 7;
    if !(4..=7).contains(&opmode) {
        return Ok(None);
    }
    let Some(displacement) = read_word(bytes, 1) else {
        return Ok(None);
    };
    let data = u8::try_from((word >> 9) & 7)
        .ok()
        .ok_or(Error::Malformed("m68k movep"))?;
    let address = u8::try_from(word & 7)
        .ok()
        .ok_or(Error::Malformed("m68k movep"))?;
    let data = register_operand(module, RegisterClass::Data, data)?;
    let displacement = i128::from(i16::from_be_bytes(displacement.to_be_bytes()));
    let memory = memory_with_base(module, address, Some(displacement), None)?;
    let size = if opmode & 1 == 0 {
        Size::Word
    } else {
        Size::Long
    };
    let operands = if opmode < 6 {
        vec![memory, data]
    } else {
        vec![data, memory]
    };
    instruction(module, sized_mnemonic("movep", size), operands, bytes, 4).map(Some)
}

fn decode_special_move(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let fixed = word & 0xffc0;
    if matches!(fixed, 0x40c0 | 0x44c0 | 0x46c0) {
        let mode = u8::try_from((word >> 3) & 7)
            .ok()
            .ok_or(Error::Malformed("m68k special move"))?;
        let reg = u8::try_from(word & 7)
            .ok()
            .ok_or(Error::Malformed("m68k special move"))?;
        let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Word, bytes, 1)? else {
            return Ok(None);
        };
        let encoded = encode_ea(module, &ea, Size::Word)?;
        let operands = match fixed {
            0x40c0 => {
                if ensure_ea_class(
                    &encoded,
                    EaClass::DataAlterable,
                    "m68k move from sr destination",
                )
                .is_err()
                {
                    return Ok(None);
                }
                vec![special_operand(module, "sr")?, ea]
            }
            0x44c0 => {
                if ensure_ea_class(&encoded, EaClass::AnyData, "m68k move to ccr source").is_err() {
                    return Ok(None);
                }
                vec![ea, special_operand(module, "ccr")?]
            }
            _ => {
                debug_assert_eq!(fixed, 0x46c0);
                if ensure_ea_class(&encoded, EaClass::AnyData, "m68k move to sr source").is_err() {
                    return Ok(None);
                }
                vec![ea, special_operand(module, "sr")?]
            }
        };
        return instruction(module, "move.w", operands, bytes, words_len(1 + ea_words)?).map(Some);
    }
    if (word & 0xfff0) == 0x4e60 {
        let index = u8::try_from(word & 7)
            .ok()
            .ok_or(Error::Malformed("m68k move usp"))?;
        let address = register_operand(module, RegisterClass::Address, index)?;
        let usp = special_operand(module, "usp")?;
        let operands = if word & 8 == 0 {
            vec![address, usp]
        } else {
            vec![usp, address]
        };
        return instruction(module, "move", operands, bytes, 2).map(Some);
    }
    Ok(None)
}

fn decode_movem(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xfb80) != 0x4880 {
        return Ok(None);
    }
    let Some(mut mask) = read_word(bytes, 1) else {
        return Ok(None);
    };
    let memory_to_register = word & 0x0400 != 0;
    let size = if word & 0x0040 == 0 {
        Size::Word
    } else {
        Size::Long
    };
    let mode = u8::try_from((word >> 3) & 7)
        .ok()
        .ok_or(Error::Malformed("m68k movem"))?;
    let reg = u8::try_from(word & 7)
        .ok()
        .ok_or(Error::Malformed("m68k movem"))?;
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, size, bytes, 2)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, size)?;
    let legal = if memory_to_register {
        mode == 3
            || (mode != 4
                && ensure_ea_class(&encoded, EaClass::Control, "m68k movem source").is_ok())
    } else {
        mode == 4
            || (mode != 3
                && ensure_ea_class(
                    &encoded,
                    EaClass::ControlAlterable,
                    "m68k movem destination",
                )
                .is_ok())
    };
    if !legal {
        return Ok(None);
    }
    if !memory_to_register && mode == 4 {
        mask = mask.reverse_bits();
    }
    let list = register_list_operand(module, mask)?;
    let operands = if memory_to_register {
        vec![ea, list]
    } else {
        vec![list, ea]
    };
    instruction(
        module,
        sized_mnemonic("movem", size),
        operands,
        bytes,
        words_len(2 + ea_words)?,
    )
    .map(Some)
}

fn decode_cmpm(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf138) != 0xb108 {
        return Ok(None);
    }
    let Some(size) = size_from_standard((word >> 6) & 3) else {
        return Ok(None);
    };
    let src = u8::try_from(word & 7)
        .ok()
        .ok_or(Error::Malformed("m68k cmpm"))?;
    let dst = u8::try_from((word >> 9) & 7)
        .ok()
        .ok_or(Error::Malformed("m68k cmpm"))?;
    let src = register_operand(module, RegisterClass::Address, src)?;
    let dst = register_operand(module, RegisterClass::Address, dst)?;
    let src = target_operand(module, "m68k_postinc", vec![src])?;
    let dst = target_operand(module, "m68k_postinc", vec![dst])?;
    instruction(
        module,
        sized_mnemonic("cmpm", size),
        vec![src, dst],
        bytes,
        2,
    )
    .map(Some)
}

fn decode_exg(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let fixed = word & 0xf1f8;
    let (source_class, destination_class) = match fixed {
        0xc140 => (RegisterClass::Data, RegisterClass::Data),
        0xc148 => (RegisterClass::Address, RegisterClass::Address),
        0xc188 => (RegisterClass::Data, RegisterClass::Address),
        _ => return Ok(None),
    };
    let rx = u8::try_from((word >> 9) & 7)
        .ok()
        .ok_or(Error::Malformed("m68k exg"))?;
    let ry = u8::try_from(word & 7)
        .ok()
        .ok_or(Error::Malformed("m68k exg"))?;
    let rx = register_operand(module, source_class, rx)?;
    let ry = register_operand(module, destination_class, ry)?;
    instruction(module, "exg", vec![rx, ry], bytes, 2).map(Some)
}

fn decode_imm_ea(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(def) = IMM_EA_DEFS
        .iter()
        .find(|def| (word & 0xff00) == def.base)
        .copied()
    else {
        return Ok(None);
    };
    let Some(size) = size_from_standard((word >> 6) & 3) else {
        return Ok(None);
    };
    let mode = ((word >> 3) & 7) as u8;
    let reg = (word & 7) as u8;
    let Some((imm, imm_words)) = decode_immediate(bytes, 1, size) else {
        return Ok(None);
    };
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, size, bytes, 1 + imm_words)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, size)?;
    if ensure_ea_class(
        &encoded,
        def.accepts_destination,
        "m68k immediate destination",
    )
    .is_err()
    {
        return Ok(None);
    }
    let len = words_len(1 + imm_words + ea_words)?;
    instruction(
        module,
        sized_mnemonic(def.mnemonic, size),
        vec![Operand::Immediate(Expr::Integer(imm)), ea],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_bit_op(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let static_form = (word & 0xff00) == 0x0800;
    let dynamic_form = (word & 0x0100) == 0x0100 && (word & 0xf000) == 0x0000;
    if !static_form && !dynamic_form {
        return Ok(None);
    }
    let mnemonic = bit_mnemonic(word & 0x00c0).ok_or(Error::Malformed("m68k bit operation"))?;
    let mode = u8::try_from((word >> 3) & 7)
        .ok()
        .ok_or(Error::Malformed("m68k ea mode"))?;
    let reg = u8::try_from(word & 7)
        .ok()
        .ok_or(Error::Malformed("m68k ea register"))?;
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Byte, bytes, 1)? else {
        return Ok(None);
    };
    if dynamic_form {
        let encoded = encode_ea(module, &ea, Size::Byte)?;
        if ensure_bit_ea(mnemonic, &encoded, true).is_err() {
            return Ok(None);
        }
        let count_reg = ((word >> 9) & 7) as u8;
        let len = words_len(1 + ea_words)?;
        let count = register_operand(module, RegisterClass::Data, count_reg)?;
        return instruction(module, mnemonic, vec![count, ea], bytes, len).map(Some);
    }
    let Some(count) = read_word(bytes, 1) else {
        return Ok(None);
    };
    if count > 0xff {
        return Ok(None);
    }
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Byte, bytes, 2)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, Size::Byte)?;
    if ensure_bit_ea(mnemonic, &encoded, false).is_err() {
        return Ok(None);
    }
    let len = words_len(2 + ea_words)?;
    instruction(
        module,
        mnemonic,
        vec![Operand::Immediate(Expr::Integer(i128::from(count))), ea],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_group_4(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if let Some(decoded) = decode_special_move(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_movem(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_sized_ea(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_single_ea(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_reg_ea(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_misc_register(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    Ok(None)
}

fn decode_sized_ea(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(def) = SIZED_EA_DEFS
        .iter()
        .find(|def| (word & 0xff00) == def.base)
        .copied()
    else {
        return Ok(None);
    };
    let Some(size) = size_from_standard((word >> 6) & 3) else {
        return Ok(None);
    };
    let mode = ((word >> 3) & 7) as u8;
    let reg = (word & 7) as u8;
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, size, bytes, 1)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, size)?;
    if ensure_ea_class(
        &encoded,
        def.accepts_destination,
        "m68k sized effective-address operand",
    )
    .is_err()
    {
        return Ok(None);
    }
    let len = words_len(1 + ea_words)?;
    instruction(
        module,
        sized_mnemonic(def.mnemonic, size),
        vec![ea],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_single_ea(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(def) = SINGLE_EA_DEFS
        .iter()
        .find(|def| (word & 0xffc0) == def.base)
        .copied()
    else {
        return Ok(None);
    };
    let mode = ((word >> 3) & 7) as u8;
    let reg = (word & 7) as u8;
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Word, bytes, 1)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, Size::Word)?;
    if ensure_ea_class(&encoded, def.accepts, "m68k effective-address operand").is_err() {
        return Ok(None);
    }
    let len = words_len(1 + ea_words)?;
    instruction(module, def.mnemonic, vec![ea], bytes, len).map(Some)
}

fn decode_reg_ea(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(def) = REG_EA_DEFS
        .iter()
        .find(|def| (word & 0xf1c0) == def.base)
        .copied()
    else {
        return Ok(None);
    };
    let reg_index = ((word >> 9) & 7) as u8;
    let mode = ((word >> 3) & 7) as u8;
    let reg = (word & 7) as u8;
    let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Word, bytes, 1)? else {
        return Ok(None);
    };
    let encoded = encode_ea(module, &ea, Size::Word)?;
    if ensure_ea_class(
        &encoded,
        def.ea_class,
        "m68k register/effective-address source",
    )
    .is_err()
    {
        return Ok(None);
    }
    let mnemonic = if matches!(def.mnemonic, "chk" | "divu" | "divs" | "mulu" | "muls") {
        sized_mnemonic(def.mnemonic, Size::Word)
    } else {
        def.mnemonic
    };
    let len = words_len(1 + ea_words)?;
    let reg_operand = register_operand(module, def.reg_class, reg_index)?;
    instruction(module, mnemonic, vec![ea, reg_operand], bytes, len).map(Some)
}

fn decode_misc_register(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xfff8) == 0x4840 {
        let reg = (word & 7) as u8;
        let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
        return instruction(module, "swap", vec![reg_operand], bytes, 2).map(Some);
    }
    if (word & 0xfff8) == 0x4880 || (word & 0xfff8) == 0x48c0 {
        let reg = (word & 7) as u8;
        let size = if (word & 0x0040) == 0 {
            Size::Word
        } else {
            Size::Long
        };
        let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
        return instruction(
            module,
            sized_mnemonic("ext", size),
            vec![reg_operand],
            bytes,
            2,
        )
        .map(Some);
    }
    if (word & 0xfff0) == 0x4e40 {
        return instruction(
            module,
            "trap",
            vec![Operand::Immediate(Expr::Integer(i128::from(word & 0xf)))],
            bytes,
            2,
        )
        .map(Some);
    }
    if word == 0x4e72 {
        let Some(imm) = read_word(bytes, 1) else {
            return Ok(None);
        };
        return instruction(
            module,
            "stop",
            vec![Operand::Immediate(Expr::Integer(i128::from(imm)))],
            bytes,
            4,
        )
        .map(Some);
    }
    if (word & 0xfff8) == 0x4e50 {
        let Some(disp) = read_word(bytes, 1) else {
            return Ok(None);
        };
        let reg = (word & 7) as u8;
        let reg_operand = register_operand(module, RegisterClass::Address, reg)?;
        return instruction(
            module,
            "link",
            vec![
                reg_operand,
                Operand::Immediate(Expr::Integer(i128::from(i16::from_be_bytes(
                    disp.to_be_bytes(),
                )))),
            ],
            bytes,
            4,
        )
        .map(Some);
    }
    if (word & 0xfff8) == 0x4e58 {
        let reg = (word & 7) as u8;
        let reg_operand = register_operand(module, RegisterClass::Address, reg)?;
        return instruction(module, "unlk", vec![reg_operand], bytes, 2).map(Some);
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "the four documented binary direction classes share one decode table"
)]
fn decode_binary_groups(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let group = word & 0xf000;
    if let Some(decoded) = decode_cmpm(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_exg(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_add_sub_cmp_address(module, bytes, word, group)? {
        return Ok(Some(decoded));
    }
    if let Some(decoded) = decode_x_bcd(module, bytes, word, group)? {
        return Ok(Some(decoded));
    }
    let reg = ((word >> 9) & 7) as u8;
    let opmode = ((word >> 6) & 7) as u8;
    let mode = ((word >> 3) & 7) as u8;
    let ea_reg = (word & 7) as u8;
    let Some(def) = BINARY_DEFS
        .iter()
        .find(|def| {
            def.group == group
                && matches!(
                    (def.kind, opmode),
                    (BinaryKind::Compare, 0..=2)
                        | (BinaryKind::Eor, 4..=6)
                        | (BinaryKind::TwoWay, 0..=6)
                )
        })
        .copied()
    else {
        return Ok(None);
    };

    match (def.kind, opmode) {
        (BinaryKind::Compare, 0..=2) => {
            let size = size_from_standard(u16::from(opmode))
                .ok_or(Error::Malformed("m68k compare size"))?;
            let Some((ea, ea_words)) = decode_ea(module, mode, ea_reg, size, bytes, 1)? else {
                return Ok(None);
            };
            let encoded = encode_ea(module, &ea, size)?;
            if ensure_ea_class(&encoded, EaClass::AnyData, "m68k compare source").is_err() {
                return Ok(None);
            }
            let len = words_len(1 + ea_words)?;
            let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
            instruction(
                module,
                sized_mnemonic("cmp", size),
                vec![ea, reg_operand],
                bytes,
                len,
            )
            .map(Some)
        }
        (BinaryKind::Eor, 4..=6) => {
            let size = standard_size(u16::from(opmode - 4));
            let Some((ea, ea_words)) = decode_ea(module, mode, ea_reg, size, bytes, 1)? else {
                return Ok(None);
            };
            let encoded = encode_ea(module, &ea, size)?;
            if ensure_ea_class(&encoded, EaClass::DataAlterable, "m68k eor destination").is_err() {
                return Ok(None);
            }
            let len = words_len(1 + ea_words)?;
            let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
            instruction(
                module,
                sized_mnemonic("eor", size),
                vec![reg_operand, ea],
                bytes,
                len,
            )
            .map(Some)
        }
        (BinaryKind::TwoWay, 0..=2) => {
            let size = standard_size(u16::from(opmode));
            let Some((ea, ea_words)) = decode_ea(module, mode, ea_reg, size, bytes, 1)? else {
                return Ok(None);
            };
            let encoded = encode_ea(module, &ea, size)?;
            if ensure_ea_class(&encoded, EaClass::AnyData, "m68k binary source").is_err() {
                return Ok(None);
            }
            let len = words_len(1 + ea_words)?;
            let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
            instruction(
                module,
                sized_mnemonic(def.mnemonic, size),
                vec![ea, reg_operand],
                bytes,
                len,
            )
            .map(Some)
        }
        (BinaryKind::TwoWay, 4..=6) => {
            let size = standard_size(u16::from(opmode - 4));
            let Some((ea, ea_words)) = decode_ea(module, mode, ea_reg, size, bytes, 1)? else {
                return Ok(None);
            };
            let encoded = encode_ea(module, &ea, size)?;
            if ensure_ea_class(&encoded, EaClass::DataAlterable, "m68k binary destination").is_err()
            {
                return Ok(None);
            }
            let ea = if mode == 0 {
                target_operand(module, "m68k_data_ea", vec![ea])?
            } else {
                ea
            };
            let len = words_len(1 + ea_words)?;
            let reg_operand = register_operand(module, RegisterClass::Data, reg)?;
            instruction(
                module,
                sized_mnemonic(def.mnemonic, size),
                vec![reg_operand, ea],
                bytes,
                len,
            )
            .map(Some)
        }
        _ => Ok(None),
    }
}

fn decode_add_sub_cmp_address(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
    group: u16,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = match group {
        0x9000 => "suba",
        0xb000 => "cmpa",
        0xd000 => "adda",
        _ => return Ok(None),
    };
    let opmode = ((word >> 6) & 7) as u8;
    let size = match opmode {
        3 => Size::Word,
        7 => Size::Long,
        _ => return Ok(None),
    };
    let reg = ((word >> 9) & 7) as u8;
    let mode = ((word >> 3) & 7) as u8;
    let ea_reg = (word & 7) as u8;
    let Some((ea, ea_words)) = decode_ea(module, mode, ea_reg, size, bytes, 1)? else {
        return Ok(None);
    };
    let len = words_len(1 + ea_words)?;
    let reg_operand = register_operand(module, RegisterClass::Address, reg)?;
    instruction(
        module,
        sized_mnemonic(mnemonic, size),
        vec![ea, reg_operand],
        bytes,
        len,
    )
    .map(Some)
}

fn decode_x_bcd(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
    group: u16,
) -> Result<Option<(Instruction, usize)>> {
    let opmode = ((word >> 6) & 7) as u8;
    let mode_bit = (word & 0x0008) != 0;
    let (mnemonic, size) = match (group, opmode) {
        (0x8000, 4) if (word & 0x00f0) == 0x0000 => ("sbcd", Size::Byte),
        (0x9000, 4..=6) if (word & 0x0130) == 0x0100 => {
            ("subx", standard_size(u16::from(opmode - 4)))
        }
        (0xc000, 4) if (word & 0x00f0) == 0x0000 => ("abcd", Size::Byte),
        (0xd000, 4..=6) if (word & 0x0130) == 0x0100 => {
            ("addx", standard_size(u16::from(opmode - 4)))
        }
        _ => return Ok(None),
    };
    let src = (word & 7) as u8;
    let dst = ((word >> 9) & 7) as u8;
    let name = if matches!(mnemonic, "addx" | "subx") {
        sized_mnemonic(mnemonic, size)
    } else {
        mnemonic
    };
    let (src_operand, dst_operand) = if mode_bit {
        let src = register_operand(module, RegisterClass::Address, src)?;
        let dst = register_operand(module, RegisterClass::Address, dst)?;
        (
            target_operand(module, "m68k_predec", vec![src])?,
            target_operand(module, "m68k_predec", vec![dst])?,
        )
    } else {
        (
            register_operand(module, RegisterClass::Data, src)?,
            register_operand(module, RegisterClass::Data, dst)?,
        )
    };
    instruction(module, name, vec![src_operand, dst_operand], bytes, 2).map(Some)
}

fn decode_shift(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if (word & 0xf000) != 0xe000 {
        return Ok(None);
    }
    let size_bits = (word >> 6) & 3;
    if size_bits == 3 {
        if word & 0x0800 != 0 {
            return Ok(None);
        }
        let kind = u8::try_from((word >> 9) & 3)
            .ok()
            .ok_or(Error::Malformed("m68k memory shift"))?;
        let left = word & 0x0100 != 0;
        let mode = u8::try_from((word >> 3) & 7)
            .ok()
            .ok_or(Error::Malformed("m68k memory shift"))?;
        let reg = u8::try_from(word & 7)
            .ok()
            .ok_or(Error::Malformed("m68k memory shift"))?;
        let Some((ea, ea_words)) = decode_ea(module, mode, reg, Size::Word, bytes, 1)? else {
            return Ok(None);
        };
        let encoded = encode_ea(module, &ea, Size::Word)?;
        if ensure_ea_class(
            &encoded,
            EaClass::MemoryAlterable,
            "m68k memory shift destination",
        )
        .is_err()
        {
            return Ok(None);
        }
        return instruction(
            module,
            sized_mnemonic(shift_mnemonic(kind, left), Size::Word),
            vec![ea],
            bytes,
            words_len(1 + ea_words)?,
        )
        .map(Some);
    }
    let size = standard_size(size_bits);
    let kind = ((word >> 3) & 3) as u8;
    let left = ((word >> 8) & 1) != 0;
    let ir = ((word >> 5) & 1) != 0;
    let count = ((word >> 9) & 7) as u8;
    let dest = (word & 7) as u8;
    let count_operand = if ir {
        register_operand(module, RegisterClass::Data, count)?
    } else {
        Operand::Immediate(Expr::Integer(i128::from(if count == 0 {
            8
        } else {
            count
        })))
    };
    let dest_operand = register_operand(module, RegisterClass::Data, dest)?;
    instruction(
        module,
        sized_mnemonic(shift_mnemonic(kind, left), size),
        vec![count_operand, dest_operand],
        bytes,
        2,
    )
    .map(Some)
}

fn decode_ea(
    module: &mut AsmModule,
    mode: u8,
    reg: u8,
    size: Size,
    bytes: &[u8],
    word_offset: usize,
) -> Result<Option<(Operand, usize)>> {
    match mode {
        0 => Ok(Some((
            register_operand(module, RegisterClass::Data, reg)?,
            0,
        ))),
        1 => Ok(Some((
            register_operand(module, RegisterClass::Address, reg)?,
            0,
        ))),
        2 => Ok(Some((memory_with_base(module, reg, None, None)?, 0))),
        3 => {
            let reg_operand = register_operand(module, RegisterClass::Address, reg)?;
            Ok(Some((
                target_operand(module, "m68k_postinc", vec![reg_operand])?,
                0,
            )))
        }
        4 => {
            let reg_operand = register_operand(module, RegisterClass::Address, reg)?;
            Ok(Some((
                target_operand(module, "m68k_predec", vec![reg_operand])?,
                0,
            )))
        }
        5 => {
            let Some(word) = read_word(bytes, word_offset) else {
                return Ok(None);
            };
            let displacement = i128::from(i16::from_be_bytes(word.to_be_bytes()));
            let operand = memory_with_base(module, reg, Some(displacement), None)?;
            Ok(Some((operand, 1)))
        }
        6 => {
            let Some(extension) = read_word(bytes, word_offset) else {
                return Ok(None);
            };
            if extension & 0x0700 != 0 {
                return Ok(None);
            }
            let index_class = if (extension & 0x8000) == 0 {
                RegisterClass::Data
            } else {
                RegisterClass::Address
            };
            let index_reg = u8::try_from((extension >> 12) & 7)
                .ok()
                .ok_or(Error::Malformed("m68k index register"))?;
            let displacement_byte = u8::try_from(extension & 0xff)
                .ok()
                .ok_or(Error::Malformed("m68k displacement"))?;
            let base = register_operand(module, RegisterClass::Address, reg)?;
            let index = register_operand(module, index_class, index_reg)?;
            let displacement = i128::from(i8::from_be_bytes([displacement_byte]));
            let displacement = Operand::Expression(Expr::Integer(displacement));
            let kind = if extension & 0x0800 == 0 {
                "m68k_index_w"
            } else {
                "m68k_index_l"
            };
            let operand = target_operand(module, kind, vec![base, index, displacement])?;
            Ok(Some((operand, 1)))
        }
        7 => decode_mode_7_ea(module, reg, size, bytes, word_offset),
        _ => Ok(None),
    }
}

fn decode_mode_7_ea(
    module: &mut AsmModule,
    reg: u8,
    size: Size,
    bytes: &[u8],
    word_offset: usize,
) -> Result<Option<(Operand, usize)>> {
    match reg {
        0 => {
            let Some(word) = read_word(bytes, word_offset) else {
                return Ok(None);
            };
            let value = Operand::Expression(Expr::Integer(i128::from(word)));
            let operand = target_operand(module, "m68k_abs_w", vec![value])?;
            Ok(Some((operand, 1)))
        }
        1 => {
            let Some(value) = read_long(bytes, word_offset) else {
                return Ok(None);
            };
            let value = Operand::Expression(Expr::Integer(i128::from(value)));
            let operand = target_operand(module, "m68k_abs_l", vec![value])?;
            Ok(Some((operand, 2)))
        }
        2 => {
            let Some(word) = read_word(bytes, word_offset) else {
                return Ok(None);
            };
            let displacement = i128::from(i16::from_be_bytes(word.to_be_bytes()));
            let value = Operand::Expression(Expr::Integer(displacement));
            let operand = target_operand(module, "m68k_pcdisp", vec![value])?;
            Ok(Some((operand, 1)))
        }
        3 => {
            let Some(extension) = read_word(bytes, word_offset) else {
                return Ok(None);
            };
            if extension & 0x0700 != 0 {
                return Ok(None);
            }
            let index_class = if (extension & 0x8000) == 0 {
                RegisterClass::Data
            } else {
                RegisterClass::Address
            };
            let index_reg = u8::try_from((extension >> 12) & 7)
                .ok()
                .ok_or(Error::Malformed("m68k index register"))?;
            let displacement_byte = u8::try_from(extension & 0xff)
                .ok()
                .ok_or(Error::Malformed("m68k displacement"))?;
            let index_operand = register_operand(module, index_class, index_reg)?;
            let displacement = i128::from(i8::from_be_bytes([displacement_byte]));
            let value = Operand::Expression(Expr::Integer(displacement));
            let kind = if extension & 0x0800 == 0 {
                "m68k_pcindex_w"
            } else {
                "m68k_pcindex_l"
            };
            let operand = target_operand(module, kind, vec![value, index_operand])?;
            Ok(Some((operand, 1)))
        }
        4 => Ok(decode_immediate(bytes, word_offset, size)
            .map(|(value, words)| (Operand::Immediate(Expr::Integer(value)), words))),
        _ => Ok(None),
    }
}

fn encode_ea(module: &AsmModule, operand: &Operand, size: Size) -> Result<EncodedEa> {
    match operand {
        Operand::Register(register) => {
            let (class, index) = register_parts(module, register)?;
            Ok(EncodedEa {
                mode: u8::from(class != RegisterClass::Data),
                reg: index,
                extensions: Vec::new(),
            })
        }
        Operand::Memory(memory) => encode_memory_ea(module, memory),
        Operand::Immediate(expr) => {
            let mut extensions = Vec::new();
            append_immediate(
                &mut extensions,
                expr_value(expr)?,
                size,
                "m68k immediate ea",
            )?;
            Ok(EncodedEa {
                mode: 7,
                reg: 4,
                extensions,
            })
        }
        Operand::Expression(expr) => {
            let value = expr_value(expr)?;
            Ok(EncodedEa {
                mode: 7,
                reg: 1,
                extensions: long_words(value, "m68k absolute long")?,
            })
        }
        Operand::TargetSpecific { kind, fields } => encode_target_ea(module, *kind, fields, size),
        _ => Err(Error::Malformed("m68k effective address operand")),
    }
}

fn encode_memory_ea(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedEa> {
    match (&memory.base, &memory.index) {
        (Some(base), None) => {
            let (class, reg) = register_parts(module, base)?;
            if class != RegisterClass::Address {
                return Err(Error::Malformed("m68k memory base register"));
            }
            match &memory.displacement {
                None => Ok(EncodedEa {
                    mode: 2,
                    reg,
                    extensions: Vec::new(),
                }),
                Some(displacement) => Ok(EncodedEa {
                    mode: 5,
                    reg,
                    extensions: vec![signed_word(
                        expr_value(displacement)?,
                        "m68k memory displacement",
                    )?],
                }),
            }
        }
        (Some(base), Some(index)) => {
            if memory.scale != 1 {
                return Err(Error::Unsupported("m68k scaled index"));
            }
            let (base_class, base_reg) = register_parts(module, base)?;
            if base_class != RegisterClass::Address {
                return Err(Error::Malformed("m68k memory base register"));
            }
            let (index_class, index_reg) = register_parts(module, index)?;
            let displacement = match &memory.displacement {
                Some(expr) => expr_value(expr)?,
                None => 0,
            };
            let disp = masked_integer(displacement, 8, "m68k indexed displacement")?;
            let class_bit = if index_class == RegisterClass::Data {
                0
            } else {
                0x8000
            };
            let extension = class_bit | (u16::from(index_reg) << 12) | 0x0800 | disp;
            Ok(EncodedEa {
                mode: 6,
                reg: base_reg,
                extensions: vec![extension],
            })
        }
        (None, None) => {
            let Some(displacement) = &memory.displacement else {
                return Err(Error::Malformed("m68k absolute memory operand"));
            };
            Ok(EncodedEa {
                mode: 7,
                reg: 1,
                extensions: long_words(expr_value(displacement)?, "m68k absolute long")?,
            })
        }
        (None, Some(_)) => Err(Error::Malformed("m68k memory index without base")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "all structured MC68000 effective-address shapes are kept in one dispatcher"
)]
fn encode_target_ea(
    module: &AsmModule,
    kind: stratum_asm::Symbol,
    fields: &[Operand],
    size: Size,
) -> Result<EncodedEa> {
    let kind = module.resolve(kind)?;
    if matches_kind(kind, &["m68k_postinc", "postinc"]) {
        expect_operands(fields, 1, "m68k postincrement")?;
        return Ok(EncodedEa {
            mode: 3,
            reg: register_index(module, operand(fields, 0)?, RegisterClass::Address)?,
            extensions: Vec::new(),
        });
    }
    if matches_kind(kind, &["m68k_data_ea", "data_ea"]) {
        expect_operands(fields, 1, "m68k data-register effective address")?;
        return Ok(EncodedEa {
            mode: 0,
            reg: register_index(module, operand(fields, 0)?, RegisterClass::Data)?,
            extensions: Vec::new(),
        });
    }
    if matches_kind(kind, &["m68k_predec", "predec"]) {
        expect_operands(fields, 1, "m68k predecrement")?;
        return Ok(EncodedEa {
            mode: 4,
            reg: register_index(module, operand(fields, 0)?, RegisterClass::Address)?,
            extensions: Vec::new(),
        });
    }
    if matches_kind(kind, &["m68k_abs_w", "abs.w", "abs_w"]) {
        expect_operands(fields, 1, "m68k absolute short")?;
        return Ok(EncodedEa {
            mode: 7,
            reg: 0,
            extensions: vec![operand_word(operand(fields, 0)?, "m68k absolute short")?],
        });
    }
    if matches_kind(kind, &["m68k_abs_l", "abs.l", "abs_l"]) {
        expect_operands(fields, 1, "m68k absolute long")?;
        let value = operand_value(operand(fields, 0)?, "m68k absolute long")?;
        let extensions = long_words(value, "m68k absolute long")?;
        return Ok(EncodedEa {
            mode: 7,
            reg: 1,
            extensions,
        });
    }
    if matches_kind(kind, &["m68k_pcdisp", "pcdisp", "pc.w"]) {
        expect_operands(fields, 1, "m68k pc displacement")?;
        let displacement = operand_value(operand(fields, 0)?, "m68k pc displacement")?;
        let extension = signed_word(displacement, "m68k pc displacement")?;
        return Ok(EncodedEa {
            mode: 7,
            reg: 2,
            extensions: vec![extension],
        });
    }
    if matches_kind(
        kind,
        &["m68k_index_w", "m68k_index_l", "index.w", "index.l"],
    ) {
        expect_operands(fields, 3, "m68k indexed address")?;
        let base = register_index(module, operand(fields, 0)?, RegisterClass::Address)?;
        let (index_class, index_reg) = register_parts_from_operand(module, operand(fields, 1)?)?;
        let displacement = operand_value(operand(fields, 2)?, "m68k index displacement")?;
        let disp = masked_integer(displacement, 8, "m68k index displacement")?;
        let class_bit = if index_class == RegisterClass::Data {
            0
        } else {
            0x8000
        };
        let size_bit = u16::from(matches_kind(kind, &["m68k_index_l", "index.l"])) << 11;
        return Ok(EncodedEa {
            mode: 6,
            reg: base,
            extensions: vec![class_bit | (u16::from(index_reg) << 12) | size_bit | disp],
        });
    }
    if matches_kind(
        kind,
        &[
            "m68k_pcindex",
            "pcindex",
            "m68k_pcindex_w",
            "m68k_pcindex_l",
            "pcindex.w",
            "pcindex.l",
        ],
    ) {
        expect_operands(fields, 2, "m68k pc index")?;
        let (index_class, index_reg) = register_parts_from_operand(module, operand(fields, 1)?)?;
        let displacement = operand_value(operand(fields, 0)?, "m68k pc index displacement")?;
        let disp = masked_integer(displacement, 8, "m68k pc index displacement")?;
        let class_bit = if index_class == RegisterClass::Data {
            0
        } else {
            0x8000
        };
        let word_sized = matches_kind(kind, &["m68k_pcindex_w", "pcindex.w"]);
        let size_bit = u16::from(!word_sized) << 11;
        return Ok(EncodedEa {
            mode: 7,
            reg: 3,
            extensions: vec![class_bit | (u16::from(index_reg) << 12) | size_bit | disp],
        });
    }
    if matches_kind(kind, &["m68k_imm", "imm"]) {
        expect_operands(fields, 1, "m68k immediate")?;
        let mut extensions = Vec::new();
        let value = operand_value(operand(fields, 0)?, "m68k immediate")?;
        append_immediate(&mut extensions, value, size, "m68k immediate")?;
        return Ok(EncodedEa {
            mode: 7,
            reg: 4,
            extensions,
        });
    }
    Err(Error::Malformed("m68k target effective address"))
}

fn named_operand(module: &AsmModule, operand: &Operand, expected: &str) -> Result<bool> {
    match operand {
        Operand::Opaque(name) | Operand::ConditionCode(name) => {
            Ok(module.resolve(*name)?.eq_ignore_ascii_case(expected))
        }
        _ => Ok(false),
    }
}

fn special_operand(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Opaque(module.intern(name)?))
}

fn ensure_word_suffix(suffix: Option<Size>, what: &'static str) -> Result<()> {
    if matches!(suffix, None | Some(Size::Word)) {
        Ok(())
    } else {
        Err(Error::Unsupported(what))
    }
}

fn ensure_long_or_unsized_suffix(suffix: Option<Size>, what: &'static str) -> Result<()> {
    if matches!(suffix, None | Some(Size::Long)) {
        Ok(())
    } else {
        Err(Error::Unsupported(what))
    }
}

fn words_with_ea(opcode: u16, ea: &EncodedEa) -> Vec<u16> {
    let mut words = vec_from_word(opcode);
    words.extend(ea.extensions.iter().copied());
    words
}

fn movep_memory(module: &AsmModule, operand: &Operand) -> Result<(u8, i128)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("m68k movep memory operand"));
    };
    let base = memory
        .base
        .ok_or(Error::Malformed("m68k movep address register"))?;
    let address = register_parts(module, &base)?;
    if address.0 != RegisterClass::Address || memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Malformed("m68k movep memory operand"));
    }
    let displacement = memory.displacement.as_ref().map_or(Ok(0), expr_value)?;
    Ok((address.1, displacement))
}

fn register_list_mask(module: &AsmModule, operand: &Operand) -> Result<Option<u16>> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Ok(None);
    };
    if !matches_kind(module.resolve(*kind)?, &["m68k_reglist", "reglist"]) {
        return Ok(None);
    }
    let mut mask = 0_u16;
    for field in fields {
        let (class, index) = register_parts_from_operand(module, field)?;
        let bit = u32::from(index)
            + if class == RegisterClass::Address {
                8
            } else {
                0
            };
        mask |= 1_u16
            .checked_shl(bit)
            .ok_or(Error::ValueOutOfRange("m68k movem register list"))?;
    }
    Ok(Some(mask))
}

fn register_list_operand(module: &mut AsmModule, mask: u16) -> Result<Operand> {
    let mut fields = Vec::new();
    for bit in 0_u8..16 {
        if mask & (1_u16 << bit) == 0 {
            continue;
        }
        let (class, index) = if bit < 8 {
            (RegisterClass::Data, bit)
        } else {
            (RegisterClass::Address, bit - 8)
        };
        fields.push(register_operand(module, class, index)?);
    }
    target_operand(module, "m68k_reglist", fields)
}

fn autoupdate_register(module: &AsmModule, value: &Operand, expected: &str) -> Result<u8> {
    let Operand::TargetSpecific { kind, fields } = value else {
        return Err(Error::Malformed("m68k autoupdate operand"));
    };
    if !module.resolve(*kind)?.eq_ignore_ascii_case(expected) {
        return Err(Error::Malformed("m68k autoupdate operand"));
    }
    expect_operands(fields, 1, "m68k autoupdate operand")?;
    register_index(module, operand(fields, 0)?, RegisterClass::Address)
}

fn ensure_ea_class(ea: &EncodedEa, class: EaClass, what: &'static str) -> Result<()> {
    let ok = match class {
        EaClass::All => matches!(ea.mode, 0..=6) || matches!((ea.mode, ea.reg), (7, 0..=4)),
        EaClass::AnyData => {
            matches!(ea.mode, 0 | 2 | 3 | 4 | 5 | 6) || matches!((ea.mode, ea.reg), (7, 0..=4))
        }
        EaClass::DataNoImmediate => {
            matches!(ea.mode, 0 | 2 | 3 | 4 | 5 | 6) || matches!((ea.mode, ea.reg), (7, 0..=3))
        }
        EaClass::Alterable => matches!(ea.mode, 0..=6) || matches!((ea.mode, ea.reg), (7, 0 | 1)),
        EaClass::DataAlterable => {
            matches!(ea.mode, 0 | 2 | 3 | 4 | 5 | 6) || matches!((ea.mode, ea.reg), (7, 0 | 1))
        }
        EaClass::MemoryAlterable => {
            matches!(ea.mode, 2..=6) || matches!((ea.mode, ea.reg), (7, 0 | 1))
        }
        EaClass::Control => matches!(ea.mode, 2 | 5 | 6) || matches!((ea.mode, ea.reg), (7, 0..=3)),
        EaClass::ControlAlterable => {
            matches!(ea.mode, 2 | 5 | 6) || matches!((ea.mode, ea.reg), (7, 0 | 1))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Unsupported(what))
    }
}

fn ensure_register_ea(ea: &EncodedEa, class: RegisterClass, what: &'static str) -> Result<()> {
    let expected_mode = u8::from(class != RegisterClass::Data);
    if ea.mode == expected_mode {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn ensure_bit_ea(mnemonic: &str, ea: &EncodedEa, dynamic: bool) -> Result<()> {
    if mnemonic_eq(mnemonic, "btst") {
        ensure_ea_class(
            ea,
            if dynamic {
                EaClass::AnyData
            } else {
                EaClass::DataNoImmediate
            },
            "m68k bit test operand",
        )
    } else {
        ensure_ea_class(ea, EaClass::DataAlterable, "m68k bit operand")
    }
}

fn append_immediate(
    words: &mut Vec<u16>,
    value: i128,
    size: Size,
    what: &'static str,
) -> Result<()> {
    match size {
        Size::Byte | Size::Word => words.push(masked_integer(value, size.bits(), what)?),
        Size::Long => words.extend(long_words(value, what)?.iter().copied()),
    }
    Ok(())
}

fn decode_immediate(bytes: &[u8], word_offset: usize, size: Size) -> Option<(i128, usize)> {
    match size {
        Size::Byte => {
            let word = read_word(bytes, word_offset)?;
            (word <= 0xff).then_some((i128::from(word), 1))
        }
        Size::Word => {
            let word = read_word(bytes, word_offset)?;
            Some((i128::from(word), 1))
        }
        Size::Long => {
            let value = read_long(bytes, word_offset)?;
            Some((i128::from(value), 2))
        }
    }
}

fn words_to_bytes(words: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len().saturating_mul(2));
    for word in words {
        bytes.extend(word.to_be_bytes());
    }
    bytes
}

fn raw_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<(Instruction, usize)> {
    instruction(
        module,
        "insn",
        vec![Operand::Immediate(Expr::Integer(i128::from(word)))],
        bytes,
        2,
    )
}

fn instruction(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let symbol = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, symbol);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("m68k instruction length"))?
            .to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

fn register(module: &mut AsmModule, class: RegisterClass, index: u8) -> Result<Register> {
    if index > 7 {
        return Err(Error::ValueOutOfRange("m68k register"));
    }
    let name = match class {
        RegisterClass::Data => format!("d{index}"),
        RegisterClass::Address if index == 7 => "sp".into(),
        RegisterClass::Address => format!("a{index}"),
    };
    let class_name = match class {
        RegisterClass::Data => "data",
        RegisterClass::Address => "address",
    };
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class_name)?),
        index: Some(u16::from(index)),
    })
}

fn register_operand(module: &mut AsmModule, class: RegisterClass, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register(module, class, index)?))
}

fn memory_with_base(
    module: &mut AsmModule,
    base_reg: u8,
    displacement: Option<i128>,
    index: Option<Register>,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, RegisterClass::Address, base_reg)?);
    memory.index = index;
    memory.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn target_operand(module: &mut AsmModule, kind: &str, fields: Vec<Operand>) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields,
    })
}

fn register_index(module: &AsmModule, operand: &Operand, class: RegisterClass) -> Result<u8> {
    let (actual, index) = register_parts_from_operand(module, operand)?;
    if actual == class {
        Ok(index)
    } else {
        Err(Error::Malformed("m68k register class"))
    }
}

fn register_parts_from_operand(
    module: &AsmModule,
    operand: &Operand,
) -> Result<(RegisterClass, u8)> {
    match operand {
        Operand::Register(register) => register_parts(module, register),
        _ => Err(Error::Malformed("m68k register operand")),
    }
}

fn register_parts(module: &AsmModule, register: &Register) -> Result<(RegisterClass, u8)> {
    let name = module.resolve(register.name)?;
    if let Some((class, index)) = register_name_parts(name) {
        return Ok((class, index));
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = register_class_name(module.resolve(class)?)
            .ok_or(Error::Malformed("m68k register class"))?;
        if index <= 7 {
            let index = u8::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("m68k register"))?;
            return Ok((class, index));
        }
    }
    Err(Error::Malformed("m68k register"))
}

fn register_name_parts(name: &str) -> Option<(RegisterClass, u8)> {
    if name.eq_ignore_ascii_case("sp") || name.eq_ignore_ascii_case("a7") {
        return Some((RegisterClass::Address, 7));
    }
    let mut chars = name.chars();
    let prefix = chars.next()?;
    let digit = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let index = digit.to_digit(10)?;
    let index = u8::try_from(index).ok()?;
    if index > 7 {
        return None;
    }
    match prefix {
        'd' | 'D' => Some((RegisterClass::Data, index)),
        'a' | 'A' => Some((RegisterClass::Address, index)),
        _ => None,
    }
}

fn register_class_name(name: &str) -> Option<RegisterClass> {
    if matches_kind(name, &["data", "d", "dreg", "drd", "gpr"]) {
        Some(RegisterClass::Data)
    } else if matches_kind(name, &["address", "a", "areg", "ard"]) {
        Some(RegisterClass::Address)
    } else {
        None
    }
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr),
        _ => Err(Error::Malformed(what)),
    }
}

fn operand_word(operand: &Operand, what: &'static str) -> Result<u16> {
    masked_integer(operand_value(operand, what)?, 16, what)
}

fn expr_value(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("m68k symbolic expression")),
    }
}

fn masked_integer(value: i128, bits: u8, what: &'static str) -> Result<u16> {
    let max = (1_i128 << bits) - 1;
    let min = -(1_i128 << (bits - 1));
    if value < min || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = max;
    let masked = value & mask;
    u16::try_from(masked)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn masked_unsigned(value: i128, bits: u8, what: &'static str) -> Result<u16> {
    let max = (1_i128 << bits) - 1;
    if value < 0 || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    u16::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn signed_word(value: i128, what: &'static str) -> Result<u16> {
    let min = i128::from(i16::MIN);
    let max = i128::from(i16::MAX);
    if value < min || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let value = i16::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    Ok(u16::from_be_bytes(value.to_be_bytes()))
}

fn long_words(value: i128, what: &'static str) -> Result<Vec<u16>> {
    let max = (1_i128 << 32) - 1;
    let min = -(1_i128 << 31);
    if value < min || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let masked = u32::try_from(value & max)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    Ok(vec![
        u16::try_from(masked >> 16)
            .ok()
            .ok_or(Error::ValueOutOfRange(what))?,
        u16::try_from(masked & 0xffff)
            .ok()
            .ok_or(Error::ValueOutOfRange(what))?,
    ])
}

fn read_word(bytes: &[u8], word_offset: usize) -> Option<u16> {
    let start = word_offset.checked_mul(2)?;
    let end = start.checked_add(2)?;
    let raw = bytes.get(start..end)?;
    Some(u16::from_be_bytes(<[u8; 2]>::try_from(raw).ok()?))
}

fn read_long(bytes: &[u8], word_offset: usize) -> Option<u32> {
    let start = word_offset.checked_mul(2)?;
    let end = start.checked_add(4)?;
    let raw = bytes.get(start..end)?;
    Some(u32::from_be_bytes(<[u8; 4]>::try_from(raw).ok()?))
}

fn words_len(words: usize) -> Result<usize> {
    words
        .checked_mul(2)
        .ok_or(Error::ValueOutOfRange("m68k instruction length"))
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("m68k missing operand"))
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn vec_from_word(word: u16) -> Vec<u16> {
    vec![word]
}

fn split_size_suffix(mnemonic: &str) -> (&str, Option<Size>) {
    if let Some(base) = mnemonic
        .strip_suffix(".b")
        .or_else(|| mnemonic.strip_suffix(".B"))
    {
        (base, Some(Size::Byte))
    } else if let Some(base) = mnemonic
        .strip_suffix(".w")
        .or_else(|| mnemonic.strip_suffix(".W"))
    {
        (base, Some(Size::Word))
    } else if let Some(base) = mnemonic
        .strip_suffix(".l")
        .or_else(|| mnemonic.strip_suffix(".L"))
    {
        (base, Some(Size::Long))
    } else {
        (mnemonic, None)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive size-suffix lookup table is clearest as one match"
)]
fn sized_mnemonic(base: &'static str, size: Size) -> &'static str {
    match (base, size) {
        ("move", Size::Byte) => "move.b",
        ("move", Size::Word) => "move.w",
        ("move", Size::Long) => "move.l",
        ("movea", Size::Word) => "movea.w",
        ("movea", Size::Long) => "movea.l",
        ("add", Size::Byte) => "add.b",
        ("add", Size::Word) => "add.w",
        ("add", Size::Long) => "add.l",
        ("adda", Size::Word) => "adda.w",
        ("adda", Size::Long) => "adda.l",
        ("addi", Size::Byte) => "addi.b",
        ("addi", Size::Word) => "addi.w",
        ("addi", Size::Long) => "addi.l",
        ("addq", Size::Byte) => "addq.b",
        ("addq", Size::Word) => "addq.w",
        ("addq", Size::Long) => "addq.l",
        ("addx", Size::Byte) => "addx.b",
        ("addx", Size::Word) => "addx.w",
        ("addx", Size::Long) => "addx.l",
        ("and", Size::Byte) => "and.b",
        ("and", Size::Word) => "and.w",
        ("and", Size::Long) => "and.l",
        ("andi", Size::Byte) => "andi.b",
        ("andi", Size::Word) => "andi.w",
        ("andi", Size::Long) => "andi.l",
        ("asr", Size::Byte) => "asr.b",
        ("asr", Size::Word) => "asr.w",
        ("asr", Size::Long) => "asr.l",
        ("asl", Size::Byte) => "asl.b",
        ("asl", Size::Word) => "asl.w",
        ("asl", Size::Long) => "asl.l",
        ("btst", _) => "btst",
        ("chk", Size::Word) => "chk.w",
        ("clr", Size::Byte) => "clr.b",
        ("clr", Size::Word) => "clr.w",
        ("clr", Size::Long) => "clr.l",
        ("cmp", Size::Byte) => "cmp.b",
        ("cmp", Size::Word) => "cmp.w",
        ("cmp", Size::Long) => "cmp.l",
        ("cmpa", Size::Word) => "cmpa.w",
        ("cmpa", Size::Long) => "cmpa.l",
        ("cmpi", Size::Byte) => "cmpi.b",
        ("cmpi", Size::Word) => "cmpi.w",
        ("cmpi", Size::Long) => "cmpi.l",
        ("cmpm", Size::Byte) => "cmpm.b",
        ("cmpm", Size::Word) => "cmpm.w",
        ("cmpm", Size::Long) => "cmpm.l",
        ("divs", Size::Word) => "divs.w",
        ("divu", Size::Word) => "divu.w",
        ("eor", Size::Byte) => "eor.b",
        ("eor", Size::Word) => "eor.w",
        ("eor", Size::Long) => "eor.l",
        ("eori", Size::Byte) => "eori.b",
        ("eori", Size::Word) => "eori.w",
        ("eori", Size::Long) => "eori.l",
        ("ext", Size::Word) => "ext.w",
        ("ext", Size::Long) => "ext.l",
        ("lsl", Size::Byte) => "lsl.b",
        ("lsl", Size::Word) => "lsl.w",
        ("lsl", Size::Long) => "lsl.l",
        ("lsr", Size::Byte) => "lsr.b",
        ("lsr", Size::Word) => "lsr.w",
        ("lsr", Size::Long) => "lsr.l",
        ("muls", Size::Word) => "muls.w",
        ("mulu", Size::Word) => "mulu.w",
        ("movem", Size::Word) => "movem.w",
        ("movem", Size::Long) => "movem.l",
        ("movep", Size::Word) => "movep.w",
        ("movep", Size::Long) => "movep.l",
        ("neg", Size::Byte) => "neg.b",
        ("neg", Size::Word) => "neg.w",
        ("neg", Size::Long) => "neg.l",
        ("negx", Size::Byte) => "negx.b",
        ("negx", Size::Word) => "negx.w",
        ("negx", Size::Long) => "negx.l",
        ("not", Size::Byte) => "not.b",
        ("not", Size::Word) => "not.w",
        ("not", Size::Long) => "not.l",
        ("or", Size::Byte) => "or.b",
        ("or", Size::Word) => "or.w",
        ("or", Size::Long) => "or.l",
        ("ori", Size::Byte) => "ori.b",
        ("ori", Size::Word) => "ori.w",
        ("ori", Size::Long) => "ori.l",
        ("rol", Size::Byte) => "rol.b",
        ("rol", Size::Word) => "rol.w",
        ("rol", Size::Long) => "rol.l",
        ("ror", Size::Byte) => "ror.b",
        ("ror", Size::Word) => "ror.w",
        ("ror", Size::Long) => "ror.l",
        ("roxl", Size::Byte) => "roxl.b",
        ("roxl", Size::Word) => "roxl.w",
        ("roxl", Size::Long) => "roxl.l",
        ("roxr", Size::Byte) => "roxr.b",
        ("roxr", Size::Word) => "roxr.w",
        ("roxr", Size::Long) => "roxr.l",
        ("sub", Size::Byte) => "sub.b",
        ("sub", Size::Word) => "sub.w",
        ("sub", Size::Long) => "sub.l",
        ("suba", Size::Word) => "suba.w",
        ("suba", Size::Long) => "suba.l",
        ("subi", Size::Byte) => "subi.b",
        ("subi", Size::Word) => "subi.w",
        ("subi", Size::Long) => "subi.l",
        ("subq", Size::Byte) => "subq.b",
        ("subq", Size::Word) => "subq.w",
        ("subq", Size::Long) => "subq.l",
        ("subx", Size::Byte) => "subx.b",
        ("subx", Size::Word) => "subx.w",
        ("subx", Size::Long) => "subx.l",
        ("tst", Size::Byte) => "tst.b",
        ("tst", Size::Word) => "tst.w",
        ("tst", Size::Long) => "tst.l",
        _ => base,
    }
}

fn size_from_standard(bits: u16) -> Option<Size> {
    match bits {
        0 => Some(Size::Byte),
        1 => Some(Size::Word),
        2 => Some(Size::Long),
        _ => None,
    }
}

const fn standard_size(bits: u16) -> Size {
    match bits {
        0 => Size::Byte,
        1 => Size::Word,
        _ => Size::Long,
    }
}

fn mnemonic_eq(actual: &str, expected: &str) -> bool {
    actual.eq_ignore_ascii_case(expected)
}

fn matches_kind(actual: &str, expected: &[&str]) -> bool {
    expected
        .iter()
        .any(|expected| actual.eq_ignore_ascii_case(expected))
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".word", ".inst"])
}

fn branch_short(value: i128) -> Result<u8> {
    if value == 0 || value < i128::from(i8::MIN) || value > i128::from(i8::MAX) {
        return Err(Error::ValueOutOfRange("m68k branch displacement"));
    }
    Ok(i8::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange("m68k branch displacement"))?
        .to_be_bytes()[0])
}

fn branch_condition(mnemonic: &str) -> Option<u8> {
    condition_code(mnemonic, "b", &["bra", "bsr"])
}

fn scc_condition(mnemonic: &str) -> Option<u8> {
    condition_code(mnemonic, "s", &["st", "sf"])
}

fn dbcc_condition(mnemonic: &str) -> Option<u8> {
    if mnemonic.eq_ignore_ascii_case("dbra") {
        return Some(1);
    }
    condition_code(mnemonic, "db", &["dbt", "dbf", "dbra"])
}

fn condition_code(mnemonic: &str, prefix: &str, special: &[&str]) -> Option<u8> {
    if mnemonic.eq_ignore_ascii_case(special.first().copied().unwrap_or("")) {
        return Some(0);
    }
    if mnemonic.eq_ignore_ascii_case(special.get(1).copied().unwrap_or("")) {
        return Some(1);
    }
    let suffix = mnemonic.strip_prefix(prefix)?;
    match suffix.to_ascii_lowercase().as_str() {
        "hi" => Some(2),
        "ls" => Some(3),
        "cc" | "hs" => Some(4),
        "cs" | "lo" => Some(5),
        "ne" => Some(6),
        "eq" => Some(7),
        "vc" => Some(8),
        "vs" => Some(9),
        "pl" => Some(10),
        "mi" => Some(11),
        "ge" => Some(12),
        "lt" => Some(13),
        "gt" => Some(14),
        "le" => Some(15),
        _ => None,
    }
}

fn branch_mnemonic(cond: u8) -> &'static str {
    match cond {
        0 => "bra",
        1 => "bsr",
        2 => "bhi",
        3 => "bls",
        4 => "bcc",
        5 => "bcs",
        6 => "bne",
        7 => "beq",
        8 => "bvc",
        9 => "bvs",
        10 => "bpl",
        11 => "bmi",
        12 => "bge",
        13 => "blt",
        14 => "bgt",
        _ => "ble",
    }
}

fn scc_mnemonic(cond: u8) -> &'static str {
    match cond {
        0 => "st",
        1 => "sf",
        2 => "shi",
        3 => "sls",
        4 => "scc",
        5 => "scs",
        6 => "sne",
        7 => "seq",
        8 => "svc",
        9 => "svs",
        10 => "spl",
        11 => "smi",
        12 => "sge",
        13 => "slt",
        14 => "sgt",
        _ => "sle",
    }
}

fn dbcc_mnemonic(cond: u8) -> &'static str {
    match cond {
        0 => "dbt",
        1 => "dbf",
        2 => "dbhi",
        3 => "dbls",
        4 => "dbcc",
        5 => "dbcs",
        6 => "dbne",
        7 => "dbeq",
        8 => "dbvc",
        9 => "dbvs",
        10 => "dbpl",
        11 => "dbmi",
        12 => "dbge",
        13 => "dblt",
        14 => "dbgt",
        _ => "dble",
    }
}

fn bit_op_bits(mnemonic: &str) -> Option<u16> {
    if mnemonic_eq(mnemonic, "btst") {
        Some(0x0000)
    } else if mnemonic_eq(mnemonic, "bchg") {
        Some(0x0040)
    } else if mnemonic_eq(mnemonic, "bclr") {
        Some(0x0080)
    } else if mnemonic_eq(mnemonic, "bset") {
        Some(0x00c0)
    } else {
        None
    }
}

fn bit_mnemonic(bits: u16) -> Option<&'static str> {
    match bits {
        0x0000 => Some("btst"),
        0x0040 => Some("bchg"),
        0x0080 => Some("bclr"),
        0x00c0 => Some("bset"),
        _ => None,
    }
}

fn shift_kind(mnemonic: &str) -> Option<(u8, bool)> {
    if mnemonic_eq(mnemonic, "asr") {
        Some((0, false))
    } else if mnemonic_eq(mnemonic, "asl") {
        Some((0, true))
    } else if mnemonic_eq(mnemonic, "lsr") {
        Some((1, false))
    } else if mnemonic_eq(mnemonic, "lsl") {
        Some((1, true))
    } else if mnemonic_eq(mnemonic, "roxr") {
        Some((2, false))
    } else if mnemonic_eq(mnemonic, "roxl") {
        Some((2, true))
    } else if mnemonic_eq(mnemonic, "ror") {
        Some((3, false))
    } else if mnemonic_eq(mnemonic, "rol") {
        Some((3, true))
    } else {
        None
    }
}

fn shift_mnemonic(kind: u8, left: bool) -> &'static str {
    match (kind, left) {
        (0, false) => "asr",
        (0, true) => "asl",
        (1, false) => "lsr",
        (1, true) => "lsl",
        (2, false) => "roxr",
        (2, true) => "roxl",
        (3, false) => "ror",
        _ => "rol",
    }
}

#[cfg(test)]
mod tests {
    use super::{INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand,
        Register, TargetBackend,
    };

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

    macro_rules! first_word {
        ($words:expr $(,)?) => {
            match $words.first() {
                Some(word) => *word,
                None => std::process::abort(),
            }
        };
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(stratum_asm::IsaFamily::M68k))
    }

    fn register_value(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: Some(must!(module.intern(class))),
            index: Some(index),
        }
    }

    fn reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Operand {
        Operand::Register(register_value(module, name, class, index))
    }

    #[test]
    fn metadata_reports_support() {
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend().instruction_count(), 123);
    }

    #[test]
    fn fixed_instructions_encode_and_decode() {
        let backend = backend();
        let mut module = module();
        for (mnemonic, bytes) in [
            ("nop", &[0x4e, 0x71][..]),
            ("rts", &[0x4e, 0x75][..]),
            ("illegal", &[0x4a, 0xfc][..]),
        ] {
            let symbol = must!(module.intern(mnemonic));
            assert_eq!(
                must!(backend.encode_instruction(&module, &Instruction::new(0, symbol))),
                bytes
            );
            let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(decoded.mnemonic)), mnemonic);
        }
    }

    #[test]
    fn moveq_and_move_long_immediate_encode() {
        let backend = backend();
        let mut module = module();

        let moveq = must!(module.intern("moveq"));
        let mut instruction = Instruction::new(0, moveq);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(42)));
        instruction.operands.push(reg(&mut module, "d0", "data", 0));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x70, 0x2a]
        );

        let move_l = must!(module.intern("move.l"));
        let mut instruction = Instruction::new(0, move_l);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234_5678)));
        instruction.operands.push(reg(&mut module, "d0", "data", 0));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x20, 0x3c, 0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn structured_decode_preserves_encoding() {
        let backend = backend();
        let mut module = module();
        for (bytes, mnemonic) in [
            (&[0x70, 0x2a][..], "moveq"),
            (&[0x20, 0x3c, 0x12, 0x34, 0x56, 0x78][..], "move.l"),
            (&[0x60, 0x00, 0x00, 0x10][..], "bra"),
            (&[0xd0, 0x41][..], "add.w"),
            (&[0xe2, 0x48][..], "lsr.w"),
        ] {
            let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(decoded.mnemonic)), mnemonic);
            assert_eq!(must!(backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the MC68000 completion matrix intentionally covers every formerly missing family"
    )]
    fn completed_mc68000_forms_encode_and_round_trip() {
        let mut module = module();

        let cases = [
            (
                "movep.w",
                vec![
                    reg(&mut module, "d1", "data", 1),
                    mem(&mut module, "a2", 2, Some(16)),
                ],
                vec![0x03, 0x8a, 0x00, 0x10],
            ),
            (
                "movep.l",
                vec![
                    mem(&mut module, "a2", 2, Some(-2)),
                    reg(&mut module, "d1", "data", 1),
                ],
                vec![0x03, 0x4a, 0xff, 0xfe],
            ),
            (
                "exg",
                vec![
                    reg(&mut module, "d1", "data", 1),
                    reg(&mut module, "a2", "address", 2),
                ],
                vec![0xc3, 0x8a],
            ),
            (
                "cmpm.w",
                vec![
                    autoupdate(&mut module, "m68k_postinc", "a1", 1),
                    autoupdate(&mut module, "m68k_postinc", "a2", 2),
                ],
                vec![0xb5, 0x49],
            ),
            (
                "abcd",
                vec![
                    autoupdate(&mut module, "m68k_predec", "a1", 1),
                    autoupdate(&mut module, "m68k_predec", "a2", 2),
                ],
                vec![0xc5, 0x09],
            ),
            (
                "sbcd",
                vec![
                    autoupdate(&mut module, "m68k_predec", "a1", 1),
                    autoupdate(&mut module, "m68k_predec", "a2", 2),
                ],
                vec![0x85, 0x09],
            ),
            (
                "addx.l",
                vec![
                    autoupdate(&mut module, "m68k_predec", "a1", 1),
                    autoupdate(&mut module, "m68k_predec", "a2", 2),
                ],
                vec![0xd5, 0x89],
            ),
            (
                "subx.w",
                vec![
                    autoupdate(&mut module, "m68k_predec", "a1", 1),
                    autoupdate(&mut module, "m68k_predec", "a2", 2),
                ],
                vec![0x95, 0x49],
            ),
            (
                "asr.w",
                vec![mem(&mut module, "a0", 0, None)],
                vec![0xe0, 0xd0],
            ),
            (
                "rol.w",
                vec![mem(&mut module, "a0", 0, None)],
                vec![0xe7, 0xd0],
            ),
            ("ori.ccr", vec![imm(0x1f)], vec![0x00, 0x3c, 0x00, 0x1f]),
            ("andi.sr", vec![imm(0x2700)], vec![0x02, 0x7c, 0x27, 0x00]),
            ("eori.ccr", vec![imm(-1)], vec![0x0a, 0x3c, 0x00, 0xff]),
            ("ori.sr", vec![imm(-32_768)], vec![0x00, 0x7c, 0x80, 0x00]),
            (
                "move.w",
                vec![
                    reg(&mut module, "d0", "data", 0),
                    opaque(&mut module, "ccr"),
                ],
                vec![0x44, 0xc0],
            ),
            (
                "move.w",
                vec![opaque(&mut module, "sr"), reg(&mut module, "d1", "data", 1)],
                vec![0x40, 0xc1],
            ),
            (
                "move.w",
                vec![imm(0x2700), opaque(&mut module, "sr")],
                vec![0x46, 0xfc, 0x27, 0x00],
            ),
            (
                "move",
                vec![
                    reg(&mut module, "a1", "address", 1),
                    opaque(&mut module, "usp"),
                ],
                vec![0x4e, 0x61],
            ),
            (
                "move",
                vec![
                    opaque(&mut module, "usp"),
                    reg(&mut module, "a2", "address", 2),
                ],
                vec![0x4e, 0x6a],
            ),
        ];

        for (mnemonic, operands, expected) in cases {
            let result = super::encode_words(&module, mnemonic, &operands);
            assert!(result.is_ok(), "{mnemonic}: {result:?}");
            let encoded = must!(result);
            let bytes = super::words_to_bytes(&encoded);
            assert_eq!(bytes, expected, "{mnemonic}");
            assert_structured_round_trip(&mut module, &expected);
        }

        let list = register_list(
            &mut module,
            &[("d0", "data", 0), ("d2", "data", 2), ("a1", "address", 1)],
        );
        let operands = vec![list.clone(), mem(&mut module, "a0", 0, None)];
        let encoded = must!(super::encode_words(&module, "movem.l", &operands));
        assert_eq!(super::words_to_bytes(&encoded), [0x48, 0xd0, 0x02, 0x05]);
        assert_structured_round_trip(&mut module, &[0x48, 0xd0, 0x02, 0x05]);

        let operands = vec![
            list.clone(),
            autoupdate(&mut module, "m68k_predec", "sp", 7),
        ];
        let encoded = must!(super::encode_words(&module, "movem.l", &operands));
        assert_eq!(super::words_to_bytes(&encoded), [0x48, 0xe7, 0xa0, 0x40]);
        assert_structured_round_trip(&mut module, &[0x48, 0xe7, 0xa0, 0x40]);

        let operands = vec![autoupdate(&mut module, "m68k_postinc", "sp", 7), list];
        let encoded = must!(super::encode_words(&module, "movem.w", &operands));
        assert_eq!(super::words_to_bytes(&encoded), [0x4c, 0x9f, 0x02, 0x05]);
        assert_structured_round_trip(&mut module, &[0x4c, 0x9f, 0x02, 0x05]);
    }

    #[test]
    fn mc68000_effective_address_legality_and_extension_boundaries() {
        let mut module = module();
        encode_err_with(&mut module, "move.b", |module| {
            vec![
                reg(module, "a0", "address", 0),
                reg(module, "d0", "data", 0),
            ]
        });
        encode_err_with(&mut module, "move.b", |module| {
            vec![
                reg(module, "d0", "data", 0),
                reg(module, "a0", "address", 0),
            ]
        });
        encode_err_with(&mut module, "addq.b", |module| {
            vec![imm(1), reg(module, "a0", "address", 0)]
        });
        encode_err_with(&mut module, "mulu.l", |module| {
            vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
        });
        encode_err_with(&mut module, "divs.l", |module| {
            vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
        });
        encode_err_with(&mut module, "lea.w", |module| {
            vec![mem(module, "a0", 0, None), reg(module, "a1", "address", 1)]
        });
        encode_err_with(&mut module, "movem.w", |module| {
            vec![
                register_list(module, &[("d0", "data", 0)]),
                autoupdate(module, "m68k_postinc", "a0", 0),
            ]
        });
        encode_err_with(&mut module, "movem.w", |module| {
            vec![
                autoupdate(module, "m68k_predec", "a0", 0),
                register_list(module, &[("d0", "data", 0)]),
            ]
        });

        for bytes in [
            &[0x42, 0xc0][..],
            &[0x4e, 0x74][..],
            &[0x4a, 0x7a, 0, 0][..],
            &[0x0c, 0x7a, 0, 1, 0, 0][..],
            &[0xe0, 0xc0][..],
            &[0x30, 0x30, 0x11, 0x00][..],
        ] {
            let (instruction, len) = some!(must!(backend().decode_instruction(&mut module, bytes)));
            assert_eq!(len, 2);
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
        }

        for bytes in [
            &[0x30, 0x28, 0x00, 0x00][..],
            &[0x30, 0x30, 0x10, 0x04][..],
            &[0x30, 0x30, 0x18, 0x04][..],
        ] {
            assert_structured_round_trip(&mut module, bytes);
        }
    }

    #[test]
    fn raw_words_cover_unknown_slots() {
        let backend = backend();
        let mut module = module();
        let bytes = [0xff, 0xff];
        let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
        assert_eq!(len, 2);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
        assert_eq!(must!(backend.encode_instruction(&module, &decoded)), bytes);

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands.push(Operand::Immediate(Expr::Integer(0x4e71)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x4e, 0x71]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "M68k direct encoder coverage is table-sized"
    )]
    fn direct_encode_and_helper_edges_are_covered() {
        let backend = core::hint::black_box(backend());
        let mut module = module();

        assert_eq!(backend.family(), stratum_asm::IsaFamily::M68k);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, stratum_asm::IsaFamily::M68k);
        assert_eq!(super::Size::Long.bits(), 32);
        assert_eq!(super::standard_size(2), super::Size::Long);

        let mut preserved = Instruction::new(0, must!(module.intern("nop")));
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &preserved)),
            [0xaa, 0xbb]
        );
        assert!(must!(backend.decode_instruction(&mut module, &[0x4e])).is_none());

        for fixed in super::FIXED_DEFS {
            encode_with(&mut module, fixed.mnemonic, |_| vec![]);
        }
        encode_with(&mut module, ".word", |_| vec![imm(0x4e71), imm(0x4e75)]);
        assert!(super::encode_words(&module, ".word", &[]).is_err());
        assert!(super::encode_words(&module, ".word", &[imm(-1)]).is_err());

        encode_with(&mut module, "trap", |_| vec![imm(15)]);
        encode_with(&mut module, "stop", |_| vec![imm(0x2700)]);
        encode_with(&mut module, "link", |module| {
            vec![reg(module, "a6", "address", 6), imm(-4)]
        });
        encode_with(&mut module, "unlk", |module| {
            vec![reg(module, "a6", "address", 6)]
        });
        encode_with(&mut module, "swap", |module| {
            vec![reg(module, "d1", "data", 1)]
        });
        encode_with(&mut module, "ext.w", |module| {
            vec![reg(module, "d1", "data", 1)]
        });
        encode_with(&mut module, "ext.l", |module| {
            vec![reg(module, "d1", "data", 1)]
        });
        encode_err_with(&mut module, "ext.b", |module| {
            vec![reg(module, "d1", "data", 1)]
        });
        encode_with(&mut module, "moveq", |module| {
            vec![imm(-1), reg(module, "d2", "data", 2)]
        });
        encode_with(&mut module, "move.b", |module| {
            vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
        });
        encode_with(&mut module, "move.w", |module| {
            vec![
                reg(module, "d0", "data", 0),
                reg(module, "a0", "address", 0),
            ]
        });
        encode_with(&mut module, "movea.l", |module| {
            vec![
                reg(module, "d0", "data", 0),
                reg(module, "a1", "address", 1),
            ]
        });
        encode_err_with(&mut module, "movea.b", |module| {
            vec![
                reg(module, "d0", "data", 0),
                reg(module, "a1", "address", 1),
            ]
        });
        assert!(super::encode_words(&module, "unknown", &[]).is_err());

        encode_with(&mut module, "andi.ccr", |_| vec![imm(0x1f)]);
        assert!(must!(super::encode_special_move(&module, None, &[])).is_none());
        encode_err_with(&mut module, "movep.b", |module| {
            vec![reg(module, "d0", "data", 0), mem(module, "a0", 0, None)]
        });
        encode_err_with(&mut module, "movem.b", |module| {
            vec![
                register_list(module, &[("d0", "data", 0)]),
                mem(module, "a0", 0, None),
            ]
        });
        encode_with(&mut module, "exg", |module| {
            vec![
                reg(module, "a1", "address", 1),
                reg(module, "d2", "data", 2),
            ]
        });

        for mnemonic in ["bra", "bsr", "bhi", "bls", "bcc", "bcs", "bne", "beq"] {
            encode_with(&mut module, mnemonic, |_| vec![imm(2)]);
        }
        encode_with(&mut module, "bra", |_| vec![imm(0x1234)]);
        for mnemonic in ["dbra", "dbf", "dbne"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![reg(module, "d0", "data", 0), imm(-2)]
            });
        }
        for mnemonic in ["st", "sf", "sne"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![reg(module, "d0", "data", 0)]
            });
        }
        for mnemonic in ["addq.b", "subq.w"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![imm(8), reg(module, "d0", "data", 0)]
            });
        }
        encode_err_with(&mut module, "addq", |module| {
            vec![imm(9), reg(module, "d0", "data", 0)]
        });

        for mnemonic in ["btst", "bchg", "bclr", "bset"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![imm(3), reg(module, "d0", "data", 0)]
            });
            encode_with(&mut module, mnemonic, |module| {
                vec![reg(module, "d1", "data", 1), reg(module, "d0", "data", 0)]
            });
        }
        for mnemonic in ["asr", "asl", "lsr", "lsl", "roxr", "roxl", "ror", "rol"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![imm(1), reg(module, "d0", "data", 0)]
            });
            encode_with(&mut module, mnemonic, |module| {
                vec![reg(module, "d1", "data", 1), reg(module, "d0", "data", 0)]
            });
        }
        encode_err_with(&mut module, "asr", |module| {
            vec![imm(9), reg(module, "d0", "data", 0)]
        });
        encode_err_with(&mut module, "asr.w", |module| {
            vec![reg(module, "d0", "data", 0)]
        });

        for def in super::SIZED_EA_DEFS {
            encode_with(&mut module, def.mnemonic, |module| {
                vec![reg(module, "d0", "data", 0)]
            });
        }
        let restrictive = super::SizedEaDef {
            mnemonic: "test",
            base: 0,
            accepts_destination: super::EaClass::MemoryAlterable,
        };
        let data_register = reg(&mut module, "d0", "data", 0);
        assert!(super::encode_sized_ea(&module, restrictive, None, &[data_register]).is_err());
        for def in super::IMM_EA_DEFS {
            encode_with(&mut module, def.mnemonic, |module| {
                vec![imm(1), reg(module, "d0", "data", 0)]
            });
        }
        for def in super::SINGLE_EA_DEFS {
            let mnemonic = def.mnemonic;
            encode_with(&mut module, mnemonic, |module| {
                let operand = if matches!(mnemonic, "pea" | "jsr" | "jmp") {
                    mem(module, "a0", 0, None)
                } else {
                    reg(module, "d0", "data", 0)
                };
                vec![operand]
            });
        }
        encode_err_with(&mut module, "nbcd.w", |module| {
            vec![reg(module, "d0", "data", 0)]
        });
        encode_err_with(&mut module, "jsr.w", |module| {
            vec![mem(module, "a0", 0, None)]
        });
        for def in super::REG_EA_DEFS {
            let mnemonic = def.mnemonic;
            encode_with(&mut module, mnemonic, |module| {
                let ea = if mnemonic == "lea" {
                    mem(module, "a0", 0, None)
                } else {
                    reg(module, "d0", "data", 0)
                };
                let reg_operand = match def.reg_class {
                    super::RegisterClass::Data => reg(module, "d1", "data", 1),
                    super::RegisterClass::Address => reg(module, "a1", "address", 1),
                };
                vec![ea, reg_operand]
            });
        }
        encode_err_with(&mut module, "lea.b", |module| {
            vec![mem(module, "a0", 0, None), reg(module, "a1", "address", 1)]
        });
        for mnemonic in ["adda.w", "adda.l", "suba.w", "cmpa.l"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![
                    reg(module, "d0", "data", 0),
                    reg(module, "a0", "address", 0),
                ]
            });
        }
        encode_err_with(&mut module, "adda.b", |module| {
            vec![
                reg(module, "d0", "data", 0),
                reg(module, "a0", "address", 0),
            ]
        });
        for def in super::BINARY_DEFS {
            encode_with(&mut module, def.mnemonic, |module| {
                vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
            });
            if matches!(def.kind, super::BinaryKind::TwoWay) {
                encode_with(&mut module, def.mnemonic, |module| {
                    vec![reg(module, "d1", "data", 1), mem(module, "a0", 0, None)]
                });
            }
        }
        for mnemonic in ["abcd", "sbcd", "addx.w", "subx.l"] {
            encode_with(&mut module, mnemonic, |module| {
                vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
            });
        }
        assert!(must!(super::encode_x_bcd(&module, "unknown", None, &[])).is_none());
        encode_err_with(&mut module, "abcd.w", |module| {
            vec![reg(module, "d0", "data", 0), reg(module, "d1", "data", 1)]
        });

        let mut words = Vec::new();
        assert!(super::append_immediate(&mut words, 0x12, super::Size::Byte, "imm").is_ok());
        assert!(super::append_immediate(&mut words, 0x1234_5678, super::Size::Long, "imm").is_ok());
        assert_eq!(
            super::decode_immediate(&[0x12, 0x34], 0, super::Size::Word),
            Some((0x1234, 1))
        );
        assert_eq!(
            super::words_to_bytes(&[0x1234, 0x5678]),
            [0x12, 0x34, 0x56, 0x78]
        );
        assert!(super::instruction(&mut module, "nop", vec![], &[0x4e], 2).is_err());
        assert!(super::register(&mut module, super::RegisterClass::Data, 8).is_err());
        assert!(super::register_parts_from_operand(&module, &imm(0)).is_err());
        let bad_reg = Register {
            name: must!(module.intern("notareg")),
            class: None,
            index: None,
        };
        assert!(super::register_parts(&module, &bad_reg).is_err());
        assert_eq!(
            super::register_name_parts("SP"),
            Some((super::RegisterClass::Address, 7))
        );
        assert_eq!(
            super::register_class_name("gpr"),
            Some(super::RegisterClass::Data)
        );
        assert!(super::operand_value(&reg(&mut module, "d0", "data", 0), "value").is_err());
        assert!(super::operand_word(&imm(0x1_0000), "word").is_err());
        let sym = must!(module.intern("sym"));
        assert!(super::expr_value(&Expr::Symbol(sym)).is_err());
        assert!(super::masked_integer(0x1_0000, 16, "masked").is_err());
        assert!(super::masked_unsigned(-1, 16, "unsigned").is_err());
        assert!(super::signed_word(0x8000, "signed").is_err());
        assert!(super::long_words(0x1_0000_0000, "long").is_err());
        assert!(super::read_word(&[0], 0).is_none());
        assert!(super::read_long(&[0, 1, 2], 0).is_none());
        assert!(super::operand(&[], 0).is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
        assert_eq!(
            super::split_size_suffix("move.B").1,
            Some(super::Size::Byte)
        );
        assert_eq!(super::size_from_standard(3), None);
        assert!(super::branch_short(0).is_err());
        assert!(super::branch_short(128).is_err());
        assert_eq!(super::branch_condition("bra"), Some(0));
        assert_eq!(super::scc_condition("sf"), Some(1));
        assert_eq!(super::dbcc_condition("dbra"), Some(1));
        assert_eq!(super::condition_code("bxx", "b", &["bra", "bsr"]), None);
        assert_eq!(super::bit_mnemonic(0x1234), None);
        assert_eq!(super::shift_kind("bad"), None);
        assert_eq!(super::shift_mnemonic(9, false), "rol");

        assert!(must!(super::decode_branch(&mut module, &[0x60, 0x00], 0x6000)).is_none());
        assert!(must!(super::decode_group_5(&mut module, &[0x51, 0xc8], 0x51c8)).is_none());
        assert!(
            must!(super::decode_special_imm(
                &mut module,
                &[0x00, 0x3c],
                0x003c
            ))
            .is_none()
        );
        assert!(must!(super::decode_imm_ea(&mut module, &[0x00, 0x00], 0x0000)).is_none());
        assert!(must!(super::decode_bit_op(&mut module, &[0x08, 0x00], 0x0800)).is_none());
        assert!(
            must!(super::decode_bit_op(
                &mut module,
                &[0x08, 0x28, 0x00, 0x01],
                0x0828
            ))
            .is_none()
        );
        assert!(
            must!(super::decode_bit_op(
                &mut module,
                &[0x08, 0x00, 0x00, 0x03],
                0x0800
            ))
            .is_some()
        );
        assert!(
            must!(super::decode_bit_op(
                &mut module,
                &[0x08, 0x3c, 0x00, 0x03, 0x00, 0x01],
                0x083c
            ))
            .is_none()
        );
        assert!(must!(super::decode_movep(&mut module, &[0x01, 0x08], 0x0108)).is_none());
        assert!(must!(super::decode_movem(&mut module, &[0x48, 0x80], 0x4880)).is_none());

        for (bytes, word) in [
            (&[0x48, 0x40][..], 0x4840),
            (&[0x48, 0x80][..], 0x4880),
            (&[0x48, 0xc0][..], 0x48c0),
            (&[0x4e, 0x40][..], 0x4e40),
            (&[0x4e, 0x72, 0x27, 0x00][..], 0x4e72),
            (&[0x4e, 0x50, 0xff, 0xfc][..], 0x4e50),
        ] {
            assert!(must!(super::decode_misc_register(&mut module, bytes, word)).is_some());
        }
        assert!(
            must!(super::decode_misc_register(
                &mut module,
                &[0x4e, 0x72],
                0x4e72
            ))
            .is_none()
        );
        assert!(
            must!(super::decode_misc_register(
                &mut module,
                &[0x4e, 0x50],
                0x4e50
            ))
            .is_none()
        );

        let eor_operands = vec![
            reg(&mut module, "d1", "data", 1),
            reg(&mut module, "d0", "data", 0),
        ];
        let eor_words = must!(super::encode_words(&module, "eor.w", &eor_operands));
        let eor_bytes = super::words_to_bytes(&eor_words);
        let eor_word = first_word!(&eor_words);
        assert!(super::decode_binary_groups(&mut module, &eor_bytes, eor_word).is_ok());
        let subx_operands = vec![
            reg(&mut module, "d0", "data", 0),
            reg(&mut module, "d1", "data", 1),
        ];
        let subx_words = must!(super::encode_words(&module, "subx.w", &subx_operands));
        let subx_bytes = super::words_to_bytes(&subx_words);
        let subx_word = first_word!(&subx_words);
        assert!(
            super::decode_x_bcd(&mut module, &subx_bytes, subx_word, subx_word & 0xf000).is_ok()
        );
        let addx_words = must!(super::encode_words(&module, "addx.l", &subx_operands));
        let addx_bytes = super::words_to_bytes(&addx_words);
        let addx_word = first_word!(&addx_words);
        assert!(
            super::decode_x_bcd(&mut module, &addx_bytes, addx_word, addx_word & 0xf000).is_ok()
        );
        assert!(super::decode_x_bcd(&mut module, &[0x93, 0x40], 0x9340, 0x9000).is_ok());
        assert!(super::decode_x_bcd(&mut module, &[0xd3, 0x80], 0xd380, 0xd000).is_ok());

        assert!(
            must!(super::decode_ea(
                &mut module,
                5,
                0,
                super::Size::Word,
                &[0x12, 0x34],
                0
            ))
            .is_some()
        );
        assert!(
            must!(super::decode_ea(
                &mut module,
                6,
                0,
                super::Size::Word,
                &[0x80, 0x80],
                0
            ))
            .is_some()
        );
        assert!(
            must!(super::decode_ea(
                &mut module,
                5,
                0,
                super::Size::Word,
                &[],
                0
            ))
            .is_none()
        );
        assert!(
            must!(super::decode_ea(
                &mut module,
                6,
                0,
                super::Size::Word,
                &[],
                0
            ))
            .is_none()
        );
        assert!(
            must!(super::decode_ea(
                &mut module,
                8,
                0,
                super::Size::Word,
                &[],
                0
            ))
            .is_none()
        );
        for (reg, bytes) in [
            (0, &[0x12, 0x34][..]),
            (1, &[0x12, 0x34, 0x56, 0x78][..]),
            (2, &[0xff, 0xfc][..]),
            (3, &[0x20, 0x04][..]),
            (4, &[0x00, 0x7f][..]),
        ] {
            assert!(
                must!(super::decode_mode_7_ea(
                    &mut module,
                    reg,
                    super::Size::Word,
                    bytes,
                    0
                ))
                .is_some()
            );
        }
        for reg in 0..=3 {
            assert!(
                must!(super::decode_mode_7_ea(
                    &mut module,
                    reg,
                    super::Size::Word,
                    &[],
                    0
                ))
                .is_none()
            );
        }
        assert!(
            must!(super::decode_mode_7_ea(
                &mut module,
                3,
                super::Size::Word,
                &[0xa8, 0x04],
                0
            ))
            .is_some()
        );

        assert!(
            super::encode_ea(
                &module,
                &Operand::Expression(Expr::Integer(0x1234)),
                super::Size::Word
            )
            .is_ok()
        );
        let immediate_symbol = must!(module.intern("immediate-symbol"));
        let symbolic_immediate = Operand::Immediate(Expr::Symbol(immediate_symbol));
        assert!(super::encode_ea(&module, &symbolic_immediate, super::Size::Word).is_err());
        assert!(super::encode_ea(&module, &imm(0x1_0000), super::Size::Word).is_err());
        assert!(super::encode_ea(&module, &Operand::VectorLane(0), super::Size::Word).is_err());

        let mut bad_base = MemoryOperand::new();
        bad_base.base = Some(register_value(&mut module, "d0", "data", 0));
        assert!(super::encode_memory_ea(&module, &bad_base).is_err());
        let mut symbolic_displacement = MemoryOperand::new();
        symbolic_displacement.base = Some(register_value(&mut module, "a0", "address", 0));
        symbolic_displacement.displacement =
            Some(Expr::Symbol(must!(module.intern("memory-symbol"))));
        assert!(super::encode_memory_ea(&module, &symbolic_displacement).is_err());
        let mut wide_displacement = MemoryOperand::new();
        wide_displacement.base = Some(register_value(&mut module, "a0", "address", 0));
        wide_displacement.displacement = Some(Expr::Integer(0x8000));
        assert!(super::encode_memory_ea(&module, &wide_displacement).is_err());
        let mut scaled = MemoryOperand::new();
        scaled.base = Some(register_value(&mut module, "a0", "address", 0));
        scaled.index = Some(register_value(&mut module, "d1", "data", 1));
        scaled.scale = 2;
        assert!(super::encode_memory_ea(&module, &scaled).is_err());
        let mut indexed_bad_base = MemoryOperand::new();
        indexed_bad_base.base = Some(register_value(&mut module, "d0", "data", 0));
        indexed_bad_base.index = Some(register_value(&mut module, "d1", "data", 1));
        assert!(super::encode_memory_ea(&module, &indexed_bad_base).is_err());
        let mut indexed_address = MemoryOperand::new();
        indexed_address.base = Some(register_value(&mut module, "a0", "address", 0));
        indexed_address.index = Some(register_value(&mut module, "a1", "address", 1));
        indexed_address.displacement = Some(Expr::Integer(-1));
        assert!(super::encode_memory_ea(&module, &indexed_address).is_ok());
        let mut indexed_no_disp = MemoryOperand::new();
        indexed_no_disp.base = Some(register_value(&mut module, "a0", "address", 0));
        indexed_no_disp.index = Some(register_value(&mut module, "d1", "data", 1));
        assert!(super::encode_memory_ea(&module, &indexed_no_disp).is_ok());
        let absolute_empty = MemoryOperand::new();
        assert!(super::encode_memory_ea(&module, &absolute_empty).is_err());
        let mut absolute = MemoryOperand::new();
        absolute.displacement = Some(Expr::Integer(0x1234));
        assert!(super::encode_memory_ea(&module, &absolute).is_ok());
        let mut index_without_base = MemoryOperand::new();
        index_without_base.index = Some(register_value(&mut module, "d1", "data", 1));
        assert!(super::encode_memory_ea(&module, &index_without_base).is_err());

        let abs_l = target(&mut module, "m68k_abs_l", vec![imm(0x1234)]);
        assert!(super::encode_ea(&module, &abs_l, super::Size::Word).is_ok());
        let pcdisp = target(&mut module, "m68k_pcdisp", vec![imm(-2)]);
        assert!(super::encode_ea(&module, &pcdisp, super::Size::Word).is_ok());
        let pcindex_data_fields = vec![imm(4), reg(&mut module, "d2", "data", 2)];
        let pcindex_data = target(&mut module, "m68k_pcindex", pcindex_data_fields);
        assert!(super::encode_ea(&module, &pcindex_data, super::Size::Word).is_ok());
        let pcindex_address_fields = vec![imm(4), reg(&mut module, "a2", "address", 2)];
        let pcindex_address = target(&mut module, "m68k_pcindex", pcindex_address_fields);
        assert!(super::encode_ea(&module, &pcindex_address, super::Size::Word).is_ok());
        let indexed_address_fields = vec![
            reg(&mut module, "a0", "address", 0),
            reg(&mut module, "a2", "address", 2),
            imm(4),
        ];
        let indexed_address = target(&mut module, "m68k_index_l", indexed_address_fields);
        assert!(super::encode_ea(&module, &indexed_address, super::Size::Word).is_ok());
        let immediate_ea = target(&mut module, "m68k_imm", vec![imm(1)]);
        assert!(super::encode_ea(&module, &immediate_ea, super::Size::Long).is_ok());
        let unknown_ea = target(&mut module, "m68k_unknown", vec![]);
        assert!(super::encode_ea(&module, &unknown_ea, super::Size::Word).is_err());

        assert!(super::movep_memory(&module, &imm(0)).is_err());
        let mut invalid_movep = MemoryOperand::new();
        invalid_movep.base = Some(register_value(&mut module, "d0", "data", 0));
        assert!(super::movep_memory(&module, &Operand::Memory(invalid_movep)).is_err());
        let mut indexed_movep = MemoryOperand::new();
        indexed_movep.base = Some(register_value(&mut module, "a0", "address", 0));
        indexed_movep.index = Some(register_value(&mut module, "d0", "data", 0));
        assert!(super::movep_memory(&module, &Operand::Memory(indexed_movep)).is_err());
        let mut scaled_movep = MemoryOperand::new();
        scaled_movep.base = Some(register_value(&mut module, "a0", "address", 0));
        scaled_movep.scale = 2;
        assert!(super::movep_memory(&module, &Operand::Memory(scaled_movep)).is_err());
        assert!(super::autoupdate_register(&module, &imm(0), "m68k_postinc").is_err());
        let wrong_update_register = reg(&mut module, "a0", "address", 0);
        let wrong_update = target(&mut module, "wrong-update", vec![wrong_update_register]);
        assert!(super::autoupdate_register(&module, &wrong_update, "m68k_postinc").is_err());
        let address_operand = reg(&mut module, "a0", "address", 0);
        assert!(
            super::register_index(&module, &address_operand, super::RegisterClass::Data).is_err()
        );

        let wrong_register_ea = super::EncodedEa {
            mode: 1,
            reg: 0,
            extensions: vec![],
        };
        assert!(
            super::ensure_register_ea(&wrong_register_ea, super::RegisterClass::Data, "reg")
                .is_err()
        );

        let class_register = Register {
            name: must!(module.intern("alias")),
            class: Some(must!(module.intern("address"))),
            index: Some(3),
        };
        assert_eq!(
            must!(super::register_parts(&module, &class_register)),
            (super::RegisterClass::Address, 3)
        );
        let bad_class_register = Register {
            name: must!(module.intern("alias2")),
            class: Some(must!(module.intern("bad"))),
            index: Some(0),
        };
        assert!(super::register_parts(&module, &bad_class_register).is_err());
        let high_index_register = Register {
            name: must!(module.intern("alias3")),
            class: Some(must!(module.intern("data"))),
            index: Some(8),
        };
        assert!(super::register_parts(&module, &high_index_register).is_err());
        assert_eq!(
            super::register_name_parts("a7"),
            Some((super::RegisterClass::Address, 7))
        );
        assert_eq!(super::register_name_parts("d8"), None);
        assert_eq!(super::register_name_parts("d10"), None);
        assert_eq!(super::register_name_parts("x0"), None);
        assert!(super::masked_integer(-129, 8, "range").is_err());
        assert!(super::masked_unsigned(16, 4, "range").is_err());
        assert!(super::signed_word(i128::from(i16::MIN) - 1, "range").is_err());
        assert!(super::long_words(-(1_i128 << 31) - 1, "range").is_err());
        assert!(super::branch_short(-129).is_err());
        assert_eq!(
            super::register_class_name("address"),
            Some(super::RegisterClass::Address)
        );
        assert_eq!(super::register_class_name("bad"), None);

        for (base, size, expected) in [
            ("addi", super::Size::Byte, "addi.b"),
            ("addx", super::Size::Word, "addx.w"),
            ("addx", super::Size::Long, "addx.l"),
            ("andi", super::Size::Byte, "andi.b"),
            ("btst", super::Size::Byte, "btst"),
            ("cmpi", super::Size::Byte, "cmpi.b"),
            ("eor", super::Size::Word, "eor.w"),
            ("eor", super::Size::Long, "eor.l"),
            ("eori", super::Size::Byte, "eori.b"),
            ("ext", super::Size::Long, "ext.l"),
            ("lsl", super::Size::Word, "lsl.w"),
            ("lsl", super::Size::Long, "lsl.l"),
            ("ori", super::Size::Byte, "ori.b"),
            ("subi", super::Size::Byte, "subi.b"),
            ("subx", super::Size::Word, "subx.w"),
            ("subx", super::Size::Long, "subx.l"),
        ] {
            assert_eq!(super::sized_mnemonic(base, size), expected);
        }
        assert_eq!(
            super::sized_mnemonic("unknown", super::Size::Byte),
            "unknown"
        );
    }

    #[test]
    fn exhaustive_primary_words_have_exact_structured_round_trips() {
        let backend = backend();
        let mut module = module();
        let mut decoded = 0_usize;
        let mut structured_encode = 0_usize;

        for word in 0_u16..=u16::MAX {
            let mut bytes = word.to_be_bytes().to_vec();
            bytes.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
            let (mut instruction, len) =
                some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert!((2..=bytes.len()).contains(&len));
            let structured = must!(module.resolve(instruction.mnemonic)) != "insn";
            instruction.encoding = None;
            decoded += 1;
            if structured {
                let encoded = backend.encode_instruction(&module, &instruction);
                assert!(
                    encoded.is_ok(),
                    "word={word:04x}: {instruction:?}: {encoded:?}"
                );
                let expected = bytes.get(..len);
                assert!(expected.is_some(), "word={word:04x}: len={len}");
                assert_eq!(must!(encoded), some!(expected), "word={word:04x}");
                structured_encode += 1;
            }
        }

        assert!(decoded > 60_000);
        assert!(structured_encode > 1_000);
    }

    fn encode_with(
        module: &mut AsmModule,
        mnemonic: &str,
        build: impl FnOnce(&mut AsmModule) -> Vec<Operand>,
    ) {
        let operands = build(module);
        let result = super::encode_words(module, mnemonic, &operands);
        assert!(result.is_ok(), "{mnemonic}: {result:?}");
    }

    fn encode_err_with(
        module: &mut AsmModule,
        mnemonic: &str,
        build: impl FnOnce(&mut AsmModule) -> Vec<Operand>,
    ) {
        let operands = build(module);
        assert!(
            super::encode_words(module, mnemonic, &operands).is_err(),
            "{mnemonic}"
        );
    }

    fn mem(module: &mut AsmModule, name: &str, index: u16, displacement: Option<i128>) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_value(module, name, "address", index));
        memory.displacement = displacement.map(Expr::Integer);
        Operand::Memory(memory)
    }

    fn target(module: &mut AsmModule, kind: &str, fields: Vec<Operand>) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(kind)),
            fields,
        }
    }

    fn opaque(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Opaque(must!(module.intern(name)))
    }

    fn autoupdate(module: &mut AsmModule, kind: &str, name: &str, index: u16) -> Operand {
        let register = reg(module, name, "address", index);
        target(module, kind, vec![register])
    }

    fn register_list(module: &mut AsmModule, registers: &[(&str, &str, u16)]) -> Operand {
        let fields = registers
            .iter()
            .map(|(name, class, index)| reg(module, name, class, *index))
            .collect();
        target(module, "m68k_reglist", fields)
    }

    fn assert_structured_round_trip(module: &mut AsmModule, bytes: &[u8]) {
        let result = backend().decode_instruction(module, bytes);
        assert!(result.is_ok(), "{bytes:02x?}: {result:?}");
        let decoded = must!(result);
        assert!(decoded.is_some(), "{bytes:02x?}");
        let (mut instruction, len) = some!(decoded);
        assert_eq!(len, bytes.len());
        assert_ne!(must!(module.resolve(instruction.mnemonic)), "insn");
        instruction.encoding = None;
        let encoded = backend().encode_instruction(module, &instruction);
        assert!(encoded.is_ok(), "{bytes:02x?}: {encoded:?}");
        assert_eq!(must!(encoded), bytes);
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }
}

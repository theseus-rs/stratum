#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 3;

/// Number of declared architecture syntax forms plus the three raw escape spellings.
pub const INSTRUCTION_FORMS: usize = ARCHITECTURE_FORMS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Microchip AVR Instruction Set Manual, DS40002198C",
        license: "Public specification terms; neutral facts only; source copyright and terms remain with the publisher",
        baseline: "November 2024; SHA-256 10356c30d3625b56a47cfd8a1192135f4e008d790a54042006bf84f86351c98e; all 144 documented syntax forms",
    },
    TableProvenance {
        source: "Stratum first-party AVR backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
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

const FEATURES: &[&str] = &[
    "base",
    "avre",
    "avre-plus",
    "avrxm",
    "avrxt",
    "avrrc",
    "mul",
    "jmpcall",
    "lpm",
    "elpm",
    "spm",
    "read-modify-write",
    "des",
    "raw",
];

// DS40002198C sections 6.1-6.124 contain 144 distinct syntax/operand forms after
// expanding the multi-form ELPM, LD/LDD, LPM, SPM, and ST/STD descriptions.
const ARCHITECTURE_FORMS: &[&str] = &[
    "adc Rd,Rr",
    "add Rd,Rr",
    "adiw Rd,K",
    "and Rd,Rr",
    "andi Rd,K",
    "asr Rd",
    "bclr s",
    "bld Rd,b",
    "brbc s,k",
    "brbs s,k",
    "brcc k",
    "brcs k",
    "break",
    "breq k",
    "brge k",
    "brhc k",
    "brhs k",
    "brid k",
    "brie k",
    "brlo k",
    "brlt k",
    "brmi k",
    "brne k",
    "brpl k",
    "brsh k",
    "brtc k",
    "brts k",
    "brvc k",
    "brvs k",
    "bset s",
    "bst Rr,b",
    "call k",
    "cbi A,b",
    "cbr Rd,K",
    "clc",
    "clh",
    "cli",
    "cln",
    "clr Rd",
    "cls",
    "clt",
    "clv",
    "clz",
    "com Rd",
    "cp Rd,Rr",
    "cpc Rd,Rr",
    "cpi Rd,K",
    "cpse Rd,Rr",
    "dec Rd",
    "des K",
    "eicall",
    "eijmp",
    "elpm",
    "elpm Rd,Z",
    "elpm Rd,Z+",
    "eor Rd,Rr",
    "fmul Rd,Rr",
    "fmuls Rd,Rr",
    "fmulsu Rd,Rr",
    "icall",
    "ijmp",
    "in Rd,A",
    "inc Rd",
    "jmp k",
    "lac Z,Rd",
    "las Z,Rd",
    "lat Z,Rd",
    "ld Rd,X",
    "ld Rd,X+",
    "ld Rd,-X",
    "ld Rd,Y",
    "ld Rd,Y+",
    "ld Rd,-Y",
    "ldd Rd,Y+q",
    "ld Rd,Z",
    "ld Rd,Z+",
    "ld Rd,-Z",
    "ldd Rd,Z+q",
    "ldi Rd,K",
    "lds Rd,k",
    "lds16 Rd,k",
    "lpm",
    "lpm Rd,Z",
    "lpm Rd,Z+",
    "lsl Rd",
    "lsr Rd",
    "mov Rd,Rr",
    "movw Rd,Rr",
    "mul Rd,Rr",
    "muls Rd,Rr",
    "mulsu Rd,Rr",
    "neg Rd",
    "nop",
    "or Rd,Rr",
    "ori Rd,K",
    "out A,Rr",
    "pop Rd",
    "push Rr",
    "rcall k",
    "ret",
    "reti",
    "rjmp k",
    "rol Rd",
    "ror Rd",
    "sbc Rd,Rr",
    "sbci Rd,K",
    "sbi A,b",
    "sbic A,b",
    "sbis A,b",
    "sbiw Rd,K",
    "sbr Rd,K",
    "sbrc Rr,b",
    "sbrs Rr,b",
    "sec",
    "seh",
    "sei",
    "sen",
    "ser Rd",
    "ses",
    "set",
    "sev",
    "sez",
    "sleep",
    "spm",
    "spm Z+",
    "st X,Rr",
    "st X+,Rr",
    "st -X,Rr",
    "st Y,Rr",
    "st Y+,Rr",
    "st -Y,Rr",
    "std Y+q,Rr",
    "st Z,Rr",
    "st Z+,Rr",
    "st -Z,Rr",
    "std Z+q,Rr",
    "sts k,Rr",
    "sts16 k,Rr",
    "sub Rd,Rr",
    "subi Rd,K",
    "swap Rd",
    "tst Rd",
    "wdr",
    "xch Z,Rd",
];

/// Compatibility seed instruction definitions for the AVR backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 1,
    mnemonic: "nop",
    operands: &[],
    little: &[0x00, 0x00],
    big: None,
}];

/// Family metadata (aliases, modes, features, and provenance) for AVR.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Avr,
    aliases: &["avr"],
    modes: &[
        "avr2", "avr3", "avr5", "avr", "avre", "avre+", "avrxm", "avrxt", "avrrc",
    ],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized AVR assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Avr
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
        let mnemonic = module.resolve(instruction.mnemonic)?;
        validate_instruction_profile(module, mnemonic, &instruction.operands)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        encode_instruction(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let decoded = decode_instruction(module, bytes)?;
        if let Some((instruction, _)) = &decoded {
            let mnemonic = module.resolve(instruction.mnemonic)?;
            validate_instruction_profile(module, mnemonic, &instruction.operands)?;
        }
        Ok(decoded)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectProfile {
    Avr2,
    Avr3,
    Avr5,
    FamilyUnion,
}

fn object_profile(module: &AsmModule) -> Result<ObjectProfile> {
    let Some(mode) = module.target().mode else {
        return Ok(ObjectProfile::Avr2);
    };
    match module.resolve(mode)? {
        "avr2" => Ok(ObjectProfile::Avr2),
        "avr3" => Ok(ObjectProfile::Avr3),
        "avr5" => Ok(ObjectProfile::Avr5),
        "avr" | "avre" | "avre+" | "avrxm" | "avrxt" | "avrrc" => Ok(ObjectProfile::FamilyUnion),
        _ => Err(Error::Unsupported("AVR object machine profile")),
    }
}

fn validate_instruction_profile(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<()> {
    let profile = object_profile(module)?;
    if profile == ObjectProfile::FamilyUnion {
        return Ok(());
    }
    let outside_avr2 = matches!(
        mnemonic,
        "call"
            | "des"
            | "eicall"
            | "eijmp"
            | "elpm"
            | "fmul"
            | "fmuls"
            | "fmulsu"
            | "jmp"
            | "lac"
            | "las"
            | "lat"
            | "lds16"
            | "mul"
            | "muls"
            | "mulsu"
            | "sts16"
            | "xch"
    ) || mnemonic == "spm" && !operands.is_empty();
    if !outside_avr2 {
        return Ok(());
    }
    if profile == ObjectProfile::Avr3 && matches!(mnemonic, "call" | "jmp") {
        return Ok(());
    }
    if profile == ObjectProfile::Avr5
        && matches!(
            mnemonic,
            "call" | "elpm" | "fmul" | "fmuls" | "fmulsu" | "jmp" | "mul" | "muls" | "mulsu"
        )
    {
        return Ok(());
    }
    Err(Error::Unsupported(
        "instruction outside selected AVR object profile",
    ))
}

/// Constructs a new AVR [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy)]
struct FixedDef {
    mnemonic: &'static str,
    word: u16,
}

#[derive(Debug, Clone, Copy)]
struct RegDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct RegRegDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct HighImmDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct WordImmDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct IoDef {
    mnemonic: &'static str,
    base: u16,
    order: IoOrder,
}

#[derive(Debug, Clone, Copy)]
enum IoOrder {
    RegIo,
    IoReg,
}

#[derive(Debug, Clone, Copy)]
struct IoBitDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct RegBitDef {
    mnemonic: &'static str,
    base: u16,
}

#[derive(Debug, Clone, Copy)]
struct BranchAlias {
    mnemonic: &'static str,
    set: bool,
    bit: u8,
}

#[derive(Debug, Clone, Copy)]
struct MulHighDef {
    mnemonic: &'static str,
    base: u16,
    first: u8,
    count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PointerReg {
    X,
    Y,
    Z,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PointerMode {
    Direct,
    Displacement(i128),
    PostIncrement,
    PreDecrement,
}

const FIXED_DEFS: &[FixedDef] = &[
    fixed("nop", 0x0000),
    fixed("ijmp", 0x9409),
    fixed("eijmp", 0x9419),
    fixed("icall", 0x9509),
    fixed("eicall", 0x9519),
    fixed("ret", 0x9508),
    fixed("reti", 0x9518),
    fixed("sleep", 0x9588),
    fixed("break", 0x9598),
    fixed("wdr", 0x95a8),
    fixed("lpm", 0x95c8),
    fixed("elpm", 0x95d8),
    fixed("spm", 0x95e8),
    fixed("sec", 0x9408),
    fixed("sez", 0x9418),
    fixed("sen", 0x9428),
    fixed("sev", 0x9438),
    fixed("ses", 0x9448),
    fixed("seh", 0x9458),
    fixed("set", 0x9468),
    fixed("sei", 0x9478),
    fixed("clc", 0x9488),
    fixed("clz", 0x9498),
    fixed("cln", 0x94a8),
    fixed("clv", 0x94b8),
    fixed("cls", 0x94c8),
    fixed("clh", 0x94d8),
    fixed("clt", 0x94e8),
    fixed("cli", 0x94f8),
];

const REG_DEFS: &[RegDef] = &[
    reg("com", 0x9400),
    reg("neg", 0x9401),
    reg("swap", 0x9402),
    reg("inc", 0x9403),
    reg("asr", 0x9405),
    reg("lsr", 0x9406),
    reg("ror", 0x9407),
    reg("dec", 0x940a),
    reg("pop", 0x900f),
    reg("push", 0x920f),
];

const REG_REG_DEFS: &[RegRegDef] = &[
    rr("cpc", 0x0400),
    rr("sbc", 0x0800),
    rr("add", 0x0c00),
    rr("cpse", 0x1000),
    rr("cp", 0x1400),
    rr("sub", 0x1800),
    rr("adc", 0x1c00),
    rr("and", 0x2000),
    rr("eor", 0x2400),
    rr("or", 0x2800),
    rr("mov", 0x2c00),
    rr("mul", 0x9c00),
];

const HIGH_IMM_DEFS: &[HighImmDef] = &[
    high_imm("cpi", 0x3000),
    high_imm("sbci", 0x4000),
    high_imm("subi", 0x5000),
    high_imm("ori", 0x6000),
    high_imm("sbr", 0x6000),
    high_imm("andi", 0x7000),
    high_imm("cbr", 0x7000),
    high_imm("ldi", 0xe000),
];

const WORD_IMM_DEFS: &[WordImmDef] = &[word_imm("adiw", 0x9600), word_imm("sbiw", 0x9700)];

const IO_DEFS: &[IoDef] = &[
    io("in", 0xb000, IoOrder::RegIo),
    io("out", 0xb800, IoOrder::IoReg),
];

const IO_BIT_DEFS: &[IoBitDef] = &[
    io_bit("cbi", 0x9800),
    io_bit("sbic", 0x9900),
    io_bit("sbi", 0x9a00),
    io_bit("sbis", 0x9b00),
];

const REG_BIT_DEFS: &[RegBitDef] = &[
    reg_bit("bld", 0xf800),
    reg_bit("bst", 0xfa00),
    reg_bit("sbrc", 0xfc00),
    reg_bit("sbrs", 0xfe00),
];

const BRANCH_ALIASES: &[BranchAlias] = &[
    branch("brcs", true, 0),
    branch("brlo", true, 0),
    branch("breq", true, 1),
    branch("brmi", true, 2),
    branch("brvs", true, 3),
    branch("brlt", true, 4),
    branch("brhs", true, 5),
    branch("brts", true, 6),
    branch("brie", true, 7),
    branch("brcc", false, 0),
    branch("brsh", false, 0),
    branch("brne", false, 1),
    branch("brpl", false, 2),
    branch("brvc", false, 3),
    branch("brge", false, 4),
    branch("brhc", false, 5),
    branch("brtc", false, 6),
    branch("brid", false, 7),
];

const MUL_HIGH_DEFS: &[MulHighDef] = &[
    mul_high("muls", 0x0200, 16, 16),
    mul_high("mulsu", 0x0300, 16, 8),
    mul_high("fmul", 0x0308, 16, 8),
    mul_high("fmuls", 0x0380, 16, 8),
    mul_high("fmulsu", 0x0388, 16, 8),
];

const fn fixed(mnemonic: &'static str, word: u16) -> FixedDef {
    FixedDef { mnemonic, word }
}

const fn reg(mnemonic: &'static str, base: u16) -> RegDef {
    RegDef { mnemonic, base }
}

const fn rr(mnemonic: &'static str, base: u16) -> RegRegDef {
    RegRegDef { mnemonic, base }
}

const fn high_imm(mnemonic: &'static str, base: u16) -> HighImmDef {
    HighImmDef { mnemonic, base }
}

const fn word_imm(mnemonic: &'static str, base: u16) -> WordImmDef {
    WordImmDef { mnemonic, base }
}

const fn io(mnemonic: &'static str, base: u16, order: IoOrder) -> IoDef {
    IoDef {
        mnemonic,
        base,
        order,
    }
}

const fn io_bit(mnemonic: &'static str, base: u16) -> IoBitDef {
    IoBitDef { mnemonic, base }
}

const fn reg_bit(mnemonic: &'static str, base: u16) -> RegBitDef {
    RegBitDef { mnemonic, base }
}

const fn branch(mnemonic: &'static str, set: bool, bit: u8) -> BranchAlias {
    BranchAlias { mnemonic, set, bit }
}

const fn mul_high(mnemonic: &'static str, base: u16, first: u8, count: u8) -> MulHighDef {
    MulHighDef {
        mnemonic,
        base,
        first,
        count,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if matches!(mnemonic, "insn" | ".word" | ".inst") {
        return encode_raw(module, operands);
    }
    if let Some(def) = FIXED_DEFS
        .iter()
        .find(|def| def.mnemonic == mnemonic && operands.is_empty())
    {
        return Ok(word_bytes(def.word));
    }
    if let Some(def) = REG_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_reg(module, *def, operands)?));
    }
    if let Some(def) = REG_REG_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_reg_reg(module, *def, operands)?));
    }
    if let Some(def) = HIGH_IMM_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_high_imm(module, *def, operands)?));
    }
    if let Some(def) = WORD_IMM_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_word_imm(module, *def, operands)?));
    }
    if let Some(def) = IO_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_io(module, *def, operands)?));
    }
    if let Some(def) = IO_BIT_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_io_bit(module, *def, operands)?));
    }
    if let Some(def) = REG_BIT_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_reg_bit(module, *def, operands)?));
    }
    if let Some(alias) = BRANCH_ALIASES
        .iter()
        .find(|alias| alias.mnemonic == mnemonic)
    {
        return Ok(word_bytes(encode_branch_alias(module, *alias, operands)?));
    }
    if let Some(def) = MUL_HIGH_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return Ok(word_bytes(encode_mul_high(module, *def, operands)?));
    }
    match mnemonic {
        "clr" => Ok(word_bytes(encode_self_reg_reg(module, 0x2400, operands)?)),
        "tst" => Ok(word_bytes(encode_self_reg_reg(module, 0x2000, operands)?)),
        "lsl" => Ok(word_bytes(encode_self_reg_reg(module, 0x0c00, operands)?)),
        "rol" => Ok(word_bytes(encode_self_reg_reg(module, 0x1c00, operands)?)),
        "movw" => Ok(word_bytes(encode_movw(module, operands)?)),
        "ser" => Ok(word_bytes(encode_ser(module, operands)?)),
        "rjmp" => Ok(word_bytes(encode_relative(module, 0xc000, operands)?)),
        "rcall" => Ok(word_bytes(encode_relative(module, 0xd000, operands)?)),
        "brbs" => Ok(word_bytes(encode_branch_generic(module, true, operands)?)),
        "brbc" => Ok(word_bytes(encode_branch_generic(module, false, operands)?)),
        "bset" => Ok(word_bytes(encode_sreg_bit(module, 0x9408, operands)?)),
        "bclr" => Ok(word_bytes(encode_sreg_bit(module, 0x9488, operands)?)),
        "des" => Ok(word_bytes(encode_des(module, operands)?)),
        "lds" => encode_lds(module, operands),
        "sts" => encode_sts(module, operands),
        "lds16" => Ok(word_bytes(encode_short_lds(module, 0xa000, operands)?)),
        "sts16" => Ok(word_bytes(encode_short_sts(module, 0xa800, operands)?)),
        "jmp" => encode_abs(module, 0x940c, operands),
        "call" => encode_abs(module, 0x940e, operands),
        "ld" | "ldd" => Ok(word_bytes(encode_load_indirect(module, operands)?)),
        "st" | "std" => Ok(word_bytes(encode_store_indirect(module, operands)?)),
        "xch" => Ok(word_bytes(encode_z_reg_op(module, 0x9204, operands)?)),
        "las" => Ok(word_bytes(encode_z_reg_op(module, 0x9205, operands)?)),
        "lac" => Ok(word_bytes(encode_z_reg_op(module, 0x9206, operands)?)),
        "lat" => Ok(word_bytes(encode_z_reg_op(module, 0x9207, operands)?)),
        "lpm" => {
            let word = encode_lpm_like(module, 0x9004, 0x9005, operands)?;
            Ok(word_bytes(word))
        }
        "elpm" => {
            let word = encode_lpm_like(module, 0x9006, 0x9007, operands)?;
            Ok(word_bytes(word))
        }
        "spm" => Ok(word_bytes(encode_spm(module, operands)?)),
        _ => Err(Error::Unsupported("avr instruction encoding")),
    }
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(raw) = bytes.get(..2) else {
        return Ok(None);
    };
    let word = u16::from_le_bytes(
        raw.try_into()
            .ok()
            .ok_or(Error::Malformed("avr instruction width"))?,
    );
    if is_32_bit_prefix(word) && bytes.len() < 4 {
        return Ok(None);
    }
    if let Some(decoded) = decode_32(module, bytes, word)? {
        return Ok(Some(decoded));
    }
    Ok(Some((decode_word(module, word, raw)?, 2)))
}

fn encode_reg(module: &AsmModule, def: RegDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr register operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    Ok(def.base | (u16::from(reg) << 4))
}

fn encode_reg_reg(module: &AsmModule, def: RegRegDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr register-register operands")?;
    let dst = register_operand(module, operand(operands, 0)?)?;
    let src = register_operand(module, operand(operands, 1)?)?;
    Ok(def.base | encode_rr_bits(dst, src))
}

fn encode_self_reg_reg(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr register alias operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    Ok(base | encode_rr_bits(reg, reg))
}

fn encode_ser(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr ser operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    if reg < 16 {
        return Err(Error::ValueOutOfRange("avr high register"));
    }
    Ok(0xe000 | 0x0f0f | (u16::from(reg - 16) << 4))
}

fn encode_high_imm(module: &AsmModule, def: HighImmDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr high-register immediate operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    if reg < 16 {
        return Err(Error::ValueOutOfRange("avr high register"));
    }
    let mut imm = immediate_u8(module, operand(operands, 1)?, "avr immediate")?;
    if def.mnemonic == "cbr" {
        imm = !imm;
    }
    let encoded_imm = (u16::from(imm & 0xf0) << 4) | u16::from(imm & 0x0f);
    Ok(def.base | encoded_imm | (u16::from(reg - 16) << 4))
}

fn encode_movw(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr register-pair operands")?;
    let dst = register_operand(module, operand(operands, 0)?)?;
    let src = register_operand(module, operand(operands, 1)?)?;
    if dst & 1 != 0 || src & 1 != 0 {
        return Err(Error::ValueOutOfRange("avr even register pair"));
    }
    Ok(0x0100 | (u16::from(dst / 2) << 4) | u16::from(src / 2))
}

fn encode_word_imm(module: &AsmModule, def: WordImmDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr word immediate operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    let pair = match reg {
        24 => 0,
        26 => 1,
        28 => 2,
        30 => 3,
        _ => return Err(Error::ValueOutOfRange("avr word register")),
    };
    let imm = immediate_u8(module, operand(operands, 1)?, "avr word immediate")?;
    if imm > 63 {
        return Err(Error::ValueOutOfRange("avr word immediate"));
    }
    Ok(def.base | ((u16::from(imm) & 0x30) << 2) | (pair << 4) | (u16::from(imm) & 0x0f))
}

fn encode_io(module: &AsmModule, def: IoDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr io operands")?;
    let (reg_operand, io_operand) = match def.order {
        IoOrder::RegIo => (operand(operands, 0)?, operand(operands, 1)?),
        IoOrder::IoReg => (operand(operands, 1)?, operand(operands, 0)?),
    };
    let reg = register_operand(module, reg_operand)?;
    let io = immediate_u8(module, io_operand, "avr io address")?;
    if io > 63 {
        return Err(Error::ValueOutOfRange("avr io address"));
    }
    Ok(def.base | ((u16::from(io) & 0x30) << 5) | (u16::from(reg) << 4) | (u16::from(io) & 0x0f))
}

fn encode_io_bit(module: &AsmModule, def: IoBitDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr io bit operands")?;
    let io = immediate_u8(module, operand(operands, 0)?, "avr io address")?;
    let bit = bit_operand(module, operand(operands, 1)?)?;
    if io > 31 {
        return Err(Error::ValueOutOfRange("avr io bit address"));
    }
    Ok(def.base | (u16::from(io) << 3) | u16::from(bit))
}

fn encode_reg_bit(module: &AsmModule, def: RegBitDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr register bit operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    let bit = bit_operand(module, operand(operands, 1)?)?;
    Ok(def.base | (u16::from(reg) << 4) | u16::from(bit))
}

fn encode_branch_alias(
    module: &AsmModule,
    alias: BranchAlias,
    operands: &[Operand],
) -> Result<u16> {
    expect_operands(operands, 1, "avr branch operands")?;
    let value = immediate_i128(module, operand(operands, 0)?, "avr branch")?;
    let disp = signed_bits(value, 7)?;
    let base = if alias.set { 0xf000 } else { 0xf400 };
    Ok(base | (disp << 3) | u16::from(alias.bit))
}

fn encode_branch_generic(module: &AsmModule, set: bool, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr generic branch operands")?;
    let bit = bit_operand(module, operand(operands, 0)?)?;
    let value = immediate_i128(module, operand(operands, 1)?, "avr branch")?;
    let disp = signed_bits(value, 7)?;
    let base = if set { 0xf000 } else { 0xf400 };
    Ok(base | (disp << 3) | u16::from(bit))
}

fn encode_mul_high(module: &AsmModule, def: MulHighDef, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr multiply operands")?;
    let dst = checked_reg_range(
        register_operand(module, operand(operands, 0)?)?,
        def.first,
        def.count,
        "avr multiply register",
    )?;
    let src_reg = register_operand(module, operand(operands, 1)?)?;
    let src = checked_reg_range(src_reg, def.first, def.count, "avr multiply register")?;
    Ok(def.base | (u16::from(dst) << 4) | u16::from(src))
}

fn encode_relative(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr relative branch")?;
    let disp = signed_bits(
        immediate_i128(module, operand(operands, 0)?, "avr relative branch")?,
        12,
    )?;
    Ok(base | disp)
}

fn encode_sreg_bit(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr status bit")?;
    let bit = bit_operand(module, operand(operands, 0)?)?;
    Ok(base | (u16::from(bit) << 4))
}

fn encode_des(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 1, "avr des")?;
    let imm = immediate_u8(module, operand(operands, 0)?, "avr des immediate")?;
    if imm > 15 {
        return Err(Error::ValueOutOfRange("avr des immediate"));
    }
    Ok(0x940b | (u16::from(imm) << 4))
}

fn encode_lds(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "avr lds operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    let address = immediate_u16(module, operand(operands, 1)?, "avr data address")?;
    Ok(double_word_bytes(0x9000 | (u16::from(reg) << 4), address))
}

fn encode_sts(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "avr sts operands")?;
    let address = immediate_u16(module, operand(operands, 0)?, "avr data address")?;
    let reg = register_operand(module, operand(operands, 1)?)?;
    Ok(double_word_bytes(0x9200 | (u16::from(reg) << 4), address))
}

fn encode_short_lds(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr short lds operands")?;
    let reg = register_operand(module, operand(operands, 0)?)?;
    let address = immediate_u8(module, operand(operands, 1)?, "avr short data address")?;
    encode_short_data(base, reg, address)
}

fn encode_short_sts(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr short sts operands")?;
    let address = immediate_u8(module, operand(operands, 0)?, "avr short data address")?;
    let reg = register_operand(module, operand(operands, 1)?)?;
    encode_short_data(base, reg, address)
}

fn encode_short_data(base: u16, reg: u8, address: u8) -> Result<u16> {
    if reg < 16 {
        return Err(Error::ValueOutOfRange("avr high register"));
    }
    if address > 0x7f {
        return Err(Error::ValueOutOfRange("avr short data address"));
    }
    Ok(base
        | ((u16::from(address) & 0x70) << 4)
        | (u16::from(reg - 16) << 4)
        | u16::from(address & 0x0f))
}

fn encode_abs(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "avr absolute control transfer")?;
    let address = immediate_u32(module, operand(operands, 0)?, "avr absolute address")?;
    if address & 1 != 0 || address > 0x007f_fffe {
        return Err(Error::ValueOutOfRange("avr absolute byte address"));
    }
    let word_address = address >> 1;
    let low = (word_address & 0xffff) as u16;
    let high = ((word_address >> 16) & 0x3f) as u16;
    let first = base | ((high & 0x3e) << 3) | (high & 0x01);
    Ok(double_word_bytes(first, low))
}

fn encode_load_indirect(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr load operands")?;
    let dst = register_operand(module, operand(operands, 0)?)?;
    let (ptr, mode) = pointer_mode_operand(module, operand(operands, 1)?)?;
    if matches!(mode, PointerMode::PostIncrement | PointerMode::PreDecrement)
        && pointer_overlaps_register(ptr, dst)
    {
        return Err(Error::Malformed("avr undefined load pointer overlap"));
    }
    let base = match (ptr, mode) {
        (PointerReg::X, PointerMode::Direct) => 0x900c,
        (PointerReg::X, PointerMode::PostIncrement) => 0x900d,
        (PointerReg::X, PointerMode::PreDecrement) => 0x900e,
        (PointerReg::Y, PointerMode::Direct) => 0x8008,
        (PointerReg::Y, PointerMode::PostIncrement) => 0x9009,
        (PointerReg::Y, PointerMode::PreDecrement) => 0x900a,
        (PointerReg::Z, PointerMode::Direct) => 0x8000,
        (PointerReg::Z, PointerMode::PostIncrement) => 0x9001,
        (PointerReg::Z, PointerMode::PreDecrement) => 0x9002,
        (PointerReg::Y, PointerMode::Displacement(value)) => 0x8008 | encode_q(value)?,
        (PointerReg::Z, PointerMode::Displacement(value)) => 0x8000 | encode_q(value)?,
        (PointerReg::X, PointerMode::Displacement(_)) => {
            return Err(Error::Unsupported("avr x displacement"));
        }
    };
    Ok(base | (u16::from(dst) << 4))
}

fn encode_store_indirect(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr store operands")?;
    let src = register_operand(module, operand(operands, 1)?)?;
    let (ptr, mode) = pointer_mode_operand(module, operand(operands, 0)?)?;
    if matches!(mode, PointerMode::PostIncrement | PointerMode::PreDecrement)
        && pointer_overlaps_register(ptr, src)
    {
        return Err(Error::Malformed("avr undefined store pointer overlap"));
    }
    let base = match (ptr, mode) {
        (PointerReg::X, PointerMode::Direct) => 0x920c,
        (PointerReg::X, PointerMode::PostIncrement) => 0x920d,
        (PointerReg::X, PointerMode::PreDecrement) => 0x920e,
        (PointerReg::Y, PointerMode::Direct) => 0x8208,
        (PointerReg::Y, PointerMode::PostIncrement) => 0x9209,
        (PointerReg::Y, PointerMode::PreDecrement) => 0x920a,
        (PointerReg::Z, PointerMode::Direct) => 0x8200,
        (PointerReg::Z, PointerMode::PostIncrement) => 0x9201,
        (PointerReg::Z, PointerMode::PreDecrement) => 0x9202,
        (PointerReg::Y, PointerMode::Displacement(value)) => 0x8208 | encode_q(value)?,
        (PointerReg::Z, PointerMode::Displacement(value)) => 0x8200 | encode_q(value)?,
        (PointerReg::X, PointerMode::Displacement(_)) => {
            return Err(Error::Unsupported("avr x displacement"));
        }
    };
    Ok(base | (u16::from(src) << 4))
}

fn encode_z_reg_op(module: &AsmModule, base: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "avr z-register operands")?;
    z_pointer_operand(module, operand(operands, 0)?)?;
    let reg = register_operand(module, operand(operands, 1)?)?;
    Ok(base | (u16::from(reg) << 4))
}

fn encode_lpm_like(
    module: &AsmModule,
    base: u16,
    postinc_base: u16,
    operands: &[Operand],
) -> Result<u16> {
    match operands {
        [] => Ok(match base {
            0x9004 => 0x95c8,
            0x9006 => 0x95d8,
            _ => base,
        }),
        [dst, pointer] => {
            let reg = register_operand(module, dst)?;
            let (ptr, mode) = pointer_mode_operand(module, pointer)?;
            if ptr != PointerReg::Z {
                return Err(Error::Malformed("avr program memory pointer"));
            }
            let op = match mode {
                PointerMode::Direct | PointerMode::Displacement(0) => base,
                PointerMode::PostIncrement if reg < 30 => postinc_base,
                PointerMode::PostIncrement => {
                    return Err(Error::Malformed(
                        "avr undefined program load pointer overlap",
                    ));
                }
                PointerMode::PreDecrement | PointerMode::Displacement(_) => {
                    return Err(Error::Unsupported("avr program memory pointer mode"));
                }
            };
            Ok(op | (u16::from(reg) << 4))
        }
        _ => Err(Error::Malformed("avr program memory operands")),
    }
}

fn encode_spm(module: &AsmModule, operands: &[Operand]) -> Result<u16> {
    match operands {
        [] => Ok(0x95e8),
        [pointer] => {
            let (ptr, mode) = pointer_mode_operand(module, pointer)?;
            if ptr == PointerReg::Z && mode == PointerMode::PostIncrement {
                Ok(0x95f8)
            } else {
                Err(Error::Malformed("avr spm post-increment operand"))
            }
        }
        _ => Err(Error::Malformed("avr spm operands")),
    }
}

const fn is_32_bit_prefix(word: u16) -> bool {
    matches!(word & 0xfe0f, 0x9000 | 0x9200) || matches!(word & 0xfe0e, 0x940c | 0x940e)
}

fn decode_32(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(raw) = bytes.get(..4) else {
        return Ok(None);
    };
    let second = u16::from_le_bytes(
        raw.get(2..4)
            .ok_or(Error::Malformed("avr 32-bit instruction"))?
            .try_into()
            .ok()
            .ok_or(Error::Malformed("avr 32-bit instruction"))?,
    );
    let decoded = if word & 0xfe0f == 0x9000 {
        decoded_lds(module, word, second, raw)?
    } else if word & 0xfe0f == 0x9200 {
        decoded_sts(module, word, second, raw)?
    } else if word & 0xfe0e == 0x940c {
        decoded_abs(module, "jmp", word, second, raw)?
    } else if word & 0xfe0e == 0x940e {
        decoded_abs(module, "call", word, second, raw)?
    } else {
        return Ok(None);
    };
    Ok(Some((decoded, 4)))
}

fn decoded_lds(module: &mut AsmModule, word: u16, address: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "lds", raw)?;
    instruction
        .operands
        .push(decoded_register(module, d_field(word))?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(address))));
    Ok(instruction)
}

fn decoded_sts(module: &mut AsmModule, word: u16, address: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "sts", raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(address))));
    instruction
        .operands
        .push(decoded_register(module, d_field(word))?);
    Ok(instruction)
}

fn decoded_abs(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    low: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let high = (((word >> 3) & 0x3e) | (word & 0x01)) & 0x3f;
    let address = ((u32::from(high) << 16) | u32::from(low)) << 1;
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(address))));
    Ok(instruction)
}

fn decode_word(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    if let Some(def) = FIXED_DEFS.iter().find(|def| def.word == word) {
        return decoded(module, def.mnemonic, raw);
    }
    for def in REG_DEFS {
        if word & 0xfe0f == def.base {
            let mut instruction = decoded(module, def.mnemonic, raw)?;
            instruction
                .operands
                .push(decoded_register(module, d_field(word))?);
            return Ok(instruction);
        }
    }
    for def in REG_REG_DEFS {
        if word & 0xfc00 == def.base {
            let mut instruction = decoded(module, def.mnemonic, raw)?;
            instruction
                .operands
                .push(decoded_register(module, d_field(word))?);
            instruction
                .operands
                .push(decoded_register(module, r_field(word))?);
            return Ok(instruction);
        }
    }
    for def in HIGH_IMM_DEFS {
        if word & 0xf000 == def.base
            && matches!(
                def.mnemonic,
                "cpi" | "sbci" | "subi" | "ori" | "andi" | "ldi"
            )
        {
            let mut instruction = decoded(module, def.mnemonic, raw)?;
            instruction
                .operands
                .push(decoded_register(module, 16 + u8_field(word, 4, 4))?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(
                    high_imm_field(word),
                ))));
            return Ok(instruction);
        }
    }
    if let Some(instruction) = decode_misc(module, word, raw)? {
        return Ok(instruction);
    }
    decoded_raw16(module, word, raw)
}

fn decode_misc(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Option<Instruction>> {
    if word & 0xff00 == 0x0100 {
        return Ok(Some(decode_movw(module, word, raw)?));
    }
    if word & 0xff00 == 0x0200 {
        return Ok(Some(decode_muls(module, word, raw)?));
    }
    if word & 0xff88 == 0x0300 {
        return Ok(Some(decode_mul_high(module, word, raw)?));
    }
    if word == 0x95f8 {
        return Ok(Some(decode_spm_postincrement(module, raw)?));
    }
    if word & 0xff00 == 0x9600 {
        let instruction = decode_word_imm(module, "adiw", word, raw)?;
        return Ok(Some(instruction));
    }
    if word & 0xff00 == 0x9700 {
        let instruction = decode_word_imm(module, "sbiw", word, raw)?;
        return Ok(Some(instruction));
    }
    if word & 0xfc00 == 0x9400 {
        return decode_status_and_des(module, word, raw);
    }
    for def in IO_BIT_DEFS {
        if word & 0xff00 == def.base {
            return Ok(Some(decode_io_bit(module, def.mnemonic, word, raw)?));
        }
    }
    for def in IO_DEFS {
        if word & 0xf800 == def.base {
            return Ok(Some(decode_io(module, *def, word, raw)?));
        }
    }
    if word & 0xf800 == 0xa000 {
        return Ok(Some(decode_short_lds(module, "lds16", word, raw)?));
    }
    if word & 0xf800 == 0xa800 {
        return Ok(Some(decode_short_sts(module, "sts16", word, raw)?));
    }
    if word & 0xfc00 == 0xf000 {
        return Ok(Some(decode_branch(module, true, word, raw)?));
    }
    if word & 0xfc00 == 0xf400 {
        return Ok(Some(decode_branch(module, false, word, raw)?));
    }
    for def in REG_BIT_DEFS {
        if word & 0xfe08 == def.base {
            return Ok(Some(decode_reg_bit(module, def.mnemonic, word, raw)?));
        }
    }
    if word & 0xf000 == 0xc000 {
        return Ok(Some(decode_relative(module, "rjmp", word, raw)?));
    }
    if word & 0xf000 == 0xd000 {
        return Ok(Some(decode_relative(module, "rcall", word, raw)?));
    }
    if let Some(instruction) = decode_indirect(module, word, raw)? {
        return Ok(Some(instruction));
    }
    Ok(None)
}

fn decode_movw(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "movw", raw)?;
    instruction
        .operands
        .push(decoded_register(module, u8_field(word, 4, 4) * 2)?);
    instruction
        .operands
        .push(decoded_register(module, u8_field(word, 0, 4) * 2)?);
    Ok(instruction)
}

fn decode_muls(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "muls", raw)?;
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 4, 4))?);
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 0, 4))?);
    Ok(instruction)
}

fn decode_mul_high(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    let offset = word & 0x0088;
    let mnemonic = match offset {
        0x0008 => "fmul",
        0x0080 => "fmuls",
        0x0088 => "fmulsu",
        _ => "mulsu",
    };
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 4, 3))?);
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 0, 3))?);
    Ok(instruction)
}

fn decode_status_and_des(
    module: &mut AsmModule,
    word: u16,
    raw: &[u8],
) -> Result<Option<Instruction>> {
    if word & 0xff8f == 0x9408 {
        let mut instruction = decoded(module, "bset", raw)?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(u8_field(
                word, 4, 3,
            )))));
        return Ok(Some(instruction));
    }
    if word & 0xff8f == 0x9488 {
        let mut instruction = decoded(module, "bclr", raw)?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(u8_field(
                word, 4, 3,
            )))));
        return Ok(Some(instruction));
    }
    if word & 0xff0f == 0x940b {
        let mut instruction = decoded(module, "des", raw)?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(u8_field(
                word, 4, 4,
            )))));
        return Ok(Some(instruction));
    }
    Ok(None)
}

fn decode_word_imm(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    let reg = 24 + u8_field(word, 4, 2) * 2;
    let imm = ((word >> 2) & 0x30) | (word & 0x0f);
    instruction.operands.push(decoded_register(module, reg)?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(imm))));
    Ok(instruction)
}

fn decode_io_bit(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            (word >> 3) & 0x1f,
        ))));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word & 0x07))));
    Ok(instruction)
}

fn decode_io(module: &mut AsmModule, def: IoDef, word: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, def.mnemonic, raw)?;
    let reg = d_field(word);
    let io = ((word >> 5) & 0x30) | (word & 0x0f);
    match def.order {
        IoOrder::RegIo => {
            instruction.operands.push(decoded_register(module, reg)?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(io))));
        }
        IoOrder::IoReg => {
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(io))));
            instruction.operands.push(decoded_register(module, reg)?);
        }
    }
    Ok(instruction)
}

fn decode_short_lds(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 4, 4))?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            short_data_address(word),
        ))));
    Ok(instruction)
}

fn decode_short_sts(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            short_data_address(word),
        ))));
    instruction
        .operands
        .push(decoded_register(module, 16 + u8_field(word, 4, 4))?);
    Ok(instruction)
}

fn decode_branch(module: &mut AsmModule, set: bool, word: u16, raw: &[u8]) -> Result<Instruction> {
    let bit = u8_field(word, 0, 3);
    let mnemonic = BRANCH_ALIASES
        .iter()
        .find(|alias| alias.set == set && alias.bit == bit)
        .map_or(if set { "brbs" } else { "brbc" }, |alias| alias.mnemonic);
    let mut instruction = decoded(module, mnemonic, raw)?;
    let disp = sign_extend(u32::from((word >> 3) & 0x7f), 7);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(disp)));
    Ok(instruction)
}

fn decode_reg_bit(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(decoded_register(module, d_field(word))?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word & 0x07))));
    Ok(instruction)
}

fn decode_relative(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(sign_extend(
            u32::from(word & 0x0fff),
            12,
        ))));
    Ok(instruction)
}

fn decode_indirect(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Option<Instruction>> {
    if let Some((mnemonic, pointer, mode, reg)) = decode_ld_indirect(word) {
        if matches!(mode, PointerMode::PostIncrement | PointerMode::PreDecrement)
            && pointer_overlaps_register(pointer, reg)
        {
            return Ok(None);
        }
        let mut instruction = decoded(module, mnemonic, raw)?;
        instruction.operands.push(decoded_register(module, reg)?);
        instruction
            .operands
            .push(decoded_pointer_mode(module, pointer, mode)?);
        return Ok(Some(instruction));
    }
    if let Some((mnemonic, pointer, mode, reg)) = decode_st_indirect(word) {
        if matches!(mode, PointerMode::PostIncrement | PointerMode::PreDecrement)
            && pointer_overlaps_register(pointer, reg)
        {
            return Ok(None);
        }
        let mut instruction = decoded(module, mnemonic, raw)?;
        instruction
            .operands
            .push(decoded_pointer_mode(module, pointer, mode)?);
        instruction.operands.push(decoded_register(module, reg)?);
        return Ok(Some(instruction));
    }
    if let Some((mnemonic, reg)) = decode_z_reg_op(word) {
        let mut instruction = decoded(module, mnemonic, raw)?;
        instruction
            .operands
            .push(decoded_pointer_register(module, PointerReg::Z)?);
        instruction.operands.push(decoded_register(module, reg)?);
        return Ok(Some(instruction));
    }
    // Bit zero selects the post-increment form, so it must not participate in
    // the opcode comparison.
    if word & 0xfe0e == 0x9004 {
        if word & 1 != 0 && d_field(word) >= 30 {
            return Ok(None);
        }
        return Ok(Some(decode_lpm_like(module, "lpm", word, raw)?));
    }
    if word & 0xfe0e == 0x9006 {
        if word & 1 != 0 && d_field(word) >= 30 {
            return Ok(None);
        }
        return Ok(Some(decode_lpm_like(module, "elpm", word, raw)?));
    }
    Ok(None)
}

fn decode_spm_postincrement(module: &mut AsmModule, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "spm", raw)?;
    instruction
        .operands
        .push(decoded_update(module, PointerReg::Z, "post-increment")?);
    Ok(instruction)
}

fn decode_ld_indirect(word: u16) -> Option<(&'static str, PointerReg, PointerMode, u8)> {
    let reg = d_field(word);
    match word & 0xfe0f {
        0x900c => Some(("ld", PointerReg::X, PointerMode::Direct, reg)),
        0x900d => Some(("ld", PointerReg::X, PointerMode::PostIncrement, reg)),
        0x900e => Some(("ld", PointerReg::X, PointerMode::PreDecrement, reg)),
        0x8008 => Some(("ld", PointerReg::Y, PointerMode::Direct, reg)),
        0x9009 => Some(("ld", PointerReg::Y, PointerMode::PostIncrement, reg)),
        0x900a => Some(("ld", PointerReg::Y, PointerMode::PreDecrement, reg)),
        0x8000 => Some(("ld", PointerReg::Z, PointerMode::Direct, reg)),
        0x9001 => Some(("ld", PointerReg::Z, PointerMode::PostIncrement, reg)),
        0x9002 => Some(("ld", PointerReg::Z, PointerMode::PreDecrement, reg)),
        _ if word & 0xd208 == 0x8008 => Some((
            "ldd",
            PointerReg::Y,
            PointerMode::Displacement(i128::from(q_field(word))),
            reg,
        )),
        _ if word & 0xd208 == 0x8000 => Some((
            "ldd",
            PointerReg::Z,
            PointerMode::Displacement(i128::from(q_field(word))),
            reg,
        )),
        _ => None,
    }
}

fn decode_st_indirect(word: u16) -> Option<(&'static str, PointerReg, PointerMode, u8)> {
    let reg = d_field(word);
    match word & 0xfe0f {
        0x920c => Some(("st", PointerReg::X, PointerMode::Direct, reg)),
        0x920d => Some(("st", PointerReg::X, PointerMode::PostIncrement, reg)),
        0x920e => Some(("st", PointerReg::X, PointerMode::PreDecrement, reg)),
        0x8208 => Some(("st", PointerReg::Y, PointerMode::Direct, reg)),
        0x9209 => Some(("st", PointerReg::Y, PointerMode::PostIncrement, reg)),
        0x920a => Some(("st", PointerReg::Y, PointerMode::PreDecrement, reg)),
        0x8200 => Some(("st", PointerReg::Z, PointerMode::Direct, reg)),
        0x9201 => Some(("st", PointerReg::Z, PointerMode::PostIncrement, reg)),
        0x9202 => Some(("st", PointerReg::Z, PointerMode::PreDecrement, reg)),
        _ if word & 0xd208 == 0x8208 => Some((
            "std",
            PointerReg::Y,
            PointerMode::Displacement(i128::from(q_field(word))),
            reg,
        )),
        _ if word & 0xd208 == 0x8200 => Some((
            "std",
            PointerReg::Z,
            PointerMode::Displacement(i128::from(q_field(word))),
            reg,
        )),
        _ => None,
    }
}

fn decode_z_reg_op(word: u16) -> Option<(&'static str, u8)> {
    let mnemonic = match word & 0xfe0f {
        0x9204 => "xch",
        0x9205 => "las",
        0x9206 => "lac",
        0x9207 => "lat",
        _ => return None,
    };
    Some((mnemonic, d_field(word)))
}

fn decode_lpm_like(
    module: &mut AsmModule,
    mnemonic: &'static str,
    word: u16,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = decoded(module, mnemonic, raw)?;
    instruction
        .operands
        .push(decoded_register(module, d_field(word))?);
    let pointer = if word & 0x0001 == 0 {
        decoded_memory(module, PointerReg::Z, None)?
    } else {
        decoded_update(module, PointerReg::Z, "post-increment")?
    };
    instruction.operands.push(pointer);
    Ok(instruction)
}

fn decoded(module: &mut AsmModule, mnemonic: &'static str, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw16(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "insn", raw)?;
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "avr raw instruction")?;
    let value = immediate_i128(module, operand(operands, 0)?, "avr raw instruction")?;
    if let Ok(word) = u16::try_from(value) {
        return Ok(word_bytes(word));
    }
    let value = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("avr raw instruction"))?;
    Ok(value.to_le_bytes().to_vec())
}

fn pointer_memory(
    module: &AsmModule,
    memory: &MemoryOperand,
) -> Result<(PointerReg, Option<i128>)> {
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("avr indexed memory operand"));
    }
    let Some(base) = &memory.base else {
        return Err(Error::Malformed("avr memory base"));
    };
    let pointer = pointer_register(module, base)?;
    let disp = match &memory.displacement {
        Some(expr) => Some(expr_value(module, expr, "avr memory displacement")?),
        None => None,
    };
    Ok((pointer, disp))
}

fn pointer_mode_operand(
    module: &AsmModule,
    operand: &Operand,
) -> Result<(PointerReg, PointerMode)> {
    match operand {
        Operand::Memory(memory) => {
            let (pointer, displacement) = pointer_memory(module, memory)?;
            Ok((
                pointer,
                displacement.map_or(PointerMode::Direct, PointerMode::Displacement),
            ))
        }
        Operand::Register(register) => {
            Ok((pointer_register(module, register)?, PointerMode::Direct))
        }
        Operand::TargetSpecific { kind, fields } => {
            let mode = match module.resolve(*kind)? {
                "post-increment" => PointerMode::PostIncrement,
                "pre-decrement" => PointerMode::PreDecrement,
                _ => return Err(Error::Malformed("avr pointer update mode")),
            };
            let [Operand::Register(register)] = fields.as_slice() else {
                return Err(Error::Malformed("avr pointer update operand"));
            };
            Ok((pointer_register(module, register)?, mode))
        }
        _ => Err(Error::Malformed("avr pointer operand")),
    }
}

fn z_pointer_operand(module: &AsmModule, operand: &Operand) -> Result<()> {
    let pointer = match operand {
        Operand::Register(register) => pointer_register(module, register)?,
        Operand::Memory(memory) => {
            let (pointer, disp) = pointer_memory(module, memory)?;
            if matches!(disp, None | Some(0)) {
                pointer
            } else {
                return Err(Error::Malformed("avr z pointer displacement"));
            }
        }
        _ => return Err(Error::Malformed("avr z pointer operand")),
    };
    if pointer == PointerReg::Z {
        Ok(())
    } else {
        Err(Error::Malformed("avr z pointer operand"))
    }
}

fn decoded_memory(
    module: &mut AsmModule,
    pointer: PointerReg,
    disp: Option<i128>,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: module.intern(pointer_name(pointer))?,
        class: Some(module.intern("ptr")?),
        index: Some(pointer_index(pointer)),
    });
    memory.displacement = disp.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn decoded_pointer_mode(
    module: &mut AsmModule,
    pointer: PointerReg,
    mode: PointerMode,
) -> Result<Operand> {
    match mode {
        PointerMode::Direct => decoded_memory(module, pointer, None),
        PointerMode::Displacement(value) => decoded_memory(module, pointer, Some(value)),
        PointerMode::PostIncrement => decoded_update(module, pointer, "post-increment"),
        PointerMode::PreDecrement => decoded_update(module, pointer, "pre-decrement"),
    }
}

fn decoded_update(
    module: &mut AsmModule,
    pointer: PointerReg,
    kind: &'static str,
) -> Result<Operand> {
    let fields = alloc::vec![decoded_pointer_register(module, pointer)?];
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields,
    })
}

fn decoded_pointer_register(module: &mut AsmModule, pointer: PointerReg) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(pointer_name(pointer))?,
        class: Some(module.intern("ptr")?),
        index: Some(pointer_index(pointer)),
    }))
}

fn pointer_register(module: &AsmModule, register: &Register) -> Result<PointerReg> {
    let name = module.resolve(register.name)?;
    match name.trim_start_matches('%').to_ascii_lowercase().as_str() {
        "x" => Ok(PointerReg::X),
        "y" => Ok(PointerReg::Y),
        "z" => Ok(PointerReg::Z),
        _ => Err(Error::Malformed("avr pointer register")),
    }
}

const fn pointer_name(pointer: PointerReg) -> &'static str {
    match pointer {
        PointerReg::X => "x",
        PointerReg::Y => "y",
        PointerReg::Z => "z",
    }
}

const fn pointer_index(pointer: PointerReg) -> u16 {
    match pointer {
        PointerReg::X => 26,
        PointerReg::Y => 28,
        PointerReg::Z => 30,
    }
}

const fn pointer_overlaps_register(pointer: PointerReg, register: u8) -> bool {
    let pointer = pointer_index(pointer);
    let register = register as u16;
    register == pointer || register == pointer + 1
}

fn register_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(register) => register_value(module, register),
        _ => Err(Error::Malformed("avr register operand")),
    }
}

fn register_value(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("avr register"))?;
        if index < 32 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("avr register"));
    }
    let name = module.resolve(register.name)?;
    parse_register_name(name).ok_or(Error::Malformed("avr register"))
}

fn parse_register_name(name: &str) -> Option<u8> {
    let name = name.trim_start_matches(['%', '$']).to_ascii_lowercase();
    if let Some(raw) = name.strip_prefix('r') {
        let Ok(value) = raw.parse::<u8>() else {
            return None;
        };
        return (value < 32).then_some(value);
    }
    match name.as_str() {
        "x" | "xl" => Some(26),
        "xh" => Some(27),
        "y" | "yl" => Some(28),
        "yh" => Some(29),
        "z" | "zl" => Some(30),
        "zh" => Some(31),
        _ => None,
    }
}

fn decoded_register(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}

fn bit_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let bit = immediate_u8(module, operand, "avr bit")?;
    if bit > 7 {
        return Err(Error::ValueOutOfRange("avr bit"));
    }
    Ok(bit)
}

fn checked_reg_range(reg: u8, first: u8, count: u8, what: &'static str) -> Result<u8> {
    let end = first
        .checked_add(count)
        .ok_or(Error::ValueOutOfRange(what))?;
    if (first..end).contains(&reg) {
        Ok(reg - first)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn immediate_u8(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u8> {
    let value = immediate_i128(module, operand, what)?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn immediate_u16(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u16> {
    let value = immediate_i128(module, operand, what)?;
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn immediate_u32(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u32> {
    let value = immediate_i128(module, operand, what)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn immediate_i128(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value(_module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("avr instruction operand"))
}

const fn encode_rr_bits(dst: u8, src: u8) -> u16 {
    (dst as u16) << 4 | ((src as u16) & 0x0f) | (((src as u16) & 0x10) << 5)
}

fn encode_q(value: i128) -> Result<u16> {
    let q = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("avr displacement"))?;
    if q > 63 {
        return Err(Error::ValueOutOfRange("avr displacement"));
    }
    Ok((q & 0x07) | ((q & 0x18) << 7) | ((q & 0x20) << 8))
}

fn d_field(word: u16) -> u8 {
    u8::try_from((word >> 4) & 0x1f).unwrap_or(0)
}

fn r_field(word: u16) -> u8 {
    u8::try_from((word & 0x0f) | ((word >> 5) & 0x10)).unwrap_or(0)
}

fn high_imm_field(word: u16) -> u8 {
    u8::try_from(((word >> 4) & 0xf0) | (word & 0x0f)).unwrap_or(0)
}

fn q_field(word: u16) -> u8 {
    u8::try_from((word & 0x07) | ((word >> 7) & 0x18) | ((word >> 8) & 0x20)).unwrap_or(0)
}

fn short_data_address(word: u16) -> u8 {
    u8::try_from(((word >> 4) & 0x70) | (word & 0x0f)).unwrap_or(0)
}

fn u8_field(word: u16, shift: u8, bits: u8) -> u8 {
    u8::try_from((word >> shift) & ((1_u16 << bits) - 1)).unwrap_or(0)
}

fn signed_bits(value: i128, bits: u8) -> Result<u16> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange("avr signed immediate"));
    }
    let mask = (1_i128 << bits) - 1;
    u16::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange("avr signed immediate"))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 128_u8 - bits;
    (i128::from(value) << shift) >> shift
}

fn word_bytes(word: u16) -> Vec<u8> {
    word.to_le_bytes().to_vec()
}

fn double_word_bytes(first: u16, second: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&first.to_le_bytes());
    bytes.extend_from_slice(&second.to_le_bytes());
    bytes
}

#[cfg(test)]
#[expect(
    clippy::too_many_lines,
    reason = "AVR table and helper coverage uses long exhaustive tests"
)]
mod tests {
    use super::{ARCHITECTURE_FORMS, INSTRUCTION_FORMS, backend};
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSection, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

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

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        must!(backend().encode_instruction(module, &instruction))
    }

    fn family_union_module() -> AsmModule {
        let mut module = AsmModule::from_target_spec(TargetSpec::avr());
        let mode = must!(module.intern("avr"));
        module.target_mut().mode = Some(mode);
        module
    }

    #[test]
    fn metadata_reports_raw_lossless_avr_support() {
        assert!(INSTRUCTION_FORMS > super::INSTRUCTIONS.len());
    }

    #[test]
    fn concrete_object_profiles_gate_encoding_decoding_and_cached_bytes() {
        let mut avr2 = AsmModule::from_target_spec(TargetSpec::avr());
        assert_eq!(encode(&mut avr2, "nop", vec![]), [0x00, 0x00]);
        let jmp = Instruction::new(0, must!(avr2.intern("jmp")));
        assert!(backend().encode_instruction(&avr2, &jmp).is_err());
        let mut spm_update = Instruction::new(0, must!(avr2.intern("spm")));
        spm_update.operands.push(imm(0));
        assert!(backend().encode_instruction(&avr2, &spm_update).is_err());
        assert!(
            backend()
                .decode_instruction(&mut avr2, &[0x19, 0x94])
                .is_err()
        );

        let mut cached = Instruction::new(0, must!(avr2.intern("eijmp")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0x19, 0x94],
            canonical: true,
        });
        assert!(backend().encode_instruction(&avr2, &cached).is_err());

        let mut avr3 = AsmModule::from_target_spec(TargetSpec::avr());
        let mode = must!(avr3.intern("avr3"));
        avr3.target_mut().mode = Some(mode);
        let jump_operands = vec![imm(0)];
        assert_eq!(
            encode(&mut avr3, "jmp", jump_operands),
            [0x0c, 0x94, 0x00, 0x00]
        );
        let des = Instruction::new(0, must!(avr3.intern("des")));
        assert!(backend().encode_instruction(&avr3, &des).is_err());

        let mut avr5 = AsmModule::from_target_spec(TargetSpec::avr());
        let mode = must!(avr5.intern("avr5"));
        avr5.target_mut().mode = Some(mode);
        let multiply = vec![reg(&mut avr5, "r16", 16), reg(&mut avr5, "r17", 17)];
        assert_eq!(encode(&mut avr5, "mul", multiply), [0x01, 0x9f]);
        let extended_jump = Instruction::new(0, must!(avr5.intern("eijmp")));
        assert!(backend().encode_instruction(&avr5, &extended_jump).is_err());

        let unsupported = must!(avr3.intern("avr6"));
        avr3.target_mut().mode = Some(unsupported);
        let nop = Instruction::new(0, must!(avr3.intern("nop")));
        assert!(backend().encode_instruction(&avr3, &nop).is_err());
    }

    #[test]
    fn encodes_common_avr_forms() {
        let mut module = family_union_module();
        assert_eq!(encode(&mut module, "nop", vec![]), [0x00, 0x00]);
        let clear_alias = vec![reg(&mut module, "r16", 16)];
        assert_eq!(encode(&mut module, "clr", clear_alias), [0x00, 0x27]);
        let load_immediate = vec![reg(&mut module, "r16", 16), imm(42)];
        assert_eq!(encode(&mut module, "ldi", load_immediate), [0x0a, 0xe2]);
        let all_bits = vec![reg(&mut module, "r20", 20)];
        assert_eq!(encode(&mut module, "ser", all_bits), [0x4f, 0xef]);
        let register_add = vec![reg(&mut module, "r18", 18), reg(&mut module, "r19", 19)];
        assert_eq!(encode(&mut module, "add", register_add), [0x23, 0x0f]);
        let direct_load = vec![reg(&mut module, "r24", 24), imm(0x1234)];
        assert_eq!(
            encode(&mut module, "lds", direct_load),
            [0x80, 0x91, 0x34, 0x12]
        );
        let short_load = vec![reg(&mut module, "r16", 16), imm(0x40)];
        assert_eq!(encode(&mut module, "lds16", short_load), [0x00, 0xa4]);
        let short_store = vec![imm(0x40), reg(&mut module, "r16", 16)];
        assert_eq!(encode(&mut module, "sts16", short_store), [0x00, 0xac]);
        let xmega_swap = vec![reg(&mut module, "z", 30), reg(&mut module, "r16", 16)];
        assert_eq!(encode(&mut module, "xch", xmega_swap), [0x04, 0x93]);
        let page_write = vec![update(&mut module, "post-increment", "z", 30)];
        assert_eq!(encode(&mut module, "spm", page_write), [0xf8, 0x95]);
        assert_eq!(encode(&mut module, "rjmp", vec![imm(2)]), [0x02, 0xc0]);
        assert_eq!(encode(&mut module, "ret", vec![]), [0x08, 0x95]);
    }

    #[test]
    fn every_documented_syntax_form_round_trips_structurally() {
        let mut module = family_union_module();
        let mut covered = BTreeSet::new();

        for def in super::FIXED_DEFS {
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, ""),
                def.mnemonic,
                vec![],
            );
        }
        for def in super::REG_DEFS {
            let suffix = if def.mnemonic == "push" { " Rr" } else { " Rd" };
            let operand = reg(&mut module, "r7", 7);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, suffix),
                def.mnemonic,
                vec![operand],
            );
        }
        for def in super::REG_REG_DEFS {
            let dst = reg(&mut module, "r5", 5);
            let src = reg(&mut module, "r21", 21);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, " Rd,Rr"),
                def.mnemonic,
                vec![dst, src],
            );
        }
        for def in super::HIGH_IMM_DEFS {
            let dst = reg(&mut module, "r20", 20);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, " Rd,K"),
                def.mnemonic,
                vec![dst, imm(0x5a)],
            );
        }
        for def in super::WORD_IMM_DEFS {
            let dst = reg(&mut module, "r28", 28);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, " Rd,K"),
                def.mnemonic,
                vec![dst, imm(42)],
            );
        }
        for def in super::IO_DEFS {
            let register = reg(&mut module, "r9", 9);
            let (label, operands) = match def.order {
                super::IoOrder::RegIo => {
                    (form_label(def.mnemonic, " Rd,A"), vec![register, imm(37)])
                }
                super::IoOrder::IoReg => {
                    (form_label(def.mnemonic, " A,Rr"), vec![imm(37), register])
                }
            };
            roundtrip_form(&mut module, &mut covered, label, def.mnemonic, operands);
        }
        for def in super::IO_BIT_DEFS {
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, " A,b"),
                def.mnemonic,
                vec![imm(17), imm(5)],
            );
        }
        for def in super::REG_BIT_DEFS {
            let suffix = if def.mnemonic == "bld" {
                " Rd,b"
            } else {
                " Rr,b"
            };
            let register = reg(&mut module, "r13", 13);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, suffix),
                def.mnemonic,
                vec![register, imm(6)],
            );
        }
        for alias in super::BRANCH_ALIASES {
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(alias.mnemonic, " k"),
                alias.mnemonic,
                vec![imm(-7)],
            );
        }
        for def in super::MUL_HIGH_DEFS {
            let dst = reg(&mut module, "r16", 16);
            let src = reg(&mut module, "r17", 17);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(def.mnemonic, " Rd,Rr"),
                def.mnemonic,
                vec![dst, src],
            );
        }

        for (label, mnemonic, register) in [
            ("clr Rd", "clr", 3),
            ("tst Rd", "tst", 4),
            ("lsl Rd", "lsl", 5),
            ("rol Rd", "rol", 6),
            ("ser Rd", "ser", 16),
        ] {
            let operand = reg(&mut module, "r", register);
            roundtrip_form(&mut module, &mut covered, label, mnemonic, vec![operand]);
        }
        for (label, mnemonic) in [("rjmp k", "rjmp"), ("rcall k", "rcall")] {
            roundtrip_form(&mut module, &mut covered, label, mnemonic, vec![imm(-17)]);
        }
        for (label, mnemonic) in [("brbs s,k", "brbs"), ("brbc s,k", "brbc")] {
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                mnemonic,
                vec![imm(3), imm(11)],
            );
        }
        for (label, mnemonic) in [("bset s", "bset"), ("bclr s", "bclr")] {
            roundtrip_form(&mut module, &mut covered, label, mnemonic, vec![imm(4)]);
        }
        roundtrip_form(&mut module, &mut covered, "des K", "des", vec![imm(9)]);

        let lds_register = reg(&mut module, "r23", 23);
        roundtrip_form(
            &mut module,
            &mut covered,
            "lds Rd,k",
            "lds",
            vec![lds_register, imm(0x9abc)],
        );
        let sts_register = reg(&mut module, "r12", 12);
        roundtrip_form(
            &mut module,
            &mut covered,
            "sts k,Rr",
            "sts",
            vec![imm(0x4567), sts_register],
        );
        let short_lds_register = reg(&mut module, "r19", 19);
        roundtrip_form(
            &mut module,
            &mut covered,
            "lds16 Rd,k",
            "lds16",
            vec![short_lds_register, imm(0x55)],
        );
        let short_sts_register = reg(&mut module, "r21", 21);
        roundtrip_form(
            &mut module,
            &mut covered,
            "sts16 k,Rr",
            "sts16",
            vec![imm(0x6a), short_sts_register],
        );
        for (label, mnemonic) in [("jmp k", "jmp"), ("call k", "call")] {
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                mnemonic,
                vec![imm(0x12_3456)],
            );
        }
        let movw_dst = reg(&mut module, "r24", 24);
        let movw_src = reg(&mut module, "r6", 6);
        roundtrip_form(
            &mut module,
            &mut covered,
            "movw Rd,Rr",
            "movw",
            vec![movw_dst, movw_src],
        );

        for (label, pointer, mode) in [
            ("ld Rd,X", "x", None),
            ("ld Rd,Y", "y", None),
            ("ld Rd,Z", "z", None),
        ] {
            let destination = reg(&mut module, "r0", 0);
            let address = mem(&mut module, pointer, pointer_number(pointer), mode);
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "ld",
                vec![destination, address],
            );
        }
        for (label, pointer, kind) in [
            ("ld Rd,X+", "x", "post-increment"),
            ("ld Rd,-X", "x", "pre-decrement"),
            ("ld Rd,Y+", "y", "post-increment"),
            ("ld Rd,-Y", "y", "pre-decrement"),
            ("ld Rd,Z+", "z", "post-increment"),
            ("ld Rd,-Z", "z", "pre-decrement"),
        ] {
            let destination = reg(&mut module, "r0", 0);
            let address = update(&mut module, kind, pointer, pointer_number(pointer));
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "ld",
                vec![destination, address],
            );
        }
        for (label, pointer) in [("ldd Rd,Y+q", "y"), ("ldd Rd,Z+q", "z")] {
            let destination = reg(&mut module, "r0", 0);
            let address = mem(&mut module, pointer, pointer_number(pointer), Some(27));
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "ldd",
                vec![destination, address],
            );
        }

        for (label, pointer) in [("st X,Rr", "x"), ("st Y,Rr", "y"), ("st Z,Rr", "z")] {
            let address = mem(&mut module, pointer, pointer_number(pointer), None);
            let source = reg(&mut module, "r0", 0);
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "st",
                vec![address, source],
            );
        }
        for (label, pointer, kind) in [
            ("st X+,Rr", "x", "post-increment"),
            ("st -X,Rr", "x", "pre-decrement"),
            ("st Y+,Rr", "y", "post-increment"),
            ("st -Y,Rr", "y", "pre-decrement"),
            ("st Z+,Rr", "z", "post-increment"),
            ("st -Z,Rr", "z", "pre-decrement"),
        ] {
            let address = update(&mut module, kind, pointer, pointer_number(pointer));
            let source = reg(&mut module, "r0", 0);
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "st",
                vec![address, source],
            );
        }
        for (label, pointer) in [("std Y+q,Rr", "y"), ("std Z+q,Rr", "z")] {
            let address = mem(&mut module, pointer, pointer_number(pointer), Some(51));
            let source = reg(&mut module, "r0", 0);
            roundtrip_form(
                &mut module,
                &mut covered,
                label,
                "std",
                vec![address, source],
            );
        }

        for mnemonic in ["xch", "las", "lac", "lat"] {
            let pointer = reg(&mut module, "z", 30);
            let register = reg(&mut module, "r8", 8);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(mnemonic, " Z,Rd"),
                mnemonic,
                vec![pointer, register],
            );
        }
        for mnemonic in ["lpm", "elpm"] {
            let direct_register = reg(&mut module, "r8", 8);
            let direct_pointer = mem(&mut module, "z", 30, None);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(mnemonic, " Rd,Z"),
                mnemonic,
                vec![direct_register, direct_pointer],
            );
            let update_register = reg(&mut module, "r8", 8);
            let update_pointer = update(&mut module, "post-increment", "z", 30);
            roundtrip_form(
                &mut module,
                &mut covered,
                form_label(mnemonic, " Rd,Z+"),
                mnemonic,
                vec![update_register, update_pointer],
            );
        }
        let spm_pointer = update(&mut module, "post-increment", "z", 30);
        roundtrip_form(
            &mut module,
            &mut covered,
            "spm Z+",
            "spm",
            vec![spm_pointer],
        );

        let expected = ARCHITECTURE_FORMS.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(ARCHITECTURE_FORMS.len(), 144);
        assert_eq!(expected.len(), ARCHITECTURE_FORMS.len());
        assert_eq!(covered, expected);
    }

    #[test]
    fn operand_boundaries_and_undefined_forms_are_exact() {
        let mut module = family_union_module();

        for def in super::REG_DEFS {
            for index in [0, 31] {
                let register = reg(&mut module, "r", index);
                assert!(super::encode_instruction(&module, def.mnemonic, &[register]).is_ok());
            }
        }
        for def in super::REG_REG_DEFS {
            for (dst, src) in [(0, 0), (31, 31), (0, 31), (31, 0)] {
                let dst = reg(&mut module, "r", dst);
                let src = reg(&mut module, "r", src);
                assert!(super::encode_instruction(&module, def.mnemonic, &[dst, src]).is_ok());
            }
        }
        for def in super::HIGH_IMM_DEFS {
            for (register, immediate) in [(16, 0), (31, 255)] {
                let register = reg(&mut module, "r", register);
                assert!(
                    super::encode_instruction(&module, def.mnemonic, &[register, imm(immediate)])
                        .is_ok()
                );
            }
        }
        let cbr_low = reg(&mut module, "r", 16);
        assert_eq!(
            encode(&mut module, "cbr", vec![cbr_low, imm(0xf0)]),
            [0x0f, 0x70]
        );
        let cbr_high = reg(&mut module, "r", 31);
        assert_eq!(
            encode(&mut module, "cbr", vec![cbr_high, imm(0xff)]),
            [0xf0, 0x70]
        );
        for def in super::WORD_IMM_DEFS {
            for (register, immediate) in [(24, 0), (30, 63)] {
                let register = reg(&mut module, "r", register);
                assert!(
                    super::encode_instruction(&module, def.mnemonic, &[register, imm(immediate)])
                        .is_ok()
                );
            }
        }
        for def in super::IO_DEFS {
            for (register, address) in [(0, 0), (31, 63)] {
                let register = reg(&mut module, "r", register);
                let operands = match def.order {
                    super::IoOrder::RegIo => vec![register, imm(address)],
                    super::IoOrder::IoReg => vec![imm(address), register],
                };
                assert!(super::encode_instruction(&module, def.mnemonic, &operands).is_ok());
            }
        }
        for def in super::IO_BIT_DEFS {
            for (address, bit) in [(0, 0), (31, 7)] {
                assert!(
                    super::encode_instruction(&module, def.mnemonic, &[imm(address), imm(bit)])
                        .is_ok()
                );
            }
        }
        for def in super::REG_BIT_DEFS {
            for (register, bit) in [(0, 0), (31, 7)] {
                let register = reg(&mut module, "r", register);
                assert!(
                    super::encode_instruction(&module, def.mnemonic, &[register, imm(bit)]).is_ok()
                );
            }
        }
        for alias in super::BRANCH_ALIASES {
            for displacement in [-64, 63] {
                assert!(
                    super::encode_instruction(&module, alias.mnemonic, &[imm(displacement)])
                        .is_ok()
                );
            }
        }
        for def in super::MUL_HIGH_DEFS {
            for register in [def.first, def.first + def.count - 1] {
                let dst = reg(&mut module, "r", u16::from(register));
                let src = reg(&mut module, "r", u16::from(register));
                assert!(super::encode_instruction(&module, def.mnemonic, &[dst, src]).is_ok());
            }
        }

        for mnemonic in ["clr", "tst", "lsl", "rol"] {
            for index in [0, 31] {
                let register = reg(&mut module, "r", index);
                assert!(super::encode_instruction(&module, mnemonic, &[register]).is_ok());
            }
        }
        for index in [16, 31] {
            let register = reg(&mut module, "r", index);
            assert!(super::encode_instruction(&module, "ser", &[register]).is_ok());
        }
        for mnemonic in ["rjmp", "rcall"] {
            for displacement in [-2048, 2047] {
                assert!(super::encode_instruction(&module, mnemonic, &[imm(displacement)]).is_ok());
            }
        }
        for mnemonic in ["brbs", "brbc"] {
            for (bit, displacement) in [(0, -64), (7, 63)] {
                assert!(
                    super::encode_instruction(&module, mnemonic, &[imm(bit), imm(displacement)])
                        .is_ok()
                );
            }
        }
        for mnemonic in ["bset", "bclr"] {
            for bit in [0, 7] {
                assert!(super::encode_instruction(&module, mnemonic, &[imm(bit)]).is_ok());
            }
        }
        for immediate in [0, 15] {
            assert!(super::encode_instruction(&module, "des", &[imm(immediate)]).is_ok());
        }
        for (dst, src) in [(0, 0), (30, 30)] {
            let dst = reg(&mut module, "r", dst);
            let src = reg(&mut module, "r", src);
            assert!(super::encode_instruction(&module, "movw", &[dst, src]).is_ok());
        }
        for (mnemonic, address) in [
            ("jmp", 0),
            ("jmp", 0x7f_fffe),
            ("call", 0),
            ("call", 0x7f_fffe),
        ] {
            assert!(super::encode_instruction(&module, mnemonic, &[imm(address)]).is_ok());
        }
        assert_eq!(
            encode(&mut module, "jmp", vec![imm(0x7f_fffe)]),
            [0xfd, 0x95, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut module, "call", vec![imm(0x7f_fffe)]),
            [0xff, 0x95, 0xff, 0xff]
        );
        for (mnemonic, register_first) in [("lds", true), ("sts", false)] {
            for (register, address) in [(0, 0), (31, 0xffff)] {
                let register = reg(&mut module, "r", register);
                let operands = if register_first {
                    vec![register, imm(address)]
                } else {
                    vec![imm(address), register]
                };
                assert!(super::encode_instruction(&module, mnemonic, &operands).is_ok());
            }
        }
        for (mnemonic, register_first) in [("lds16", true), ("sts16", false)] {
            for (register, address) in [(16, 0), (31, 127)] {
                let register = reg(&mut module, "r", register);
                let operands = if register_first {
                    vec![register, imm(address)]
                } else {
                    vec![imm(address), register]
                };
                assert!(super::encode_instruction(&module, mnemonic, &operands).is_ok());
            }
        }

        for pointer in ["x", "y", "z"] {
            for kind in ["post-increment", "pre-decrement"] {
                let load_pointer = update(&mut module, kind, pointer, pointer_number(pointer));
                let load_register = reg(&mut module, "r", 0);
                assert!(
                    super::encode_instruction(&module, "ld", &[load_register, load_pointer])
                        .is_ok()
                );
                let store_pointer = update(&mut module, kind, pointer, pointer_number(pointer));
                let store_register = reg(&mut module, "r", 0);
                assert!(
                    super::encode_instruction(&module, "st", &[store_pointer, store_register])
                        .is_ok()
                );
            }
        }
        for pointer in ["y", "z"] {
            for displacement in [0, 63] {
                let load_pointer = mem(
                    &mut module,
                    pointer,
                    pointer_number(pointer),
                    Some(displacement),
                );
                let load_register = reg(&mut module, "r", 31);
                assert!(
                    super::encode_instruction(&module, "ldd", &[load_register, load_pointer])
                        .is_ok()
                );
                let store_pointer = mem(
                    &mut module,
                    pointer,
                    pointer_number(pointer),
                    Some(displacement),
                );
                let store_register = reg(&mut module, "r", 31);
                assert!(
                    super::encode_instruction(&module, "std", &[store_pointer, store_register])
                        .is_ok()
                );
            }
        }
        for mnemonic in ["lpm", "elpm"] {
            for register in [0, 31] {
                let register = reg(&mut module, "r", register);
                let pointer = mem(&mut module, "z", 30, None);
                assert!(super::encode_instruction(&module, mnemonic, &[register, pointer]).is_ok());
            }
            for register in [0, 29] {
                let register = reg(&mut module, "r", register);
                let pointer = update(&mut module, "post-increment", "z", 30);
                assert!(super::encode_instruction(&module, mnemonic, &[register, pointer]).is_ok());
            }
        }
        for mnemonic in ["xch", "las", "lac", "lat"] {
            for register in [0, 31] {
                let pointer = reg(&mut module, "z", 30);
                let register = reg(&mut module, "r", register);
                assert!(super::encode_instruction(&module, mnemonic, &[pointer, register]).is_ok());
            }
        }

        let odd_movw = reg(&mut module, "r", 1);
        let even_movw = reg(&mut module, "r", 2);
        assert!(super::encode_instruction(&module, "movw", &[odd_movw, even_movw]).is_err());
        assert!(super::encode_instruction(&module, "jmp", &[imm(1)]).is_err());
        assert!(super::encode_instruction(&module, "call", &[imm(0x80_0000)]).is_err());

        for (pointer, overlap) in [("x", 26), ("y", 28), ("z", 30)] {
            for kind in ["post-increment", "pre-decrement"] {
                let load_register = reg(&mut module, "r", overlap);
                let load_pointer = update(&mut module, kind, pointer, pointer_number(pointer));
                assert!(
                    super::encode_instruction(&module, "ld", &[load_register, load_pointer])
                        .is_err()
                );
                let store_pointer = update(&mut module, kind, pointer, pointer_number(pointer));
                let store_register = reg(&mut module, "r", overlap + 1);
                assert!(
                    super::encode_instruction(&module, "st", &[store_pointer, store_register])
                        .is_err()
                );
            }
        }
        for mnemonic in ["lpm", "elpm"] {
            for register in [30, 31] {
                let register = reg(&mut module, "r", register);
                let pointer = update(&mut module, "post-increment", "z", 30);
                assert!(
                    super::encode_instruction(&module, mnemonic, &[register, pointer]).is_err()
                );
            }
        }

        for word in [
            0x91ad_u16, 0x91be_u16, 0x93c9_u16, 0x93da_u16, 0x91e5_u16, 0x91f7_u16,
        ] {
            let bytes = word.to_le_bytes();
            let (decoded, length) = some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(length, 2);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                bytes
            );
        }
        for prefix in [0x9000_u16, 0x9200, 0x940c, 0x940d, 0x940e, 0x940f] {
            assert!(
                must!(backend().decode_instruction(&mut module, &prefix.to_le_bytes())).is_none()
            );
            let mut three = prefix.to_le_bytes().to_vec();
            three.push(0xaa);
            assert!(must!(backend().decode_instruction(&mut module, &three)).is_none());
        }
        for mnemonic in ["insn", ".word", ".inst"] {
            let bytes = encode(&mut module, mnemonic, vec![imm(0xffff)]);
            assert_eq!(bytes, [0xff, 0xff]);
            let (decoded, length) = some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(length, 2);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
        }
    }

    #[test]
    fn decodes_known_and_raw_words() {
        let mut module = family_union_module();
        for (bytes, mnemonic) in [
            (&[0x00, 0x00][..], "nop"),
            (&[0x0a, 0xe2][..], "ldi"),
            (&[0x23, 0x0f][..], "add"),
            (&[0x80, 0x91, 0x34, 0x12][..], "lds"),
            (&[0x00, 0xa4][..], "lds16"),
            (&[0x00, 0xac][..], "sts16"),
            (&[0x04, 0x93][..], "xch"),
            (&[0xf8, 0x95][..], "spm"),
            (&[0xff, 0xff][..], "insn"),
        ] {
            let (decoded, len) = some!(must!(backend().decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(decoded.mnemonic)), mnemonic);
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                bytes
            );
        }
    }

    #[test]
    fn all_primary_words_round_trip_exactly() {
        let backend = backend();
        let mut module = family_union_module();
        let mut decoded = 0_usize;
        let mut structured = 0_usize;

        for word in u16::MIN..=u16::MAX {
            let mut bytes = word.to_le_bytes().to_vec();
            bytes.extend_from_slice(&[0x34, 0x12]);
            let (mut instruction, len) =
                some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert!((2..=bytes.len()).contains(&len));
            let expected = some!(bytes.get(..len)).to_vec();
            let is_raw = must!(module.resolve(instruction.mnemonic)) == "insn";
            instruction.encoding = None;
            decoded += 1;
            if !is_raw {
                structured += 1;
            }
            let encoded = must!(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, expected, "0x{word:04x}");
        }

        assert_eq!(decoded, usize::from(u16::MAX) + 1);
        assert_eq!(structured, 63_762);
    }

    #[test]
    fn direct_helper_edges_are_covered() {
        let backend = backend();
        let mut module = family_union_module();

        assert_eq!(backend.family(), IsaFamily::Avr);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::Avr);
        assert_eq!(backend.metadata().instruction_forms, INSTRUCTION_FORMS);

        let mut preserved = Instruction::new(0, must!(module.intern("nop")));
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &preserved)),
            [0xaa, 0xbb]
        );
        assert!(must!(backend.decode_instruction(&mut module, &[0xaa])).is_none());
        assert!(must!(super::decode_32(&mut module, &[0x00, 0x90], 0x9000)).is_none());
        assert!(
            must!(super::decode_32(
                &mut module,
                &[0xff, 0xff, 0x00, 0x00],
                0xffff
            ))
            .is_none()
        );
        for word in [0x0308, 0x0380, 0x0388] {
            assert!(super::decode_mul_high(&mut module, word, &[0, 0]).is_ok());
        }
        for word in [0x9408, 0x9488, 0x940b] {
            assert!(
                super::decode_misc(&mut module, word, &word.to_le_bytes())
                    .unwrap()
                    .is_some()
            );
        }
        for word in [0x91e5, 0x91e7] {
            assert!(
                super::decode_misc(&mut module, word, &word.to_le_bytes())
                    .unwrap()
                    .is_none()
            );
        }
        assert!(super::decode_lpm_like(&mut module, "lpm", 0x9005, &[0x05, 0x90]).is_ok());
        let z = reg(&mut module, "z", 30);
        assert!(super::pointer_mode_operand(&module, &z).is_ok());
        let z = reg(&mut module, "z", 30);
        let unknown_update = Operand::TargetSpecific {
            kind: must!(module.intern("unknown-update")),
            fields: vec![z],
        };
        assert!(super::pointer_mode_operand(&module, &unknown_update).is_err());
        let empty_update = Operand::TargetSpecific {
            kind: must!(module.intern("post-increment")),
            fields: Vec::new(),
        };
        assert!(super::pointer_mode_operand(&module, &empty_update).is_err());
        assert!(super::decode_word_imm(&mut module, "adiw", 0x9600, &[0, 0]).is_ok());
        assert!(super::decode_word_imm(&mut module, "sbiw", 0x9700, &[0, 0]).is_ok());

        let _ = super::fixed("cover", 0);
        let _ = super::reg("cover", 0);
        let _ = super::rr("cover", 0);
        let _ = super::high_imm("cover", 0);
        let _ = super::word_imm("cover", 0);
        let _ = super::io("cover", 0, super::IoOrder::RegIo);
        let _ = super::io_bit("cover", 0);
        let _ = super::reg_bit("cover", 0);
        let _ = super::branch("cover", true, 0);
        let _ = super::mul_high("cover", 0, 0, 1);

        for def in super::FIXED_DEFS {
            assert!(super::encode_instruction(&module, def.mnemonic, &[]).is_ok());
        }
        for def in super::REG_DEFS {
            let r5 = reg(&mut module, "r5", 5);
            assert!(super::encode_instruction(&module, def.mnemonic, &[r5]).is_ok());
        }
        for def in super::REG_REG_DEFS {
            let r5 = reg(&mut module, "r5", 5);
            let r21 = reg(&mut module, "r21", 21);
            assert!(super::encode_instruction(&module, def.mnemonic, &[r5, r21]).is_ok());
        }
        for def in super::HIGH_IMM_DEFS {
            let r20 = reg(&mut module, "r20", 20);
            assert!(super::encode_instruction(&module, def.mnemonic, &[r20, imm(0x5a)]).is_ok());
        }
        for def in super::WORD_IMM_DEFS {
            let r24 = reg(&mut module, "r24", 24);
            assert!(super::encode_instruction(&module, def.mnemonic, &[r24, imm(63)]).is_ok());
            for (name, index) in [("r26", 26), ("r28", 28), ("r30", 30)] {
                let reg = reg(&mut module, name, index);
                assert!(super::encode_instruction(&module, def.mnemonic, &[reg, imm(1)]).is_ok());
            }
        }
        for def in super::IO_DEFS {
            let r7 = reg(&mut module, "r7", 7);
            let operands = match def.order {
                super::IoOrder::RegIo => vec![r7, imm(63)],
                super::IoOrder::IoReg => vec![imm(63), r7],
            };
            assert!(super::encode_instruction(&module, def.mnemonic, &operands).is_ok());
        }
        for def in super::IO_BIT_DEFS {
            assert!(super::encode_instruction(&module, def.mnemonic, &[imm(31), imm(7)]).is_ok());
        }
        for def in super::REG_BIT_DEFS {
            let r7 = reg(&mut module, "r7", 7);
            assert!(super::encode_instruction(&module, def.mnemonic, &[r7, imm(7)]).is_ok());
        }
        for alias in super::BRANCH_ALIASES {
            assert!(super::encode_instruction(&module, alias.mnemonic, &[imm(-1)]).is_ok());
        }
        for def in super::MUL_HIGH_DEFS {
            let first = reg(&mut module, "r16", 16);
            let second = reg(&mut module, "r17", 17);
            assert!(super::encode_instruction(&module, def.mnemonic, &[first, second]).is_ok());
        }

        for mnemonic in ["clr", "tst", "lsl", "rol"] {
            let r8 = reg(&mut module, "r8", 8);
            assert!(super::encode_instruction(&module, mnemonic, &[r8]).is_ok());
        }
        assert!(super::encode_instruction(&module, "rcall", &[imm(-2)]).is_ok());
        assert!(super::encode_instruction(&module, "brbs", &[imm(2), imm(-2)]).is_ok());
        assert!(super::encode_instruction(&module, "brbc", &[imm(3), imm(2)]).is_ok());
        assert!(super::encode_instruction(&module, "bset", &[imm(7)]).is_ok());
        assert!(super::encode_instruction(&module, "bclr", &[imm(0)]).is_ok());
        assert!(super::encode_instruction(&module, "des", &[imm(15)]).is_ok());
        let r12 = reg(&mut module, "r12", 12);
        assert!(super::encode_instruction(&module, "sts", &[imm(0x4567), r12]).is_ok());
        assert!(super::encode_instruction(&module, "jmp", &[imm(0x0012_3456)]).is_ok());
        assert!(super::encode_instruction(&module, "call", &[imm(0x0012_3456)]).is_ok());

        for (mnemonic, memory) in [
            ("ld", mem(&mut module, "x", 26, None)),
            ("ld", mem(&mut module, "y", 28, None)),
            ("ld", mem(&mut module, "z", 30, None)),
            ("ldd", mem(&mut module, "y", 28, Some(63))),
            ("ldd", mem(&mut module, "z", 30, Some(63))),
        ] {
            let r10 = reg(&mut module, "r10", 10);
            assert!(super::encode_instruction(&module, mnemonic, &[r10, memory]).is_ok());
        }
        for (mnemonic, memory) in [
            ("st", mem(&mut module, "x", 26, None)),
            ("st", mem(&mut module, "y", 28, None)),
            ("st", mem(&mut module, "z", 30, None)),
            ("std", mem(&mut module, "y", 28, Some(63))),
            ("std", mem(&mut module, "z", 30, Some(63))),
        ] {
            let r10 = reg(&mut module, "r10", 10);
            assert!(super::encode_instruction(&module, mnemonic, &[memory, r10]).is_ok());
        }
        for mnemonic in ["las", "lac", "lat"] {
            let z = reg(&mut module, "z", 30);
            let r9 = reg(&mut module, "r9", 9);
            assert!(super::encode_instruction(&module, mnemonic, &[z, r9]).is_ok());
        }
        assert!(super::encode_instruction(&module, "lpm", &[]).is_ok());
        assert!(super::encode_instruction(&module, "elpm", &[]).is_ok());
        assert_eq!(
            super::encode_lpm_like(&module, 0x9004, 0x9005, &[]).unwrap(),
            0x95c8
        );
        assert_eq!(
            super::encode_lpm_like(&module, 0x9006, 0x9007, &[]).unwrap(),
            0x95d8
        );
        assert_eq!(
            super::encode_lpm_like(&module, 0x1234, 0x1235, &[]).unwrap(),
            0x1234
        );
        let z_memory = mem(&mut module, "z", 30, None);
        let z_post = update(&mut module, "post-increment", "z", 30);
        let r11 = reg(&mut module, "r11", 11);
        assert!(super::encode_instruction(&module, "lpm", &[r11.clone(), z_memory]).is_ok());
        assert!(super::encode_instruction(&module, "elpm", &[r11, z_post]).is_ok());
        assert!(super::encode_instruction(&module, "spm", &[]).is_ok());

        assert!(super::encode_instruction(&module, "unknown", &[]).is_err());
        assert!(super::encode_instruction(&module, ".inst", &[imm(0x1234_5678)]).is_ok());
        assert!(super::encode_instruction(&module, ".word", &[imm(-1)]).is_err());
        let low = reg(&mut module, "r1", 1);
        assert!(super::encode_instruction(&module, "ser", core::slice::from_ref(&low)).is_err());
        assert!(super::encode_instruction(&module, "ldi", &[low.clone(), imm(1)]).is_err());
        assert!(super::encode_instruction(&module, "adiw", &[low.clone(), imm(1)]).is_err());
        let r24 = reg(&mut module, "r24", 24);
        assert!(super::encode_instruction(&module, "adiw", &[r24, imm(64)]).is_err());
        let r5 = reg(&mut module, "r5", 5);
        assert!(super::encode_instruction(&module, "in", &[r5, imm(64)]).is_err());
        assert!(super::encode_instruction(&module, "sbi", &[imm(32), imm(0)]).is_err());
        let r6 = reg(&mut module, "r6", 6);
        assert!(super::encode_instruction(&module, "bld", &[r6, imm(8)]).is_err());
        let r15 = reg(&mut module, "r15", 15);
        assert!(super::encode_instruction(&module, "mulsu", &[r15, low.clone()]).is_err());
        assert!(super::encode_instruction(&module, "rjmp", &[imm(2048)]).is_err());
        assert!(super::encode_instruction(&module, "des", &[imm(16)]).is_err());
        assert!(super::encode_instruction(&module, "lds16", &[low, imm(0)]).is_err());
        let r16 = reg(&mut module, "r16", 16);
        assert!(super::encode_instruction(&module, "lds16", &[r16.clone(), imm(128)]).is_err());
        assert!(super::encode_instruction(&module, "ld", &[r16.clone(), imm(0)]).is_err());
        assert!(super::encode_instruction(&module, "st", &[imm(0), r16.clone()]).is_err());
        let x_disp = mem(&mut module, "x", 26, Some(1));
        assert!(super::encode_instruction(&module, "ldd", &[r16.clone(), x_disp]).is_err());
        let x_disp = mem(&mut module, "x", 26, Some(1));
        assert!(super::encode_instruction(&module, "std", &[x_disp, r16.clone()]).is_err());
        let x_reg = reg(&mut module, "x", 26);
        assert!(super::encode_instruction(&module, "xch", &[x_reg, r16.clone()]).is_err());
        let x_mem = mem(&mut module, "x", 26, None);
        assert!(super::encode_instruction(&module, "lpm", &[r16.clone(), x_mem]).is_err());
        let z_disp = mem(&mut module, "z", 30, Some(2));
        assert!(super::encode_instruction(&module, "lpm", &[r16.clone(), z_disp]).is_err());
        assert!(super::encode_instruction(&module, "lpm", core::slice::from_ref(&r16)).is_err());
        let z_mem = mem(&mut module, "z", 30, None);
        assert!(super::encode_instruction(&module, "spm", &[z_mem]).is_err());
        assert!(super::encode_instruction(&module, "spm", &[r16.clone(), r16.clone()]).is_err());

        let mut indexed = MemoryOperand::new();
        indexed.base = Some(Register {
            name: must!(module.intern("z")),
            class: None,
            index: Some(30),
        });
        indexed.index = Some(Register {
            name: must!(module.intern("r1")),
            class: None,
            index: Some(1),
        });
        assert!(super::pointer_memory(&module, &indexed).is_err());
        let mut no_base = MemoryOperand::new();
        no_base.displacement = Some(Expr::Integer(0));
        assert!(super::pointer_memory(&module, &no_base).is_err());
        let bad_pointer = Register {
            name: must!(module.intern("not_ptr")),
            class: None,
            index: None,
        };
        assert!(super::pointer_register(&module, &bad_pointer).is_err());
        let x_reg = reg(&mut module, "x", 26);
        assert!(super::z_pointer_operand(&module, &x_reg).is_err());
        let z_mem = mem(&mut module, "z", 30, None);
        assert!(super::z_pointer_operand(&module, &z_mem).is_ok());
        let z_zero = mem(&mut module, "z", 30, Some(0));
        assert!(super::z_pointer_operand(&module, &z_zero).is_ok());
        let z_disp = mem(&mut module, "z", 30, Some(2));
        assert!(super::z_pointer_operand(&module, &z_disp).is_err());
        assert!(super::z_pointer_operand(&module, &imm(0)).is_err());
        assert!(super::register_operand(&module, &imm(0)).is_err());
        let too_large_index = Register {
            name: must!(module.intern("r999")),
            class: None,
            index: Some(999),
        };
        assert!(super::register_value(&module, &too_large_index).is_err());
        let out_of_range_index = Register {
            name: must!(module.intern("r32")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_value(&module, &out_of_range_index).is_err());
        let named = Register {
            name: must!(module.intern("%xl")),
            class: None,
            index: None,
        };
        assert_eq!(super::register_value(&module, &named).unwrap(), 26);
        assert_eq!(super::parse_register_name("r31"), Some(31));
        assert_eq!(super::parse_register_name("r32"), None);
        assert_eq!(super::parse_register_name("r999"), None);
        for name in ["xh", "y", "yh", "z", "zh"] {
            assert!(super::parse_register_name(name).is_some());
        }
        assert_eq!(super::parse_register_name("bad"), None);

        assert!(super::checked_reg_range(250, 250, 10, "range").is_err());
        assert!(super::checked_reg_range(5, 16, 8, "range").is_err());
        assert!(super::immediate_u8(&module, &imm(256), "u8").is_err());
        assert!(super::immediate_u16(&module, &imm(65_536), "u16").is_err());
        assert!(super::immediate_u32(&module, &imm(-1), "u32").is_err());
        assert!(super::immediate_i128(&module, &r16, "i128").is_err());
        let text = must!(module.intern(".text"));
        let section = must!(module.add_section(AsmSection::new(
            text,
            SectionKind::Text,
            1,
            SectionFlags::code(),
        )));
        assert_eq!(
            super::expr_value(&module, &Expr::SectionOffset { section, offset: 7 }, "expr")
                .unwrap(),
            7
        );
        let symbol = must!(module.intern("symbol"));
        assert!(super::expr_value(&module, &Expr::Symbol(symbol), "expr").is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
        assert!(super::operand(&[], 0).is_err());
        assert_eq!(super::encode_rr_bits(31, 31), 0x03ff);
        assert!(super::encode_q(-1).is_err());
        assert!(super::encode_q(64).is_err());
        assert_eq!(super::d_field(0x01f0), 31);
        assert_eq!(super::r_field(0x020f), 31);
        assert_eq!(super::high_imm_field(0x0f0f), 0xff);
        assert_eq!(super::q_field(0x2c07), 63);
        assert_eq!(super::short_data_address(0x070f), 0x7f);
        assert_eq!(super::u8_field(0xffff, 4, 4), 15);
        assert!(super::signed_bits(128, 8).is_err());
        assert_eq!(super::sign_extend(0x7f, 7), -1);
        assert_eq!(super::word_bytes(0x1234), vec![0x34, 0x12]);
        assert_eq!(
            super::double_word_bytes(0x1234, 0xabcd),
            vec![0x34, 0x12, 0xcd, 0xab]
        );
    }

    fn form_label(mnemonic: &str, suffix: &str) -> &'static str {
        some!(
            ARCHITECTURE_FORMS
                .iter()
                .copied()
                .find(|form| form.strip_prefix(mnemonic) == Some(suffix))
        )
    }

    fn roundtrip_form(
        module: &mut AsmModule,
        covered: &mut BTreeSet<&'static str>,
        label: &'static str,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) {
        assert!(covered.insert(label), "duplicate form: {label}");
        let bytes = encode(module, mnemonic, operands);
        let (mut decoded, length) = some!(must!(backend().decode_instruction(module, &bytes)));
        assert_eq!(length, bytes.len(), "{label}");
        assert_eq!(
            must!(backend().encode_instruction(module, &decoded)),
            bytes,
            "cached encoding: {label}"
        );
        decoded.encoding = None;
        assert_eq!(
            must!(backend().encode_instruction(module, &decoded)),
            bytes,
            "structured encoding: {label}"
        );
    }

    fn pointer_number(name: &str) -> u16 {
        match name {
            "x" => 26,
            "y" => 28,
            _ => {
                assert_eq!(name, "z");
                30
            }
        }
    }

    fn reg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        })
    }

    fn mem(module: &mut AsmModule, name: &str, index: u16, displacement: Option<i128>) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        });
        memory.displacement = displacement.map(Expr::Integer);
        Operand::Memory(memory)
    }

    fn update(module: &mut AsmModule, kind: &str, name: &str, index: u16) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(kind)),
            fields: vec![reg(module, name, index)],
        }
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    #[test]
    fn encodes_zero_operand_spm_and_explicit_avr2_profile() {
        let mut module = AsmModule::from_target_spec(TargetSpec::avr());
        let avr2 = must!(module.intern("avr2"));
        module.target_mut().mode = Some(avr2);
        assert_eq!(encode(&mut module, "spm", Vec::new()), [0xe8, 0x95]);
        assert_eq!(must!(super::encode_spm(&module, &[])), 0x95e8);
    }

    #[test]
    fn rejects_odd_movw_source_non_z_spm_and_scaled_pointer_memory() {
        let mut module = AsmModule::from_target_spec(TargetSpec::avr());
        let r0 = reg(&mut module, "r0", 0);
        let r1 = reg(&mut module, "r1", 1);
        assert!(super::encode_instruction(&module, "movw", &[r0, r1]).is_err());

        let x_post = update(&mut module, "post-increment", "x", 26);
        assert!(super::encode_instruction(&module, "spm", &[x_post]).is_err());

        let mut scaled = MemoryOperand::new();
        scaled.base = Some(Register {
            name: must!(module.intern("z")),
            class: None,
            index: Some(30),
        });
        scaled.scale = 2;
        assert!(super::pointer_memory(&module, &scaled).is_err());
    }
}

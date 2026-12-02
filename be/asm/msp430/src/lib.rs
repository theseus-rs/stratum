#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, BinaryOp, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
    UnaryOp,
};

const DOUBLE_FORMS: usize = DOUBLE_OPS.len() * 2;
const SINGLE_FORMS: usize = 10;
const JUMP_FORMS: usize = 12;
const EMULATED_FORMS: usize = 37;
const EXTENDED_DOUBLE_FORMS: usize = DOUBLE_OPS.len() * 3;
const EXTENDED_SINGLE_FORMS: usize = 23;
const ADDRESS_FORMS: usize = 26;
const EXTENDED_EMULATED_FORMS: usize = 45;
const REPEAT_PREFIX_FORMS: usize = 4;
const RAW_FORMS: usize = 1;

/// Total number of instruction forms exposed by the TI MSP430 backend.
pub const INSTRUCTION_FORMS: usize = DOUBLE_FORMS
    + SINGLE_FORMS
    + JUMP_FORMS
    + EMULATED_FORMS
    + EXTENDED_DOUBLE_FORMS
    + EXTENDED_SINGLE_FORMS
    + ADDRESS_FORMS
    + EXTENDED_EMULATED_FORMS
    + REPEAT_PREFIX_FORMS
    + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Texas Instruments MSP430F2xx, MSP430G2xx Family User's Guide, SLAU144K, revised August 2022, official PDF at https://www.ti.com/lit/ug/slau144k/slau144k.pdf (SHA-256 841493836042c4dc2979ebe9a7b42f4e6f373a01edc34ee6d26445ae38a2f7b2)",
        license: "Texas Instruments copyright; public specification access; neutral instruction-encoding facts transcribed; Stratum implementation rights recorded separately",
        baseline: "Base CPU instruction map and inventory in Section 3.4.5 and Table 3-17 (PDF pages 63-64); CPUX formats, inventories, aliases, and binary descriptions in Sections 4.5-4.6 (PDF pages 146-257), especially Tables 4-7, 4-13 through 4-16, and 4-20",
    },
    TableProvenance {
        source: "Texas Instruments MSP430x5xx and MSP430x6xx Family User's Guide, SLAU208Q, revised March 2018, official PDF at https://www.ti.com/lit/ug/slau208q/slau208q.pdf (SHA-256 e2005587ff6dc6763e2520789a4fcb3010380ab3a02a64c88d0ae22858b5d896)",
        license: "Texas Instruments copyright; public specification access; neutral instruction-encoding facts cross-checked against the CPUXV2 family guide; Stratum implementation rights recorded separately",
        baseline: "CPUX extension-word formats and reserved bits in Sections 6.5.2.1-6.5.2.4 (PDF pages 218-223), aliases and address forms in Tables 6-15 and 6-16 (PDF pages 224-225), and complete selector map/binary descriptions in Table 6-20 and Section 6.6.1 (PDF pages 229-231)",
    },
    TableProvenance {
        source: "Stratum first-party MSP430 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Raw-word handling and validation evidence are maintained separately in docs/provenance",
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

const FEATURES: &[&str] = &["base", "msp430x", "emulated", "raw"];

/// Compatibility seed instruction definitions for the TI MSP430 backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 1,
    mnemonic: "nop",
    operands: &[],
    little: &[0x03, 0x43],
    big: None,
}];

/// Family metadata (aliases, modes, features, and provenance) for TI MSP430.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Msp430,
    aliases: &["msp430"],
    modes: &["msp430"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized TI MSP430 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Msp430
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

/// Constructs a new TI MSP430 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy)]
struct DoubleOp {
    mnemonic: &'static str,
    opcode: u16,
}

#[derive(Debug, Clone, Copy)]
struct EncodedOperand {
    reg: u8,
    mode: u8,
    extra: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataSize {
    Word,
    Byte,
    Address,
}

impl DataSize {
    const fn normal_al_bit(self) -> bool {
        matches!(self, Self::Word | Self::Byte)
    }

    const fn normal_bw_bit(self) -> bool {
        matches!(self, Self::Byte | Self::Address)
    }
}

#[derive(Debug, Clone, Copy)]
struct EncodedXOperand {
    encoded: EncodedOperand,
    high: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct RepeatEncoding {
    zero_carry: bool,
    register: bool,
    value: u8,
}

const DOUBLE_OPS: &[DoubleOp] = &[
    double("mov", 0x4),
    double("add", 0x5),
    double("addc", 0x6),
    double("subc", 0x7),
    double("sub", 0x8),
    double("cmp", 0x9),
    double("dadd", 0xa),
    double("bit", 0xb),
    double("bic", 0xc),
    double("bis", 0xd),
    double("xor", 0xe),
    double("and", 0xf),
];

const fn double(mnemonic: &'static str, opcode: u16) -> DoubleOp {
    DoubleOp { mnemonic, opcode }
}

#[expect(
    clippy::too_many_lines,
    reason = "the MSP430 and CPUX mnemonic dispatch is a direct inventory"
)]
fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if matches!(mnemonic, "insn" | ".word" | ".inst") {
        return encode_raw(module, operands);
    }

    let (base, size, had_data_suffix) = split_data_size_suffix(mnemonic);
    if matches!(base, "rpt" | "rptz") {
        return encode_repeat_extension(module, base == "rptz", size, operands);
    }
    if let Some(opcode) = extended_double_opcode(base) {
        return encode_extended_double_operands(module, opcode, size, operands);
    }

    match base {
        "rrcx" => return encode_extended_single(module, 0x1000, false, size, operands),
        "rrux" => return encode_extended_single(module, 0x1000, true, size, operands),
        "rrax" => return encode_extended_single(module, 0x1100, false, size, operands),
        "pushx" => return encode_extended_single(module, 0x1200, false, size, operands),
        "swpbx" => return encode_swpb_sxtx(module, 0x1080, size, had_data_suffix, operands),
        "sxtx" => return encode_swpb_sxtx(module, 0x1180, size, had_data_suffix, operands),
        "mova" if !had_data_suffix => return encode_mova(module, operands),
        "cmpa" if !had_data_suffix => return encode_address_reg_or_imm(module, 0x9, operands),
        "adda" if !had_data_suffix => return encode_address_reg_or_imm(module, 0xa, operands),
        "suba" if !had_data_suffix => return encode_address_reg_or_imm(module, 0xb, operands),
        "calla" if !had_data_suffix => return encode_calla(module, operands),
        "pushm" => return encode_pushm_popm(module, true, size, operands),
        "popm" => return encode_pushm_popm(module, false, size, operands),
        "rrcm" => return encode_multi_shift(module, 0, size, operands),
        "rram" => return encode_multi_shift(module, 1, size, operands),
        "rlam" => return encode_multi_shift(module, 2, size, operands),
        "rrum" => return encode_multi_shift(module, 3, size, operands),
        "adcx" => return encode_extended_immediate_alias(module, 0x6, size, 0, operands),
        "dadcx" => return encode_extended_immediate_alias(module, 0xa, size, 0, operands),
        "sbcx" => return encode_extended_immediate_alias(module, 0x7, size, 0, operands),
        "tstx" => return encode_extended_immediate_alias(module, 0x9, size, 0, operands),
        "decx" => return encode_extended_immediate_alias(module, 0x8, size, 1, operands),
        "decdx" => return encode_extended_immediate_alias(module, 0x8, size, 2, operands),
        "incx" => return encode_extended_immediate_alias(module, 0x5, size, 1, operands),
        "incdx" => return encode_extended_immediate_alias(module, 0x5, size, 2, operands),
        "invx" => return encode_extended_immediate_alias(module, 0xe, size, -1, operands),
        "clrx" => return encode_extended_immediate_alias(module, 0x4, size, 0, operands),
        "popx" => return encode_popx(module, size, operands),
        "rlax" => return encode_extended_self_alias(module, 0x5, size, operands),
        "rlcx" => return encode_extended_self_alias(module, 0x6, size, operands),
        "bra" if !had_data_suffix => return encode_bra(module, operands),
        "reta" if !had_data_suffix => return encode_fixed(0x0110, operands),
        "clra" if !had_data_suffix => return encode_clra(module, operands),
        "tsta" if !had_data_suffix => {
            return encode_address_immediate_alias(module, 0x9, 0, operands);
        }
        "incda" if !had_data_suffix => {
            return encode_address_immediate_alias(module, 0xa, 2, operands);
        }
        "decda" if !had_data_suffix => {
            return encode_address_immediate_alias(module, 0xb, 2, operands);
        }
        "mova" | "cmpa" | "adda" | "suba" | "calla" | "bra" | "reta" | "clra" | "tsta"
        | "incda" | "decda" => {
            return Err(Error::Unsupported(
                "msp430x address instruction size suffix",
            ));
        }
        _ => {}
    }

    let (base, byte, had_suffix) = split_size_suffix(mnemonic);
    if let Some(def) = DOUBLE_OPS.iter().find(|def| def.mnemonic == base) {
        return encode_double_operands(module, def.opcode, byte, operands);
    }

    match base {
        "rrc" => encode_single_sized(module, 0x1000, byte, operands),
        "rra" => encode_single_sized(module, 0x1100, byte, operands),
        "push" => encode_single_sized(module, 0x1200, byte, operands),
        "swpb" if !byte => encode_single_unsized(module, 0x1080, had_suffix, operands),
        "sxt" if !byte => encode_single_unsized(module, 0x1180, had_suffix, operands),
        "call" if !byte => encode_single_unsized(module, 0x1280, had_suffix, operands),
        "reti" if !byte => encode_reti(had_suffix, operands),
        "adc" => encode_immediate_alias(module, 0x6, byte, 0, operands),
        "dadc" => encode_immediate_alias(module, 0xa, byte, 0, operands),
        "sbc" => encode_immediate_alias(module, 0x7, byte, 0, operands),
        "tst" => encode_immediate_alias(module, 0x9, byte, 0, operands),
        "dec" => encode_immediate_alias(module, 0x8, byte, 1, operands),
        "decd" => encode_immediate_alias(module, 0x8, byte, 2, operands),
        "inc" => encode_immediate_alias(module, 0x5, byte, 1, operands),
        "incd" => encode_immediate_alias(module, 0x5, byte, 2, operands),
        "inv" => encode_immediate_alias(module, 0xe, byte, -1, operands),
        "clr" => encode_immediate_alias(module, 0x4, byte, 0, operands),
        "pop" => encode_pop(module, byte, operands),
        "rla" => encode_self_alias(module, 0x5, byte, operands),
        "rlc" => encode_self_alias(module, 0x6, byte, operands),
        _ if had_suffix => Err(Error::Unsupported("msp430 instruction size suffix")),
        "br" => encode_br(module, operands),
        "clrc" => encode_status_alias(0xc, 1, operands),
        "clrn" => encode_status_alias(0xc, 4, operands),
        "clrz" => encode_status_alias(0xc, 2, operands),
        "dint" => encode_status_alias(0xc, 8, operands),
        "eint" => encode_status_alias(0xd, 8, operands),
        "setc" => encode_status_alias(0xd, 1, operands),
        "setn" => encode_status_alias(0xd, 4, operands),
        "setz" => encode_status_alias(0xd, 2, operands),
        "nop" => encode_fixed(0x4303, operands),
        "ret" => encode_fixed(0x4130, operands),
        _ => {
            if let Some(cond) = jump_condition(mnemonic) {
                encode_jump(module, cond, operands)
            } else {
                Err(Error::Unsupported("msp430 instruction encoding"))
            }
        }
    }
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(word) = read_word(bytes, 0) else {
        return Ok(None);
    };
    if is_extension_word(word) {
        return decode_extension_word(module, bytes, word);
    }
    if word & 0xf000 == 0x0000 {
        return decode_address_or_shift(module, bytes, word);
    }
    if word == 0x1300 {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded(module, "reti", &raw)?, 2)));
    }
    if word & 0xff00 == 0x1300 {
        return decode_calla(module, bytes, word);
    }
    if word & 0xfc00 == 0x1400 {
        return decode_pushm_popm(module, word);
    }
    if word & 0xe000 == 0x2000 {
        let raw = raw_bytes(bytes, 2);
        let cond = u8::try_from((word >> 10) & 0x7).unwrap_or(0);
        let offset = sign_extend(u32::from(word & 0x03ff), 10);
        let mut instruction = decoded(module, jump_mnemonic(cond), &raw)?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(offset)));
        return Ok(Some((instruction, 2)));
    }
    if word & 0xfc00 == 0x1000 {
        return decode_single(module, bytes, word);
    }
    decode_double(module, bytes, word)
}

fn encode_double_operands(
    module: &AsmModule,
    opcode: u16,
    byte: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "msp430 double-operand instruction")?;
    let source = encode_source_operand(module, operand(operands, 0)?)?;
    let dest = encode_dest_operand(module, operand(operands, 1)?)?;
    Ok(double_bytes(opcode, byte, source, dest))
}

fn encode_single_sized(
    module: &AsmModule,
    base: u16,
    byte: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 single-operand instruction")?;
    let encoded = encode_source_operand(module, operand(operands, 0)?)?;
    if matches!(base, 0x1000 | 0x1080 | 0x1100 | 0x1180) {
        validate_writable_operand(encoded, "msp430 single-operand destination")?;
    }
    Ok(single_bytes(base, byte, encoded))
}

fn encode_single_unsized(
    module: &AsmModule,
    base: u16,
    had_suffix: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if had_suffix {
        return Err(Error::Unsupported("msp430 instruction size suffix"));
    }
    encode_single_sized(module, base, false, operands)
}

fn encode_reti(had_suffix: bool, operands: &[Operand]) -> Result<Vec<u8>> {
    if had_suffix {
        return Err(Error::Unsupported("msp430 instruction size suffix"));
    }
    encode_fixed(0x1300, operands)
}

fn encode_immediate_alias(
    module: &AsmModule,
    opcode: u16,
    byte: bool,
    value: i128,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 emulated instruction")?;
    let source = encode_immediate_source(value)?;
    let dest = encode_dest_operand(module, operand(operands, 0)?)?;
    Ok(double_bytes(opcode, byte, source, dest))
}

fn encode_pop(module: &AsmModule, byte: bool, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 pop instruction")?;
    let source = EncodedOperand {
        reg: 1,
        mode: 3,
        extra: None,
    };
    let dest = encode_dest_operand(module, operand(operands, 0)?)?;
    Ok(double_bytes(0x4, byte, source, dest))
}

fn encode_self_alias(
    module: &AsmModule,
    opcode: u16,
    byte: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 emulated instruction")?;
    let target = operand(operands, 0)?;
    let source = encode_source_operand(module, target)?;
    validate_writable_operand(source, "msp430 emulated destination")?;
    let dest = encode_dest_operand(module, target)?;
    Ok(double_bytes(opcode, byte, source, dest))
}

fn encode_br(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 branch instruction")?;
    let source = encode_source_operand(module, operand(operands, 0)?)?;
    let dest = EncodedOperand {
        reg: 0,
        mode: 0,
        extra: None,
    };
    Ok(double_bytes(0x4, false, source, dest))
}

fn encode_status_alias(opcode: u16, bit: i128, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 0, "msp430 status-bit instruction")?;
    let source = encode_immediate_source(bit)?;
    let dest = EncodedOperand {
        reg: 2,
        mode: 0,
        extra: None,
    };
    Ok(double_bytes(opcode, false, source, dest))
}

fn encode_fixed(word: u16, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 0, "msp430 fixed instruction")?;
    Ok(word_bytes(word))
}

fn encode_jump(module: &AsmModule, cond: u8, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 jump instruction")?;
    let offset = immediate_i128(module, operand(operands, 0)?, "msp430 jump offset")?;
    let encoded = signed_bits(offset, 10, "msp430 jump offset")?;
    Ok(word_bytes(0x2000 | (u16::from(cond) << 10) | encoded))
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430 raw instruction")?;
    let value = immediate_i128(module, operand(operands, 0)?, "msp430 raw instruction")?;
    let word = word_value(value, "msp430 raw instruction")?;
    Ok(word_bytes(word))
}

fn encode_repeat_extension(
    module: &AsmModule,
    zero_carry: bool,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if matches!(size, DataSize::Byte) {
        return Err(Error::Unsupported("msp430x repeat byte size"));
    }
    expect_operands(operands, 1, "msp430x repeat extension")?;
    let repeat = match operand(operands, 0)? {
        Operand::Register(register) => {
            let register = register_index(module, register)?;
            register_extension_word(size, zero_carry, true, register)
        }
        operand => {
            let count = repeat_count(module, operand, "msp430x repeat count")?;
            register_extension_word(size, zero_carry, false, count - 1)
        }
    };
    Ok(word_bytes(repeat))
}

fn encode_extended_double_operands(
    module: &AsmModule,
    opcode: u16,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let (operands, repeat) =
        split_repeat_operand(module, operands, 2, "msp430x double-operand instruction")?;
    let source = encode_source_x_operand(module, operand(operands, 0)?)?;
    let dest = encode_dest_x_operand(module, operand(operands, 1)?)?;
    let register_mode = source.encoded.mode == 0 && dest.encoded.mode == 0;
    let extension = if register_mode {
        repeated_register_extension_word(size, false, repeat)
    } else {
        reject_nonregister_repeat(repeat)?;
        nonregister_extension_word(size, source.high, dest.high)
    };
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&double_bytes(
        opcode,
        size.normal_bw_bit(),
        source.encoded,
        dest.encoded,
    ));
    Ok(bytes)
}

fn encode_extended_single(
    module: &AsmModule,
    base: u16,
    zero_carry: bool,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let (operands, repeat) =
        split_repeat_operand(module, operands, 1, "msp430x single-operand instruction")?;
    let encoded = encode_source_x_operand(module, operand(operands, 0)?)?;
    let register_mode = encoded.encoded.mode == 0;
    if zero_carry && !register_mode {
        return Err(Error::Malformed("msp430x zero-carry operand"));
    }
    if base != 0x1200 {
        validate_writable_operand(encoded.encoded, "msp430x single-operand destination")?;
    }
    let extension = if register_mode {
        repeated_register_extension_word(size, zero_carry, repeat)
    } else {
        reject_nonregister_repeat(repeat)?;
        nonregister_extension_word(size, 0, encoded.high)
    };
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&single_bytes(base, size.normal_bw_bit(), encoded.encoded));
    Ok(bytes)
}

fn encode_swpb_sxtx(
    module: &AsmModule,
    base: u16,
    size: DataSize,
    had_suffix: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if matches!(size, DataSize::Byte) {
        return Err(Error::Unsupported("msp430x byte size suffix"));
    }
    let (operands, repeat) =
        split_repeat_operand(module, operands, 1, "msp430x single-operand instruction")?;
    let encoded = encode_source_x_operand(module, operand(operands, 0)?)?;
    validate_writable_operand(encoded.encoded, "msp430x single-operand destination")?;
    let register_mode = encoded.encoded.mode == 0;
    let size = if had_suffix { size } else { DataSize::Word };
    let extension = if register_mode {
        repeated_register_extension_word(size, false, repeat)
    } else {
        reject_nonregister_repeat(repeat)?;
        nonregister_extension_word(size, 0, encoded.high)
    };
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&single_bytes(base, false, encoded.encoded));
    Ok(bytes)
}

fn encode_extended_immediate_alias(
    module: &AsmModule,
    opcode: u16,
    size: DataSize,
    value: i128,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let (operands, repeat) =
        split_repeat_operand(module, operands, 1, "msp430x emulated instruction")?;
    let source = encode_immediate_x_source(value)?;
    let dest = encode_dest_x_operand(module, operand(operands, 0)?)?;
    let register_mode = source.encoded.mode == 0 && dest.encoded.mode == 0;
    let extension = if register_mode {
        repeated_register_extension_word(size, false, repeat)
    } else {
        reject_nonregister_repeat(repeat)?;
        nonregister_extension_word(size, source.high, dest.high)
    };
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&double_bytes(
        opcode,
        size.normal_bw_bit(),
        source.encoded,
        dest.encoded,
    ));
    Ok(bytes)
}

fn encode_extended_self_alias(
    module: &AsmModule,
    opcode: u16,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let (operands, repeat) =
        split_repeat_operand(module, operands, 1, "msp430x emulated instruction")?;
    let target = operand(operands, 0)?;
    let source = encode_source_x_operand(module, target)?;
    validate_writable_operand(source.encoded, "msp430x emulated destination")?;
    let dest = encode_dest_x_operand(module, target)?;
    let register_mode = source.encoded.mode == 0 && dest.encoded.mode == 0;
    let extension = if register_mode {
        repeated_register_extension_word(size, false, repeat)
    } else {
        reject_nonregister_repeat(repeat)?;
        nonregister_extension_word(size, source.high, dest.high)
    };
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&double_bytes(
        opcode,
        size.normal_bw_bit(),
        source.encoded,
        dest.encoded,
    ));
    Ok(bytes)
}

fn encode_popx(module: &AsmModule, size: DataSize, operands: &[Operand]) -> Result<Vec<u8>> {
    let (operands, repeat) = split_repeat_operand(module, operands, 1, "msp430x pop instruction")?;
    reject_nonregister_repeat(repeat)?;
    let source = EncodedXOperand {
        encoded: EncodedOperand {
            reg: 1,
            mode: 3,
            extra: None,
        },
        high: 0,
    };
    let dest = encode_dest_x_operand(module, operand(operands, 0)?)?;
    let extension = nonregister_extension_word(size, source.high, dest.high);
    let mut bytes = word_bytes(extension);
    bytes.extend_from_slice(&double_bytes(
        0x4,
        size.normal_bw_bit(),
        source.encoded,
        dest.encoded,
    ));
    Ok(bytes)
}

fn encode_mova(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "msp430x mova instruction")?;
    let source = operand(operands, 0)?;
    let dest = operand(operands, 1)?;
    match (source, dest) {
        (Operand::Register(source), Operand::Register(dest)) => Ok(word_bytes(address_word(
            register_index(module, source)?,
            0xc,
            register_index(module, dest)?,
        ))),
        (Operand::Immediate(expr), Operand::Register(dest)) => {
            let (high, low) =
                split_u20(expr_value(expr, "msp430x immediate")?, "msp430x immediate")?;
            let mut bytes = word_bytes(address_word(high, 0x8, register_index(module, dest)?));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        (Operand::Memory(memory), Operand::Register(dest)) => {
            encode_mova_source_memory(module, memory, register_index(module, dest)?)
        }
        (Operand::Expression(expr), Operand::Register(dest)) => {
            let low = expr_word(module, expr, "msp430x symbolic address")?;
            let mut bytes = word_bytes(address_word(0, 0x3, register_index(module, dest)?));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        (Operand::Register(source), Operand::Memory(memory)) => {
            encode_mova_dest_memory(module, register_index(module, source)?, memory)
        }
        (Operand::Register(source), Operand::Expression(expr)) => {
            let low = expr_word(module, expr, "msp430x symbolic address")?;
            let mut bytes = word_bytes(address_word(register_index(module, source)?, 0x7, 0));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        (Operand::TargetSpecific { kind, fields }, Operand::Register(dest)) => {
            encode_mova_target_source(
                module,
                module.resolve(*kind)?,
                fields,
                register_index(module, dest)?,
            )
        }
        (Operand::Register(source), Operand::TargetSpecific { kind, fields }) => {
            encode_mova_target_dest(
                module,
                register_index(module, source)?,
                module.resolve(*kind)?,
                fields,
            )
        }
        _ => Err(Error::Malformed("msp430x mova operands")),
    }
}

fn encode_mova_to_register(module: &AsmModule, source: &Operand, dest: u8) -> Result<Vec<u8>> {
    match source {
        Operand::Register(source) => Ok(word_bytes(address_word(
            register_index(module, source)?,
            0xc,
            dest,
        ))),
        Operand::Immediate(expr) => {
            let (high, low) =
                split_u20(expr_value(expr, "msp430x immediate")?, "msp430x immediate")?;
            let mut bytes = word_bytes(address_word(high, 0x8, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        Operand::Expression(expr) => {
            let low = expr_word(module, expr, "msp430x symbolic address")?;
            let mut bytes = word_bytes(address_word(0, 0x3, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        Operand::Memory(memory) => encode_mova_source_memory(module, memory, dest),
        Operand::TargetSpecific { kind, fields } => {
            encode_mova_target_source(module, module.resolve(*kind)?, fields, dest)
        }
        _ => Err(Error::Malformed("msp430x branch operand")),
    }
}

fn encode_mova_source_memory(
    module: &AsmModule,
    memory: &MemoryOperand,
    dest: u8,
) -> Result<Vec<u8>> {
    validate_memory(memory)?;
    match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => {
            let mut bytes = word_bytes(address_word(register_index(module, base)?, 0x3, dest));
            push_extra(
                &mut bytes,
                Some(expr_word(module, displacement, "msp430x indexed address")?),
            );
            Ok(bytes)
        }
        (Some(base), None) => Ok(word_bytes(address_word(
            register_index(module, base)?,
            0x0,
            dest,
        ))),
        (None, Some(displacement)) => {
            let value = expr_value(displacement, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(address_word(high, 0x2, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        (None, None) => Err(Error::Malformed("msp430x mova source")),
    }
}

fn encode_mova_dest_memory(
    module: &AsmModule,
    source: u8,
    memory: &MemoryOperand,
) -> Result<Vec<u8>> {
    validate_memory(memory)?;
    match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => {
            let mut bytes = word_bytes(address_word(source, 0x7, register_index(module, base)?));
            push_extra(
                &mut bytes,
                Some(expr_word(module, displacement, "msp430x indexed address")?),
            );
            Ok(bytes)
        }
        (None, Some(displacement)) => {
            let value = expr_value(displacement, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(address_word(source, 0x6, high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        _ => Err(Error::Malformed("msp430x mova destination")),
    }
}

fn encode_mova_target_source(
    module: &AsmModule,
    kind: &str,
    fields: &[Operand],
    dest: u8,
) -> Result<Vec<u8>> {
    match kind {
        "autoincrement" | "auto" => {
            expect_operands(fields, 1, "msp430x autoincrement operand")?;
            Ok(word_bytes(address_word(
                register_operand(module, operand(fields, 0)?)?,
                0x1,
                dest,
            )))
        }
        "indirect" => {
            expect_operands(fields, 1, "msp430x indirect operand")?;
            Ok(word_bytes(address_word(
                register_operand(module, operand(fields, 0)?)?,
                0x0,
                dest,
            )))
        }
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430x absolute operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(address_word(high, 0x2, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430x symbolic operand")?;
            let low = operand_word(module, operand(fields, 0)?, "msp430x symbolic address")?;
            let mut bytes = word_bytes(address_word(0, 0x3, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        _ => Err(Error::Malformed("msp430x mova source")),
    }
}

fn encode_mova_target_dest(
    module: &AsmModule,
    source: u8,
    kind: &str,
    fields: &[Operand],
) -> Result<Vec<u8>> {
    match kind {
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430x absolute operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(address_word(source, 0x6, high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430x symbolic operand")?;
            let low = operand_word(module, operand(fields, 0)?, "msp430x symbolic address")?;
            let mut bytes = word_bytes(address_word(source, 0x7, 0));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        _ => Err(Error::Malformed("msp430x mova destination")),
    }
}

fn encode_address_reg_or_imm(module: &AsmModule, id: u8, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "msp430x address instruction")?;
    let dest = register_operand(module, operand(operands, 1)?)?;
    match operand(operands, 0)? {
        Operand::Register(source) => Ok(word_bytes(address_word(
            register_index(module, source)?,
            id + 4,
            dest,
        ))),
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let (high, low) =
                split_u20(expr_value(expr, "msp430x immediate")?, "msp430x immediate")?;
            let mut bytes = word_bytes(address_word(high, id, dest));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        _ => Err(Error::Malformed("msp430x address instruction")),
    }
}

fn encode_address_immediate_alias(
    module: &AsmModule,
    id: u8,
    value: i128,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430x address emulated instruction")?;
    let dest = register_operand(module, operand(operands, 0)?)?;
    let (high, low) = split_u20(value, "msp430x immediate")?;
    let mut bytes = word_bytes(address_word(high, id, dest));
    push_extra(&mut bytes, Some(low));
    Ok(bytes)
}

fn encode_clra(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430x clra instruction")?;
    let dest = EncodedOperand {
        reg: register_operand(module, operand(operands, 0)?)?,
        mode: 0,
        extra: None,
    };
    Ok(double_bytes(0x4, false, encode_immediate_source(0)?, dest))
}

fn encode_bra(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430x branch instruction")?;
    encode_mova_to_register(module, operand(operands, 0)?, 0)
}

fn encode_calla(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 1, "msp430x calla instruction")?;
    match operand(operands, 0)? {
        Operand::Register(register) => Ok(word_bytes(
            0x1340 | u16::from(register_index(module, register)?),
        )),
        Operand::Immediate(expr) => {
            let (high, low) =
                split_u20(expr_value(expr, "msp430x immediate")?, "msp430x immediate")?;
            let mut bytes = word_bytes(0x13b0 | u16::from(high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        Operand::Expression(expr) => {
            let value = expr_value(expr, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            let mut bytes = word_bytes(0x1390 | u16::from(high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        Operand::Memory(memory) => encode_calla_memory(module, memory),
        Operand::TargetSpecific { kind, fields } => {
            encode_calla_target(module, module.resolve(*kind)?, fields)
        }
        _ => Err(Error::Malformed("msp430x calla operand")),
    }
}

fn encode_calla_memory(module: &AsmModule, memory: &MemoryOperand) -> Result<Vec<u8>> {
    validate_memory(memory)?;
    match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => {
            let mut bytes = word_bytes(0x1350 | u16::from(register_index(module, base)?));
            push_extra(
                &mut bytes,
                Some(expr_word(module, displacement, "msp430x indexed address")?),
            );
            Ok(bytes)
        }
        (Some(base), None) => Ok(word_bytes(
            0x1360 | u16::from(register_index(module, base)?),
        )),
        (None, Some(displacement)) => {
            let value = expr_value(displacement, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(0x1380 | u16::from(high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        (None, None) => Err(Error::Malformed("msp430x calla operand")),
    }
}

fn encode_calla_target(module: &AsmModule, kind: &str, fields: &[Operand]) -> Result<Vec<u8>> {
    match kind {
        "autoincrement" | "auto" => {
            expect_operands(fields, 1, "msp430x autoincrement operand")?;
            Ok(word_bytes(
                0x1370 | u16::from(register_operand(module, operand(fields, 0)?)?),
            ))
        }
        "indirect" => {
            expect_operands(fields, 1, "msp430x indirect operand")?;
            Ok(word_bytes(
                0x1360 | u16::from(register_operand(module, operand(fields, 0)?)?),
            ))
        }
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430x absolute operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            let mut bytes = word_bytes(0x1380 | u16::from(high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430x symbolic operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            let mut bytes = word_bytes(0x1390 | u16::from(high));
            push_extra(&mut bytes, Some(low));
            Ok(bytes)
        }
        _ => Err(Error::Malformed("msp430x calla operand")),
    }
}

fn encode_pushm_popm(
    module: &AsmModule,
    push: bool,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "msp430x pushm/popm instruction")?;
    let count = repeat_count(module, operand(operands, 0)?, "msp430x pushm/popm count")?;
    let reg = register_operand(module, operand(operands, 1)?)?;
    let field = if push {
        reg
    } else {
        reg.wrapping_sub(count - 1) & 0x0f
    };
    let base = match (push, size) {
        (true, DataSize::Address) => 0x1400,
        (true, DataSize::Word) => 0x1500,
        (false, DataSize::Address) => 0x1600,
        (false, DataSize::Word) => 0x1700,
        (_, DataSize::Byte) => return Err(Error::Unsupported("msp430x pushm/popm byte size")),
    };
    Ok(word_bytes(
        base | (u16::from(count - 1) << 4) | u16::from(field),
    ))
}

fn encode_multi_shift(
    module: &AsmModule,
    kind: u8,
    size: DataSize,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if matches!(size, DataSize::Byte) {
        return Err(Error::Unsupported("msp430x multi-shift byte size"));
    }
    expect_operands(operands, 2, "msp430x multi-shift instruction")?;
    let count = repeat_count(module, operand(operands, 0)?, "msp430x multi-shift count")?;
    if !(1..=4).contains(&count) {
        return Err(Error::ValueOutOfRange("msp430x multi-shift count"));
    }
    let reg = register_operand(module, operand(operands, 1)?)?;
    let word = (u16::from(count - 1) << 10)
        | (u16::from(kind) << 8)
        | 0x0040
        | (u16::from(matches!(size, DataSize::Word)) << 4)
        | u16::from(reg);
    Ok(word_bytes(word))
}

fn decode_single(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let op = u8::try_from((word >> 7) & 0x7).unwrap_or(0);
    let byte = word & 0x0040 != 0;
    if matches!(op, 1 | 3 | 5) && byte {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, word, &raw)?, 2)));
    }
    if op <= 3 && !is_writable_operand(low_reg(word), as_bits(word)) {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, word, &raw)?, 2)));
    }
    let Some(mnemonic) = single_mnemonic(op, byte) else {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, word, &raw)?, 2)));
    };
    let mut offset = 2_usize;
    let Some(operand) =
        decode_source_operand(module, bytes, &mut offset, low_reg(word), as_bits(word))?
    else {
        return Ok(None);
    };
    let raw = raw_bytes(bytes, offset);
    let mut instruction = decoded(module, mnemonic, &raw)?;
    instruction.operands.push(operand);
    Ok(Some((instruction, offset)))
}

fn decode_double(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let opcode = (word >> 12) & 0x0f;
    let byte = word & 0x0040 != 0;
    let mut offset = 2_usize;
    let Some(source) =
        decode_source_operand(module, bytes, &mut offset, source_reg(word), as_bits(word))?
    else {
        return Ok(None);
    };
    let Some(dest) = decode_dest_operand(module, bytes, &mut offset, low_reg(word), ad_bit(word))?
    else {
        return Ok(None);
    };
    let raw = raw_bytes(bytes, offset);
    if let Some(alias) = decode_emulated_alias(module, opcode, byte, &source, &dest, word, &raw)? {
        return Ok(Some((alias, offset)));
    }

    let mnemonic = sized_mnemonic(double_mnemonic(opcode), byte);
    let mut instruction = decoded(module, mnemonic, &raw)?;
    instruction.operands.push(source);
    instruction.operands.push(dest);
    Ok(Some((instruction, offset)))
}

fn decode_extension_word(
    module: &mut AsmModule,
    bytes: &[u8],
    extension: u16,
) -> Result<Option<(Instruction, usize)>> {
    let Some(word) = read_word(bytes, 2) else {
        let raw = raw_bytes(bytes, 2);
        if let Some(instruction) = decode_repeat_extension(module, extension, &raw)? {
            return Ok(Some((instruction, 2)));
        }
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    };
    if word & 0xf000 >= 0x4000 {
        return decode_extended_double(module, bytes, extension, word);
    }
    if word & 0xfc00 == 0x1000 {
        return decode_extended_single(module, bytes, extension, word);
    }
    let raw = raw_bytes(bytes, 2);
    if let Some(instruction) = decode_repeat_extension(module, extension, &raw)? {
        return Ok(Some((instruction, 2)));
    }
    Ok(Some((decoded_raw(module, extension, &raw)?, 2)))
}

fn decode_extended_double(
    module: &mut AsmModule,
    bytes: &[u8],
    extension: u16,
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let byte = word & 0x0040 != 0;
    let Ok(size) = normal_extension_size(extension, byte) else {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    };
    if !valid_double_extension(extension, word) {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    }
    let register_mode = as_bits(word) == 0 && ad_bit(word) == 0;
    let source_high = if register_mode {
        0
    } else {
        u8::try_from((extension >> 7) & 0x0f).unwrap_or(0)
    };
    let dest_high = if register_mode {
        0
    } else {
        u8::try_from(extension & 0x0f).unwrap_or(0)
    };
    let mut offset = 4_usize;
    let sr = source_reg(word);
    let sm = as_bits(word);
    let source = decode_source_x_operand(module, bytes, &mut offset, sr, sm, source_high)?;
    let Some(source) = source else {
        return Ok(None);
    };
    let dest_reg = low_reg(word);
    let dest_mode = ad_bit(word);
    let dest = decode_dest_x_operand(module, bytes, &mut offset, dest_reg, dest_mode, dest_high)?;
    let Some(dest) = dest else {
        return Ok(None);
    };
    let raw = raw_bytes(bytes, offset);
    if let Some(mut alias) =
        decode_extended_emulated_alias(module, (word >> 12) & 0x0f, size, &source, &dest, &raw)?
    {
        if register_mode {
            append_decoded_repeat(module, extension, false, &mut alias)?;
        }
        return Ok(Some((alias, offset)));
    }
    let mnemonic = extended_double_mnemonic((word >> 12) & 0x0f, size);
    let mut instruction = decoded(module, mnemonic, &raw)?;
    instruction.operands.push(source);
    instruction.operands.push(dest);
    if register_mode {
        append_decoded_repeat(module, extension, false, &mut instruction)?;
    }
    Ok(Some((instruction, offset)))
}

fn decode_extended_single(
    module: &mut AsmModule,
    bytes: &[u8],
    extension: u16,
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let op = u8::try_from((word >> 7) & 0x7).unwrap_or(0);
    let byte = word & 0x0040 != 0;
    let register_mode = as_bits(word) == 0;
    if !valid_single_extension(extension, word) {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    }
    if op > 4 || (op <= 3 && !is_writable_operand(low_reg(word), as_bits(word))) {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    }
    let size_result = match op {
        1 | 3 => swpb_sxt_extension_size(extension, byte),
        _ => normal_extension_size(extension, byte),
    };
    let Ok(size) = size_result else {
        let raw = raw_bytes(bytes, 2);
        return Ok(Some((decoded_raw(module, extension, &raw)?, 2)));
    };
    let high = if register_mode {
        0
    } else {
        u8::try_from(extension & 0x0f).unwrap_or(0)
    };
    let mut offset = 4_usize;
    let reg = low_reg(word);
    let mode = as_bits(word);
    let operand = decode_source_x_operand(module, bytes, &mut offset, reg, mode, high)?;
    let Some(operand) = operand else {
        return Ok(None);
    };
    let zero_carry = extension & 0x0100 != 0;
    let mnemonic = match op {
        0 if zero_carry => sized_x_mnemonic("rrux", size),
        0 => sized_x_mnemonic("rrcx", size),
        1 => sized_x_mnemonic("swpbx", size),
        2 => sized_x_mnemonic("rrax", size),
        3 => sized_x_mnemonic("sxtx", size),
        // Values above four were rejected above. For one and three,
        // `swpb_sxt_extension_size` has already rejected the byte form.
        _ => sized_x_mnemonic("pushx", size),
    };
    let raw = raw_bytes(bytes, offset);
    let mut instruction = decoded(module, mnemonic, &raw)?;
    instruction.operands.push(operand);
    if register_mode {
        append_decoded_repeat(module, extension, op == 0 && zero_carry, &mut instruction)?;
    }
    Ok(Some((instruction, offset)))
}

#[expect(
    clippy::too_many_lines,
    reason = "MSP430X compact 0xxx opcodes are clearer as one decode table"
)]
fn decode_address_or_shift(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    if word & 0x00e0 == 0x0040 {
        let count = i128::from(((word >> 10) & 0x03) + 1);
        let kind = u8::try_from((word >> 8) & 0x03).unwrap_or(0);
        let size = if word & 0x0010 != 0 {
            DataSize::Word
        } else {
            DataSize::Address
        };
        let mnemonic = multi_shift_mnemonic(kind, size);
        let raw = raw_bytes(bytes, 2);
        let mut instruction = decoded(module, mnemonic, &raw)?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(count)));
        instruction
            .operands
            .push(decoded_register(module, low_reg(word))?);
        return Ok(Some((instruction, 2)));
    }

    let id = ((word >> 4) & 0x0f) as u8;
    let high_or_src = ((word >> 8) & 0x0f) as u8;
    let low = low_reg(word);
    let mut offset = 2_usize;
    let (mut instruction, raw_len) = if id == 0x0 {
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_indirect(module, high_or_src)?);
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, 2)
    } else if id == 0x1 {
        let raw = raw_bytes(bytes, 2);
        if high_or_src == 1 && low == 0 {
            return Ok(Some((decoded(module, "reta", &raw)?, 2)));
        }
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_autoincrement(module, high_or_src)?);
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, 2)
    } else if id == 0x2 {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_absolute_value(u20_value(high_or_src, extra)));
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, offset)
    } else if id == 0x3 {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_indexed(module, high_or_src, extra)?);
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, offset)
    } else if id == 0x6 {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_register(module, high_or_src)?);
        instruction
            .operands
            .push(decoded_absolute_value(u20_value(low, extra)));
        (instruction, offset)
    } else if id == 0x7 {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(decoded_register(module, high_or_src)?);
        instruction
            .operands
            .push(decoded_indexed(module, low, extra)?);
        (instruction, offset)
    } else if id == 0x8 {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, "mova", &[])?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(u20_value(
                high_or_src,
                extra,
            ))));
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, offset)
    } else if (0x9..=0xb).contains(&id) {
        let Some(extra) = read_extension(bytes, &mut offset) else {
            return Ok(None);
        };
        let mut instruction = decoded(module, address_imm_mnemonic(id), &[])?;
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(u20_value(
                high_or_src,
                extra,
            ))));
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, offset)
    } else {
        let mut instruction = decoded(module, address_reg_mnemonic(id), &[])?;
        instruction
            .operands
            .push(decoded_register(module, high_or_src)?);
        instruction.operands.push(decoded_register(module, low)?);
        (instruction, 2)
    };
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw_bytes(bytes, raw_len),
        canonical: true,
    });
    Ok(Some((instruction, raw_len)))
}

fn decode_calla(
    module: &mut AsmModule,
    bytes: &[u8],
    word: u16,
) -> Result<Option<(Instruction, usize)>> {
    let mut offset = 2_usize;
    let mut instruction = decoded(module, "calla", &[])?;
    match word & 0x00f0 {
        0x0040 => instruction
            .operands
            .push(decoded_register(module, low_reg(word))?),
        0x0050 => {
            let Some(extra) = read_extension(bytes, &mut offset) else {
                return Ok(None);
            };
            instruction
                .operands
                .push(decoded_indexed(module, low_reg(word), extra)?);
        }
        0x0060 => instruction
            .operands
            .push(decoded_indirect(module, low_reg(word))?),
        0x0070 => instruction
            .operands
            .push(decoded_autoincrement(module, low_reg(word))?),
        0x0080 => {
            let Some(extra) = read_extension(bytes, &mut offset) else {
                return Ok(None);
            };
            instruction
                .operands
                .push(decoded_absolute_value(u20_value(low_reg(word), extra)));
        }
        0x0090 => {
            let Some(extra) = read_extension(bytes, &mut offset) else {
                return Ok(None);
            };
            instruction
                .operands
                .push(Operand::Expression(Expr::Integer(u20_value(
                    low_reg(word),
                    extra,
                ))));
        }
        0x00b0 => {
            let Some(extra) = read_extension(bytes, &mut offset) else {
                return Ok(None);
            };
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(u20_value(
                    low_reg(word),
                    extra,
                ))));
        }
        _ => {
            let raw = raw_bytes(bytes, 2);
            return Ok(Some((decoded_raw(module, word, &raw)?, 2)));
        }
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw_bytes(bytes, offset),
        canonical: true,
    });
    Ok(Some((instruction, offset)))
}

fn decode_pushm_popm(module: &mut AsmModule, word: u16) -> Result<Option<(Instruction, usize)>> {
    let group = (word >> 8) & 0x0f;
    let count = u8::try_from((word >> 4) & 0x0f).unwrap_or(0) + 1;
    let field = low_reg(word);
    let (mnemonic, register) = match group {
        0x4 => ("pushm.a", field),
        0x5 => ("pushm", field),
        0x6 => ("popm.a", field.wrapping_add(count - 1) & 0x0f),
        0x7 => ("popm", field.wrapping_add(count - 1) & 0x0f),
        _ => {
            let raw = word_bytes(word);
            return Ok(Some((decoded_raw(module, word, &raw)?, 2)));
        }
    };
    let raw = word_bytes(word);
    let mut instruction = decoded(module, mnemonic, &raw)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(count))));
    instruction
        .operands
        .push(decoded_register(module, register)?);
    Ok(Some((instruction, 2)))
}

fn decode_repeat_extension(
    module: &mut AsmModule,
    extension: u16,
    raw: &[u8],
) -> Result<Option<Instruction>> {
    if !is_register_repeat_extension(extension) {
        return Ok(None);
    }
    let address = extension & 0x0040 == 0;
    let zero_carry = extension & 0x0100 != 0;
    let mut instruction = decoded(module, repeat_mnemonic(zero_carry, address), raw)?;
    if extension & 0x0080 != 0 {
        instruction
            .operands
            .push(decoded_register(module, low_reg(extension))?);
    } else {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(
                low_reg(extension) + 1,
            ))));
    }
    Ok(Some(instruction))
}

fn append_decoded_repeat(
    module: &mut AsmModule,
    extension: u16,
    consume_zero_carry: bool,
    instruction: &mut Instruction,
) -> Result<()> {
    let register = extension & 0x0080 != 0;
    let value = low_reg(extension);
    let zero_carry = extension & 0x0100 != 0 && !consume_zero_carry;
    if !register && value == 0 && !zero_carry {
        return Ok(());
    }
    let repeat = if register {
        decoded_register(module, value)?
    } else {
        Operand::Immediate(Expr::Integer(i128::from(value + 1)))
    };
    instruction.operands.push(Operand::TargetSpecific {
        kind: module.intern(if zero_carry { "rptz" } else { "rpt" })?,
        fields: alloc::vec![repeat],
    });
    Ok(())
}

fn decode_extended_emulated_alias(
    module: &mut AsmModule,
    opcode: u16,
    size: DataSize,
    source: &Operand,
    dest: &Operand,
    raw: &[u8],
) -> Result<Option<Instruction>> {
    if opcode == 0x4 && is_autoincrement(source, 1) {
        let mut instruction = decoded(module, sized_x_mnemonic("popx", size), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }
    if opcode == 0x4 && is_immediate(source, 0) {
        let mut instruction = decoded(module, sized_x_mnemonic("clrx", size), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }

    let unary = match (opcode, immediate_value(source)) {
        (0x6, Some(0)) => Some("adcx"),
        (0xa, Some(0)) => Some("dadcx"),
        (0x7, Some(0)) => Some("sbcx"),
        (0x9, Some(0)) => Some("tstx"),
        (0x5, Some(1)) => Some("incx"),
        (0x5, Some(2)) => Some("incdx"),
        (0x8, Some(1)) => Some("decx"),
        (0x8, Some(2)) => Some("decdx"),
        (0xe, Some(-1)) => Some("invx"),
        _ => None,
    };
    if let Some(mnemonic) = unary {
        let mut instruction = decoded(module, sized_x_mnemonic(mnemonic, size), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }

    if source == dest {
        let mnemonic = match opcode {
            0x5 => Some("rlax"),
            0x6 => Some("rlcx"),
            _ => None,
        };
        if let Some(mnemonic) = mnemonic {
            let mut instruction = decoded(module, sized_x_mnemonic(mnemonic, size), raw)?;
            instruction.operands.push(dest.clone());
            return Ok(Some(instruction));
        }
    }

    Ok(None)
}

fn decode_emulated_alias(
    module: &mut AsmModule,
    opcode: u16,
    byte: bool,
    source: &Operand,
    dest: &Operand,
    word: u16,
    raw: &[u8],
) -> Result<Option<Instruction>> {
    if word == 0x4303 {
        return Ok(Some(decoded(module, "nop", raw)?));
    }
    if word == 0x4130 {
        return Ok(Some(decoded(module, "ret", raw)?));
    }

    if opcode == 0x4 && is_autoincrement(source, 1) {
        let mut instruction = decoded(module, sized_mnemonic("pop", byte), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }
    if opcode == 0x4 && !byte && is_register(dest, 0) {
        let mut instruction = decoded(module, "br", raw)?;
        instruction.operands.push(source.clone());
        return Ok(Some(instruction));
    }
    if opcode == 0x4 && is_immediate(source, 0) {
        let mut instruction = decoded(module, sized_mnemonic("clr", byte), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }

    if !byte && is_register(dest, 2) {
        let mnemonic = match (opcode, immediate_value(source)) {
            (0xc, Some(1)) => Some("clrc"),
            (0xc, Some(2)) => Some("clrz"),
            (0xc, Some(4)) => Some("clrn"),
            (0xc, Some(8)) => Some("dint"),
            (0xd, Some(1)) => Some("setc"),
            (0xd, Some(2)) => Some("setz"),
            (0xd, Some(4)) => Some("setn"),
            (0xd, Some(8)) => Some("eint"),
            _ => None,
        };
        if let Some(mnemonic) = mnemonic {
            return Ok(Some(decoded(module, mnemonic, raw)?));
        }
    }

    let unary = match (opcode, immediate_value(source)) {
        (0x6, Some(0)) => Some("adc"),
        (0xa, Some(0)) => Some("dadc"),
        (0x7, Some(0)) => Some("sbc"),
        (0x9, Some(0)) => Some("tst"),
        (0x5, Some(1)) => Some("inc"),
        (0x5, Some(2)) => Some("incd"),
        (0x8, Some(1)) => Some("dec"),
        (0x8, Some(2)) => Some("decd"),
        (0xe, Some(-1)) => Some("inv"),
        _ => None,
    };
    if let Some(mnemonic) = unary {
        let mut instruction = decoded(module, sized_mnemonic(mnemonic, byte), raw)?;
        instruction.operands.push(dest.clone());
        return Ok(Some(instruction));
    }

    if source == dest {
        let mnemonic = match opcode {
            0x5 => Some("rla"),
            0x6 => Some("rlc"),
            _ => None,
        };
        if let Some(mnemonic) = mnemonic {
            let mut instruction = decoded(module, sized_mnemonic(mnemonic, byte), raw)?;
            instruction.operands.push(dest.clone());
            return Ok(Some(instruction));
        }
    }

    Ok(None)
}

fn encode_source_operand(module: &AsmModule, operand: &Operand) -> Result<EncodedOperand> {
    match operand {
        Operand::Register(register) => Ok(EncodedOperand {
            reg: register_index(module, register)?,
            mode: 0,
            extra: None,
        }),
        Operand::Immediate(expr) => {
            let value = expr_value(expr, "msp430 immediate")?;
            encode_immediate_source(value)
        }
        Operand::Expression(expr) => Ok(EncodedOperand {
            reg: 0,
            mode: 1,
            extra: Some(expr_word(module, expr, "msp430 symbolic address")?),
        }),
        Operand::Memory(memory) => encode_memory_source(module, memory),
        Operand::TargetSpecific { kind, fields } => {
            encode_target_source(module, module.resolve(*kind)?, fields)
        }
        _ => Err(Error::Malformed("msp430 source operand")),
    }
}

fn encode_dest_operand(module: &AsmModule, operand: &Operand) -> Result<EncodedOperand> {
    match operand {
        Operand::Register(register) => Ok(EncodedOperand {
            reg: register_index(module, register)?,
            mode: 0,
            extra: None,
        }),
        Operand::Expression(expr) => Ok(EncodedOperand {
            reg: 0,
            mode: 1,
            extra: Some(expr_word(module, expr, "msp430 symbolic address")?),
        }),
        Operand::Memory(memory) => encode_memory_dest(module, memory),
        Operand::TargetSpecific { kind, fields } => {
            encode_target_dest(module, module.resolve(*kind)?, fields)
        }
        _ => Err(Error::Malformed("msp430 destination operand")),
    }
}

fn encode_source_x_operand(module: &AsmModule, operand: &Operand) -> Result<EncodedXOperand> {
    match operand {
        Operand::Register(register) => Ok(EncodedXOperand {
            encoded: EncodedOperand {
                reg: register_index(module, register)?,
                mode: 0,
                extra: None,
            },
            high: 0,
        }),
        Operand::Immediate(expr) => {
            encode_immediate_x_source(expr_value(expr, "msp430x immediate")?)
        }
        Operand::Expression(expr) => {
            let value = expr_value(expr, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 0,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        Operand::Memory(memory) => encode_memory_x_source(module, memory),
        Operand::TargetSpecific { kind, fields } => {
            encode_target_x_source(module, module.resolve(*kind)?, fields)
        }
        _ => Err(Error::Malformed("msp430x source operand")),
    }
}

fn encode_dest_x_operand(module: &AsmModule, operand: &Operand) -> Result<EncodedXOperand> {
    match operand {
        Operand::Register(register) => Ok(EncodedXOperand {
            encoded: EncodedOperand {
                reg: register_index(module, register)?,
                mode: 0,
                extra: None,
            },
            high: 0,
        }),
        Operand::Expression(expr) => {
            let value = expr_value(expr, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 0,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        Operand::Memory(memory) => encode_memory_x_dest(module, memory),
        Operand::TargetSpecific { kind, fields } => {
            encode_target_x_dest(module, module.resolve(*kind)?, fields)
        }
        _ => Err(Error::Malformed("msp430x destination operand")),
    }
}

fn encode_memory_x_source(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedXOperand> {
    validate_memory(memory)?;
    let encoded = match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => {
            let value = expr_value(displacement, "msp430x indexed address")?;
            let (high, low) = split_u20(value, "msp430x indexed address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: register_index(module, base)?,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        (Some(base), None) => Ok(EncodedXOperand {
            encoded: EncodedOperand {
                reg: register_index(module, base)?,
                mode: 2,
                extra: None,
            },
            high: 0,
        }),
        (None, Some(displacement)) => {
            let value = expr_value(displacement, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 2,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        (None, None) => Err(Error::Malformed("msp430x memory operand")),
    }?;
    validate_writable_operand(encoded.encoded, "msp430x memory source")?;
    Ok(encoded)
}

fn encode_memory_x_dest(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedXOperand> {
    validate_memory(memory)?;
    match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => {
            let value = expr_value(displacement, "msp430x indexed address")?;
            let (high, low) = split_u20(value, "msp430x indexed address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: register_index(module, base)?,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        (None, Some(displacement)) => {
            let value = expr_value(displacement, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 2,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        _ => Err(Error::Malformed("msp430x destination operand")),
    }
}

fn encode_memory_source(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedOperand> {
    validate_memory(memory)?;
    let encoded = match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => Ok(EncodedOperand {
            reg: register_index(module, base)?,
            mode: 1,
            extra: Some(expr_word(module, displacement, "msp430 indexed address")?),
        }),
        (Some(base), None) => Ok(EncodedOperand {
            reg: register_index(module, base)?,
            mode: 2,
            extra: None,
        }),
        (None, Some(displacement)) => Ok(EncodedOperand {
            reg: 2,
            mode: 1,
            extra: Some(expr_word(module, displacement, "msp430 absolute address")?),
        }),
        (None, None) => Err(Error::Malformed("msp430 memory operand")),
    }?;
    validate_writable_operand(encoded, "msp430 memory source")?;
    Ok(encoded)
}

fn encode_memory_dest(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedOperand> {
    validate_memory(memory)?;
    match (&memory.base, &memory.displacement) {
        (Some(base), Some(displacement)) => Ok(EncodedOperand {
            reg: register_index(module, base)?,
            mode: 1,
            extra: Some(expr_word(module, displacement, "msp430 indexed address")?),
        }),
        (None, Some(displacement)) => Ok(EncodedOperand {
            reg: 2,
            mode: 1,
            extra: Some(expr_word(module, displacement, "msp430 absolute address")?),
        }),
        _ => Err(Error::Malformed("msp430 destination operand")),
    }
}

fn encode_target_source(
    module: &AsmModule,
    kind: &str,
    fields: &[Operand],
) -> Result<EncodedOperand> {
    let encoded = match kind {
        "autoincrement" | "auto" => {
            expect_operands(fields, 1, "msp430 autoincrement operand")?;
            let reg = register_operand(module, operand(fields, 0)?)?;
            if reg == 0 {
                return Err(Error::Malformed("msp430 autoincrement pc operand"));
            }
            Ok(EncodedOperand {
                reg,
                mode: 3,
                extra: None,
            })
        }
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430 absolute operand")?;
            let extra = operand_word(module, operand(fields, 0)?, "msp430 absolute address")?;
            Ok(EncodedOperand {
                reg: 2,
                mode: 1,
                extra: Some(extra),
            })
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430 symbolic operand")?;
            let extra = operand_word(module, operand(fields, 0)?, "msp430 symbolic address")?;
            Ok(EncodedOperand {
                reg: 0,
                mode: 1,
                extra: Some(extra),
            })
        }
        "indirect" => {
            expect_operands(fields, 1, "msp430 indirect operand")?;
            Ok(EncodedOperand {
                reg: register_operand(module, operand(fields, 0)?)?,
                mode: 2,
                extra: None,
            })
        }
        _ => Err(Error::Malformed("msp430 target-specific source operand")),
    }?;
    validate_writable_operand(encoded, "msp430 memory source")?;
    Ok(encoded)
}

fn encode_target_dest(
    module: &AsmModule,
    kind: &str,
    fields: &[Operand],
) -> Result<EncodedOperand> {
    match kind {
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430 absolute operand")?;
            let extra = operand_word(module, operand(fields, 0)?, "msp430 absolute address")?;
            Ok(EncodedOperand {
                reg: 2,
                mode: 1,
                extra: Some(extra),
            })
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430 symbolic operand")?;
            let extra = operand_word(module, operand(fields, 0)?, "msp430 symbolic address")?;
            Ok(EncodedOperand {
                reg: 0,
                mode: 1,
                extra: Some(extra),
            })
        }
        _ => Err(Error::Malformed(
            "msp430 target-specific destination operand",
        )),
    }
}

fn encode_target_x_source(
    module: &AsmModule,
    kind: &str,
    fields: &[Operand],
) -> Result<EncodedXOperand> {
    let encoded = match kind {
        "autoincrement" | "auto" => {
            expect_operands(fields, 1, "msp430x autoincrement operand")?;
            let reg = register_operand(module, operand(fields, 0)?)?;
            if reg == 0 {
                return Err(Error::Malformed("msp430x autoincrement pc operand"));
            }
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg,
                    mode: 3,
                    extra: None,
                },
                high: 0,
            })
        }
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430x absolute operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 2,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430x symbolic operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 0,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        "indirect" => {
            expect_operands(fields, 1, "msp430x indirect operand")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: register_operand(module, operand(fields, 0)?)?,
                    mode: 2,
                    extra: None,
                },
                high: 0,
            })
        }
        _ => Err(Error::Malformed("msp430x target-specific source operand")),
    }?;
    validate_writable_operand(encoded.encoded, "msp430x memory source")?;
    Ok(encoded)
}

fn encode_target_x_dest(
    module: &AsmModule,
    kind: &str,
    fields: &[Operand],
) -> Result<EncodedXOperand> {
    match kind {
        "absolute" | "abs" => {
            expect_operands(fields, 1, "msp430x absolute operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x absolute address")?;
            let (high, low) = split_u20(value, "msp430x absolute address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 2,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        "symbolic" | "sym" => {
            expect_operands(fields, 1, "msp430x symbolic operand")?;
            let value = operand_i128(module, operand(fields, 0)?, "msp430x symbolic address")?;
            let (high, low) = split_u20(value, "msp430x symbolic address")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 0,
                    mode: 1,
                    extra: Some(low),
                },
                high,
            })
        }
        _ => Err(Error::Malformed(
            "msp430x target-specific destination operand",
        )),
    }
}

fn validate_memory(memory: &MemoryOperand) -> Result<()> {
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Malformed("msp430 memory operand"));
    }
    Ok(())
}

fn encode_immediate_source(value: i128) -> Result<EncodedOperand> {
    match value {
        0 => Ok(EncodedOperand {
            reg: 3,
            mode: 0,
            extra: None,
        }),
        1 => Ok(EncodedOperand {
            reg: 3,
            mode: 1,
            extra: None,
        }),
        2 => Ok(EncodedOperand {
            reg: 3,
            mode: 2,
            extra: None,
        }),
        4 => Ok(EncodedOperand {
            reg: 2,
            mode: 2,
            extra: None,
        }),
        8 => Ok(EncodedOperand {
            reg: 2,
            mode: 3,
            extra: None,
        }),
        -1 => Ok(EncodedOperand {
            reg: 3,
            mode: 3,
            extra: None,
        }),
        _ => Ok(EncodedOperand {
            reg: 0,
            mode: 3,
            extra: Some(word_value(value, "msp430 immediate")?),
        }),
    }
}

fn encode_immediate_x_source(value: i128) -> Result<EncodedXOperand> {
    match value {
        0 | 1 | 2 | 4 | 8 | -1 => Ok(EncodedXOperand {
            encoded: encode_immediate_source(value)?,
            high: 0,
        }),
        _ => {
            let (high, low) = split_u20(value, "msp430x immediate")?;
            Ok(EncodedXOperand {
                encoded: EncodedOperand {
                    reg: 0,
                    mode: 3,
                    extra: Some(low),
                },
                high,
            })
        }
    }
}

fn decode_source_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    reg: u8,
    mode: u8,
) -> Result<Option<Operand>> {
    if let Some(value) = constant_generator_value(reg, mode) {
        return Ok(Some(Operand::Immediate(Expr::Integer(value))));
    }
    let operand = match mode {
        0 => decoded_register(module, reg)?,
        1 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            if reg == 0 {
                Operand::Expression(Expr::Integer(i128::from(extra)))
            } else if reg == 2 {
                decoded_absolute(extra)
            } else {
                decoded_indexed(module, reg, extra)?
            }
        }
        2 => decoded_indirect(module, reg)?,
        3 if reg == 0 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            Operand::Immediate(Expr::Integer(i128::from(extra)))
        }
        3 => decoded_autoincrement(module, reg)?,
        _ => return Err(Error::Malformed("msp430 source operand")),
    };
    Ok(Some(operand))
}

fn decode_dest_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    reg: u8,
    mode: u8,
) -> Result<Option<Operand>> {
    let operand = match mode {
        0 => decoded_register(module, reg)?,
        1 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            if reg == 0 {
                Operand::Expression(Expr::Integer(i128::from(extra)))
            } else if reg == 2 {
                decoded_absolute(extra)
            } else {
                decoded_indexed(module, reg, extra)?
            }
        }
        _ => return Err(Error::Malformed("msp430 destination operand")),
    };
    Ok(Some(operand))
}

fn decode_source_x_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    reg: u8,
    mode: u8,
    high: u8,
) -> Result<Option<Operand>> {
    if let Some(value) = constant_generator_value(reg, mode) {
        return Ok(Some(Operand::Immediate(Expr::Integer(value))));
    }
    let operand = match mode {
        0 => decoded_register(module, reg)?,
        1 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            if reg == 0 {
                Operand::Expression(Expr::Integer(u20_value(high, extra)))
            } else if reg == 2 {
                decoded_absolute_value(u20_value(high, extra))
            } else {
                decoded_indexed_value(module, reg, u20_value(high, extra))?
            }
        }
        2 => decoded_indirect(module, reg)?,
        3 if reg == 0 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            Operand::Immediate(Expr::Integer(u20_value(high, extra)))
        }
        3 => decoded_autoincrement(module, reg)?,
        _ => return Err(Error::Malformed("msp430x source operand")),
    };
    Ok(Some(operand))
}

fn decode_dest_x_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    reg: u8,
    mode: u8,
    high: u8,
) -> Result<Option<Operand>> {
    let operand = match mode {
        0 => decoded_register(module, reg)?,
        1 => {
            let Some(extra) = read_extension(bytes, offset) else {
                return Ok(None);
            };
            if reg == 0 {
                Operand::Expression(Expr::Integer(u20_value(high, extra)))
            } else if reg == 2 {
                decoded_absolute_value(u20_value(high, extra))
            } else {
                decoded_indexed_value(module, reg, u20_value(high, extra))?
            }
        }
        _ => return Err(Error::Malformed("msp430x destination operand")),
    };
    Ok(Some(operand))
}

fn decoded_register(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(register_name(index))?,
        class: None,
        index: Some(u16::from(index)),
    }))
}

fn decoded_indexed(module: &mut AsmModule, reg: u8, displacement: u16) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: module.intern(register_name(reg))?,
        class: None,
        index: Some(u16::from(reg)),
    });
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    Ok(Operand::Memory(memory))
}

fn decoded_indexed_value(module: &mut AsmModule, reg: u8, displacement: i128) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: module.intern(register_name(reg))?,
        class: None,
        index: Some(u16::from(reg)),
    });
    memory.displacement = Some(Expr::Integer(displacement));
    Ok(Operand::Memory(memory))
}

fn decoded_absolute(displacement: u16) -> Operand {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    Operand::Memory(memory)
}

fn decoded_absolute_value(displacement: i128) -> Operand {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(displacement));
    Operand::Memory(memory)
}

fn decoded_indirect(module: &mut AsmModule, reg: u8) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: module.intern(register_name(reg))?,
        class: None,
        index: Some(u16::from(reg)),
    });
    Ok(Operand::Memory(memory))
}

fn decoded_autoincrement(module: &mut AsmModule, reg: u8) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern("autoincrement")?,
        fields: alloc::vec![decoded_register(module, reg)?],
    })
}

fn decoded(module: &mut AsmModule, mnemonic: &'static str, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded(module, "insn", raw)?;
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn double_bytes(opcode: u16, byte: bool, source: EncodedOperand, dest: EncodedOperand) -> Vec<u8> {
    let word = (opcode << 12)
        | (u16::from(source.reg) << 8)
        | (u16::from(dest.mode) << 7)
        | (u16::from(byte) << 6)
        | (u16::from(source.mode) << 4)
        | u16::from(dest.reg);
    let mut bytes = word_bytes(word);
    push_extra(&mut bytes, source.extra);
    push_extra(&mut bytes, dest.extra);
    bytes
}

fn single_bytes(base: u16, byte: bool, operand: EncodedOperand) -> Vec<u8> {
    let word =
        base | (u16::from(byte) << 6) | (u16::from(operand.mode) << 4) | u16::from(operand.reg);
    let mut bytes = word_bytes(word);
    push_extra(&mut bytes, operand.extra);
    bytes
}

fn push_extra(bytes: &mut Vec<u8>, extra: Option<u16>) {
    if let Some(extra) = extra {
        bytes.extend_from_slice(&extra.to_le_bytes());
    }
}

fn word_bytes(word: u16) -> Vec<u8> {
    word.to_le_bytes().to_vec()
}

fn raw_bytes(bytes: &[u8], len: usize) -> Vec<u8> {
    bytes.get(..len).map_or_else(Vec::new, <[u8]>::to_vec)
}

fn read_word(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(raw.try_into().ok()?))
}

fn read_extension(bytes: &[u8], offset: &mut usize) -> Option<u16> {
    let word = read_word(bytes, *offset)?;
    *offset = offset.checked_add(2)?;
    Some(word)
}

const fn is_extension_word(word: u16) -> bool {
    word & 0xf800 == 0x1800
}

const fn is_register_repeat_extension(word: u16) -> bool {
    word & 0xfe30 == 0x1800
}

fn split_size_suffix(mnemonic: &str) -> (&str, bool, bool) {
    if let Some(base) = mnemonic.strip_suffix(".b") {
        (base, true, true)
    } else if let Some(base) = mnemonic.strip_suffix(".w") {
        (base, false, true)
    } else {
        (mnemonic, false, false)
    }
}

fn split_data_size_suffix(mnemonic: &str) -> (&str, DataSize, bool) {
    if let Some(base) = mnemonic.strip_suffix(".a") {
        (base, DataSize::Address, true)
    } else if let Some(base) = mnemonic.strip_suffix(".b") {
        (base, DataSize::Byte, true)
    } else if let Some(base) = mnemonic.strip_suffix(".w") {
        (base, DataSize::Word, true)
    } else {
        (mnemonic, DataSize::Word, false)
    }
}

fn extended_double_opcode(mnemonic: &str) -> Option<u16> {
    match mnemonic {
        "movx" => Some(0x4),
        "addx" => Some(0x5),
        "addcx" => Some(0x6),
        "subcx" => Some(0x7),
        "subx" => Some(0x8),
        "cmpx" => Some(0x9),
        "daddx" => Some(0xa),
        "bitx" => Some(0xb),
        "bicx" => Some(0xc),
        "bisx" => Some(0xd),
        "xorx" => Some(0xe),
        "andx" => Some(0xf),
        _ => None,
    }
}

fn extended_double_mnemonic(opcode: u16, size: DataSize) -> &'static str {
    match (double_mnemonic(opcode), size) {
        ("mov", DataSize::Word) => "movx",
        ("mov", DataSize::Byte) => "movx.b",
        ("mov", DataSize::Address) => "movx.a",
        ("add", DataSize::Word) => "addx",
        ("add", DataSize::Byte) => "addx.b",
        ("add", DataSize::Address) => "addx.a",
        ("addc", DataSize::Word) => "addcx",
        ("addc", DataSize::Byte) => "addcx.b",
        ("addc", DataSize::Address) => "addcx.a",
        ("subc", DataSize::Word) => "subcx",
        ("subc", DataSize::Byte) => "subcx.b",
        ("subc", DataSize::Address) => "subcx.a",
        ("sub", DataSize::Word) => "subx",
        ("sub", DataSize::Byte) => "subx.b",
        ("sub", DataSize::Address) => "subx.a",
        ("cmp", DataSize::Word) => "cmpx",
        ("cmp", DataSize::Byte) => "cmpx.b",
        ("cmp", DataSize::Address) => "cmpx.a",
        ("dadd", DataSize::Word) => "daddx",
        ("dadd", DataSize::Byte) => "daddx.b",
        ("dadd", DataSize::Address) => "daddx.a",
        ("bit", DataSize::Word) => "bitx",
        ("bit", DataSize::Byte) => "bitx.b",
        ("bit", DataSize::Address) => "bitx.a",
        ("bic", DataSize::Word) => "bicx",
        ("bic", DataSize::Byte) => "bicx.b",
        ("bic", DataSize::Address) => "bicx.a",
        ("bis", DataSize::Word) => "bisx",
        ("bis", DataSize::Byte) => "bisx.b",
        ("bis", DataSize::Address) => "bisx.a",
        ("xor", DataSize::Word) => "xorx",
        ("xor", DataSize::Byte) => "xorx.b",
        ("xor", DataSize::Address) => "xorx.a",
        ("and", DataSize::Word) => "andx",
        ("and", DataSize::Byte) => "andx.b",
        _ => "andx.a",
    }
}

fn register_extension_word(
    size: DataSize,
    zero_carry: bool,
    repeat_register: bool,
    repeat: u8,
) -> u16 {
    0x1800
        | (u16::from(zero_carry) << 8)
        | (u16::from(repeat_register) << 7)
        | (u16::from(size.normal_al_bit()) << 6)
        | u16::from(repeat & 0x0f)
}

fn repeated_register_extension_word(
    size: DataSize,
    instruction_zero_carry: bool,
    repeat: Option<RepeatEncoding>,
) -> u16 {
    let repeat = repeat.unwrap_or_default();
    register_extension_word(
        size,
        instruction_zero_carry || repeat.zero_carry,
        repeat.register,
        repeat.value,
    )
}

fn nonregister_extension_word(size: DataSize, source_high: u8, dest_high: u8) -> u16 {
    0x1800
        | (u16::from(source_high & 0x0f) << 7)
        | (u16::from(size.normal_al_bit()) << 6)
        | u16::from(dest_high & 0x0f)
}

fn reject_nonregister_repeat(repeat: Option<RepeatEncoding>) -> Result<()> {
    if repeat.is_some() {
        Err(Error::Malformed("msp430x repeat requires register mode"))
    } else {
        Ok(())
    }
}

fn address_word(source_or_high: u8, id: u8, dest_or_high: u8) -> u16 {
    (u16::from(source_or_high & 0x0f) << 8)
        | (u16::from(id & 0x0f) << 4)
        | u16::from(dest_or_high & 0x0f)
}

fn double_mnemonic(opcode: u16) -> &'static str {
    match opcode {
        0x4 => "mov",
        0x5 => "add",
        0x6 => "addc",
        0x7 => "subc",
        0x8 => "sub",
        0x9 => "cmp",
        0xa => "dadd",
        0xb => "bit",
        0xc => "bic",
        0xd => "bis",
        0xe => "xor",
        _ => "and",
    }
}

fn sized_mnemonic(base: &str, byte: bool) -> &'static str {
    if !byte {
        return match base {
            "adc" => "adc",
            "add" => "add",
            "addc" => "addc",
            "and" => "and",
            "bic" => "bic",
            "bis" => "bis",
            "bit" => "bit",
            "clr" => "clr",
            "cmp" => "cmp",
            "dadc" => "dadc",
            "dadd" => "dadd",
            "dec" => "dec",
            "decd" => "decd",
            "inc" => "inc",
            "incd" => "incd",
            "inv" => "inv",
            "pop" => "pop",
            "push" => "push",
            "rla" => "rla",
            "rlc" => "rlc",
            "rra" => "rra",
            "rrc" => "rrc",
            "sbc" => "sbc",
            "sub" => "sub",
            "subc" => "subc",
            "tst" => "tst",
            "xor" => "xor",
            _ => "mov",
        };
    }
    match base {
        "adc" => "adc.b",
        "add" => "add.b",
        "addc" => "addc.b",
        "and" => "and.b",
        "bic" => "bic.b",
        "bis" => "bis.b",
        "bit" => "bit.b",
        "clr" => "clr.b",
        "cmp" => "cmp.b",
        "dadc" => "dadc.b",
        "dadd" => "dadd.b",
        "dec" => "dec.b",
        "decd" => "decd.b",
        "inc" => "inc.b",
        "incd" => "incd.b",
        "inv" => "inv.b",
        "pop" => "pop.b",
        "push" => "push.b",
        "rla" => "rla.b",
        "rlc" => "rlc.b",
        "rra" => "rra.b",
        "rrc" => "rrc.b",
        "sbc" => "sbc.b",
        "sub" => "sub.b",
        "subc" => "subc.b",
        "tst" => "tst.b",
        "xor" => "xor.b",
        _ => "mov.b",
    }
}

fn sized_x_mnemonic(base: &str, size: DataSize) -> &'static str {
    match (base, size) {
        ("adcx", DataSize::Word) => "adcx",
        ("adcx", DataSize::Byte) => "adcx.b",
        ("adcx", DataSize::Address) => "adcx.a",
        ("clrx", DataSize::Word) => "clrx",
        ("clrx", DataSize::Byte) => "clrx.b",
        ("clrx", DataSize::Address) => "clrx.a",
        ("dadcx", DataSize::Word) => "dadcx",
        ("dadcx", DataSize::Byte) => "dadcx.b",
        ("dadcx", DataSize::Address) => "dadcx.a",
        ("decx", DataSize::Word) => "decx",
        ("decx", DataSize::Byte) => "decx.b",
        ("decx", DataSize::Address) => "decx.a",
        ("decdx", DataSize::Word) => "decdx",
        ("decdx", DataSize::Byte) => "decdx.b",
        ("decdx", DataSize::Address) => "decdx.a",
        ("incx", DataSize::Word) => "incx",
        ("incx", DataSize::Byte) => "incx.b",
        ("incx", DataSize::Address) => "incx.a",
        ("incdx", DataSize::Word) => "incdx",
        ("incdx", DataSize::Byte) => "incdx.b",
        ("incdx", DataSize::Address) => "incdx.a",
        ("invx", DataSize::Word) => "invx",
        ("invx", DataSize::Byte) => "invx.b",
        ("invx", DataSize::Address) => "invx.a",
        ("popx", DataSize::Word) => "popx",
        ("popx", DataSize::Byte) => "popx.b",
        ("popx", DataSize::Address) => "popx.a",
        ("pushx", DataSize::Word) => "pushx",
        ("pushx", DataSize::Byte) => "pushx.b",
        ("pushx", DataSize::Address) => "pushx.a",
        ("rlax", DataSize::Word) => "rlax",
        ("rlax", DataSize::Byte) => "rlax.b",
        ("rlax", DataSize::Address) => "rlax.a",
        ("rlcx", DataSize::Word) => "rlcx",
        ("rlcx", DataSize::Byte) => "rlcx.b",
        ("rlcx", DataSize::Address) => "rlcx.a",
        ("rrax", DataSize::Word) => "rrax",
        ("rrax", DataSize::Byte) => "rrax.b",
        ("rrax", DataSize::Address) => "rrax.a",
        ("rrcx", DataSize::Byte) => "rrcx.b",
        ("rrcx", DataSize::Address) => "rrcx.a",
        ("rrux", DataSize::Word) => "rrux",
        ("rrux", DataSize::Byte) => "rrux.b",
        ("rrux", DataSize::Address) => "rrux.a",
        ("sbcx", DataSize::Word) => "sbcx",
        ("sbcx", DataSize::Byte) => "sbcx.b",
        ("sbcx", DataSize::Address) => "sbcx.a",
        ("swpbx", DataSize::Word) => "swpbx",
        ("swpbx", DataSize::Address) => "swpbx.a",
        ("sxtx", DataSize::Word) => "sxtx",
        ("sxtx", DataSize::Address) => "sxtx.a",
        ("tstx", DataSize::Word) => "tstx",
        ("tstx", DataSize::Byte) => "tstx.b",
        ("tstx", DataSize::Address) => "tstx.a",
        _ => "rrcx",
    }
}

fn normal_extension_size(extension: u16, byte: bool) -> Result<DataSize> {
    match (extension & 0x0040 != 0, byte) {
        (false, true) => Ok(DataSize::Address),
        (true, false) => Ok(DataSize::Word),
        (true, true) => Ok(DataSize::Byte),
        (false, false) => Err(Error::Malformed("msp430x extension size")),
    }
}

fn valid_double_extension(extension: u16, word: u16) -> bool {
    if extension & 0x0030 != 0 {
        return false;
    }
    let source_reg = source_reg(word);
    let source_mode = as_bits(word);
    let dest_mode = ad_bit(word);
    let register_mode = source_mode == 0 && dest_mode == 0;
    if register_mode {
        return extension & 0x0600 == 0;
    }
    let source_high = u8::try_from((extension >> 7) & 0x0f).unwrap_or(0);
    let dest_high = u8::try_from(extension & 0x0f).unwrap_or(0);
    (source_uses_extension_high(source_reg, source_mode) || source_high == 0)
        && (dest_mode == 1 || dest_high == 0)
}

fn valid_single_extension(extension: u16, word: u16) -> bool {
    let reg = low_reg(word);
    let mode = as_bits(word);
    if mode == 0 {
        return extension & 0x0630 == 0;
    }
    if extension & 0x07b0 != 0 {
        return false;
    }
    source_uses_extension_high(reg, mode) || extension.trailing_zeros() >= 4
}

const fn source_uses_extension_high(reg: u8, mode: u8) -> bool {
    if constant_generator_value(reg, mode).is_some() {
        return false;
    }
    mode == 1 || (reg == 0 && mode == 3)
}

fn swpb_sxt_extension_size(extension: u16, byte: bool) -> Result<DataSize> {
    if byte {
        return Err(Error::Malformed("msp430x extension size"));
    }
    if extension & 0x0040 == 0 {
        Ok(DataSize::Address)
    } else {
        Ok(DataSize::Word)
    }
}

fn multi_shift_mnemonic(kind: u8, size: DataSize) -> &'static str {
    match (kind, size) {
        (0, DataSize::Address) => "rrcm.a",
        (0, _) => "rrcm",
        (1, DataSize::Address) => "rram.a",
        (1, _) => "rram",
        (2, DataSize::Address) => "rlam.a",
        (2, _) => "rlam",
        (3, DataSize::Address) => "rrum.a",
        _ => "rrum",
    }
}

fn address_imm_mnemonic(id: u8) -> &'static str {
    match id {
        0x9 => "cmpa",
        0xa => "adda",
        _ => "suba",
    }
}

fn address_reg_mnemonic(id: u8) -> &'static str {
    match id {
        0xc => "mova",
        0xd => "cmpa",
        0xe => "adda",
        _ => "suba",
    }
}

const fn repeat_mnemonic(zero_carry: bool, address: bool) -> &'static str {
    match (zero_carry, address) {
        (false, false) => "rpt",
        (false, true) => "rpt.a",
        (true, false) => "rptz",
        (true, true) => "rptz.a",
    }
}

fn single_mnemonic(op: u8, byte: bool) -> Option<&'static str> {
    match op {
        0 => Some(sized_mnemonic("rrc", byte)),
        1 if !byte => Some("swpb"),
        2 => Some(sized_mnemonic("rra", byte)),
        3 if !byte => Some("sxt"),
        4 => Some(sized_mnemonic("push", byte)),
        5 if !byte => Some("call"),
        _ => None,
    }
}

fn jump_condition(mnemonic: &str) -> Option<u8> {
    match mnemonic {
        "jne" | "jnz" => Some(0),
        "jeq" | "jz" => Some(1),
        "jnc" | "jlo" => Some(2),
        "jc" | "jhs" => Some(3),
        "jn" => Some(4),
        "jge" => Some(5),
        "jl" => Some(6),
        "jmp" => Some(7),
        _ => None,
    }
}

fn jump_mnemonic(cond: u8) -> &'static str {
    match cond {
        0 => "jne",
        1 => "jeq",
        2 => "jnc",
        3 => "jc",
        4 => "jn",
        5 => "jge",
        6 => "jl",
        _ => "jmp",
    }
}

fn register_name(index: u8) -> &'static str {
    match index {
        0 => "pc",
        1 => "sp",
        2 => "sr",
        3 => "r3",
        4 => "r4",
        5 => "r5",
        6 => "r6",
        7 => "r7",
        8 => "r8",
        9 => "r9",
        10 => "r10",
        11 => "r11",
        12 => "r12",
        13 => "r13",
        14 => "r14",
        _ => "r15",
    }
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("msp430 register"))?;
        if index <= 15 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("msp430 register"));
    }
    match module.resolve(register.name)? {
        "pc" | "r0" => Ok(0),
        "sp" | "r1" => Ok(1),
        "sr" | "cg1" | "r2" => Ok(2),
        "cg2" | "r3" => Ok(3),
        "r4" => Ok(4),
        "r5" => Ok(5),
        "r6" => Ok(6),
        "r7" => Ok(7),
        "r8" => Ok(8),
        "r9" => Ok(9),
        "r10" => Ok(10),
        "r11" => Ok(11),
        "r12" => Ok(12),
        "r13" => Ok(13),
        "r14" => Ok(14),
        "r15" => Ok(15),
        _ => Err(Error::Malformed("msp430 register operand")),
    }
}

fn register_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(register) => register_index(module, register),
        _ => Err(Error::Malformed("msp430 register operand")),
    }
}

fn immediate_i128(_module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn operand_i128(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => immediate_i128(module, operand, what),
    }
}

fn operand_word(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u16> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_word(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_word(_module: &AsmModule, expr: &Expr, what: &'static str) -> Result<u16> {
    word_value(expr_value(expr, what)?, what)
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        Expr::Unary { op, expr } => {
            let value = expr_value(expr, what)?;
            match op {
                UnaryOp::Neg => value.checked_neg().ok_or(Error::ValueOutOfRange(what)),
                UnaryOp::BitNot => Ok(!value),
                UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = expr_value(lhs, what)?;
            let rhs = expr_value(rhs, what)?;
            match op {
                BinaryOp::Add => lhs.checked_add(rhs),
                BinaryOp::Sub => lhs.checked_sub(rhs),
                BinaryOp::Mul => lhs.checked_mul(rhs),
                BinaryOp::Div if rhs != 0 => lhs.checked_div(rhs),
                BinaryOp::Rem if rhs != 0 => lhs.checked_rem(rhs),
                BinaryOp::BitAnd => Some(lhs & rhs),
                BinaryOp::BitOr => Some(lhs | rhs),
                BinaryOp::BitXor => Some(lhs ^ rhs),
                BinaryOp::Shl => checked_shift(lhs, rhs, true),
                BinaryOp::Shr => checked_shift(lhs, rhs, false),
                BinaryOp::Eq => Some(if lhs == rhs { -1 } else { 0 }),
                BinaryOp::Ne => Some(if lhs == rhs { 0 } else { -1 }),
                BinaryOp::Lt => Some(if lhs < rhs { -1 } else { 0 }),
                BinaryOp::Gt => Some(if lhs > rhs { -1 } else { 0 }),
                BinaryOp::Le => Some(if lhs <= rhs { -1 } else { 0 }),
                BinaryOp::Ge => Some(if lhs >= rhs { -1 } else { 0 }),
                BinaryOp::Div | BinaryOp::Rem => None,
            }
            .ok_or(Error::ValueOutOfRange(what))
        }
        Expr::Symbol(_) | Expr::RelocModifier { .. } => Err(Error::Unsupported(what)),
    }
}

fn checked_shift(lhs: i128, rhs: i128, left: bool) -> Option<i128> {
    let rhs = u32::try_from(rhs).ok()?;
    if rhs >= 128 {
        return None;
    }
    if left {
        lhs.checked_shl(rhs)
    } else {
        lhs.checked_shr(rhs)
    }
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let wrapped = if value < 0 { value + 65_536 } else { value };
    u16::try_from(wrapped)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn split_u20(value: i128, what: &'static str) -> Result<(u8, u16)> {
    if !(-524_288..=1_048_575).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let value = u32::try_from(value & 0x000f_ffff)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    let high = u8::try_from((value >> 16) & 0x0f)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    let low = u16::try_from(value & 0xffff)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    Ok((high, low))
}

fn u20_value(high: u8, low: u16) -> i128 {
    i128::from((u32::from(high & 0x0f) << 16) | u32::from(low))
}

fn repeat_count(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u8> {
    let value = immediate_i128(module, operand, what)?;
    if !(1..=16).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    u8::try_from(value).ok().ok_or(Error::ValueOutOfRange(what))
}

fn split_repeat_operand<'a>(
    module: &AsmModule,
    operands: &'a [Operand],
    expected: usize,
    what: &'static str,
) -> Result<(&'a [Operand], Option<RepeatEncoding>)> {
    if operands.len() == expected {
        return Ok((operands, None));
    }
    if operands.len() != expected + 1 {
        return Err(Error::Malformed(what));
    }
    let Some(Operand::TargetSpecific { kind, fields }) = operands.last() else {
        return Err(Error::Malformed("msp430x repeat modifier"));
    };
    let zero_carry = match module.resolve(*kind)? {
        "rpt" => false,
        "rptz" => true,
        _ => return Err(Error::Malformed("msp430x repeat modifier")),
    };
    expect_operands(fields, 1, "msp430x repeat modifier")?;
    let (register, value) = match operand(fields, 0)? {
        Operand::Register(register) => (true, register_index(module, register)?),
        operand => (
            false,
            repeat_count(module, operand, "msp430x repeat count")? - 1,
        ),
    };
    Ok((
        operands
            .get(..expected)
            .ok_or(Error::Malformed("msp430x repeat modifier"))?,
        Some(RepeatEncoding {
            zero_carry,
            register,
            value,
        }),
    ))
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
        .ok_or(Error::Malformed("msp430 instruction operand"))
}

const fn constant_generator_value(reg: u8, mode: u8) -> Option<i128> {
    match (reg, mode) {
        (3, 0) => Some(0),
        (3, 1) => Some(1),
        (3, 2) => Some(2),
        (3, 3) => Some(-1),
        (2, 2) => Some(4),
        (2, 3) => Some(8),
        _ => None,
    }
}

fn validate_writable_operand(encoded: EncodedOperand, what: &'static str) -> Result<()> {
    if is_writable_operand(encoded.reg, encoded.mode) {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

const fn is_writable_operand(reg: u8, mode: u8) -> bool {
    constant_generator_value(reg, mode).is_none() && !(reg == 0 && mode == 3)
}

fn immediate_value(operand: &Operand) -> Option<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) => Some(*value),
        _ => None,
    }
}

fn is_immediate(operand: &Operand, value: i128) -> bool {
    immediate_value(operand) == Some(value)
}

fn is_register(operand: &Operand, index: u8) -> bool {
    match operand {
        Operand::Register(register) => register.index == Some(u16::from(index)),
        _ => false,
    }
}

fn is_autoincrement(operand: &Operand, index: u8) -> bool {
    match operand {
        Operand::TargetSpecific { kind: _, fields } => matches!(
            fields.as_slice(),
            [Operand::Register(Register {
                index: Some(actual),
                ..
            })] if *actual == u16::from(index)
        ),
        _ => false,
    }
}

fn source_reg(word: u16) -> u8 {
    u8::try_from((word >> 8) & 0x0f).unwrap_or(0)
}

fn low_reg(word: u16) -> u8 {
    u8::try_from(word & 0x0f).unwrap_or(0)
}

fn as_bits(word: u16) -> u8 {
    u8::try_from((word >> 4) & 0x03).unwrap_or(0)
}

fn ad_bit(word: u16) -> u8 {
    u8::try_from((word >> 7) & 0x01).unwrap_or(0)
}

fn signed_bits(value: i128, bits: u8, what: &'static str) -> Result<u16> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u16::try_from(value & mask).map_err(|_| Error::ValueOutOfRange(what))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 128_u8 - bits;
    (i128::from(value) << shift) >> shift
}

#[cfg(test)]
mod tests {
    use super::{INSTRUCTION_FORMS, backend};
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSection, AsmTarget, BinaryOp, Expr, Instruction, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend, UnaryOp,
    };
    use stratum_oir::{SectionFlags, SectionKind};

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

    fn encode_result(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }

    fn encode_with<F>(module: &mut AsmModule, mnemonic: &str, operands: F) -> Vec<u8>
    where
        F: FnOnce(&mut AsmModule) -> Vec<Operand>,
    {
        let operands = operands(module);
        encode(module, mnemonic, operands)
    }

    #[test]
    fn metadata_reports_raw_lossless_msp430_support() {
        assert_eq!(backend().family(), IsaFamily::Msp430);
        assert_eq!(backend().metadata().family, IsaFamily::Msp430);
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        assert!(backend().instruction_count() >= 51);
    }

    #[test]
    fn encodes_core_and_emulated_forms() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        assert_eq!(encode(&mut module, "nop", vec![]), [0x03, 0x43]);
        let r5_r8 = vec![reg(&mut module, "r5", 5), reg(&mut module, "r8", 8)];
        assert_eq!(encode(&mut module, "mov", r5_r8.clone()), [0x08, 0x45]);
        assert_eq!(encode(&mut module, "mov.b", r5_r8), [0x48, 0x45]);
        let r5 = reg(&mut module, "r5", 5);
        assert_eq!(
            encode(&mut module, "add", vec![imm(1), r5.clone()]),
            [0x15, 0x53]
        );
        assert_eq!(encode(&mut module, "inc", vec![r5.clone()]), [0x15, 0x53]);
        assert_eq!(encode(&mut module, "inv", vec![r5.clone()]), [0x35, 0xe3]);
        assert_eq!(encode(&mut module, "rla", vec![r5]), [0x05, 0x55]);
        assert_eq!(encode(&mut module, "clrc", vec![]), [0x12, 0xc3]);
        assert_eq!(encode(&mut module, "dint", vec![]), [0x32, 0xc2]);
        assert_eq!(encode(&mut module, "eint", vec![]), [0x32, 0xd2]);
        assert_eq!(encode(&mut module, "ret", vec![]), [0x30, 0x41]);
        assert_eq!(
            encode(&mut module, "call", vec![imm(0x1234)]),
            [0xb0, 0x12, 0x34, 0x12]
        );
        assert_eq!(encode(&mut module, "jne", vec![imm(-1)]), [0xff, 0x23]);
    }

    #[test]
    fn encodes_addressing_modes() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        let indexed_r5 = mem(&mut module, Some(("r5", 5)), Some(0x20));
        let r8 = reg(&mut module, "r8", 8);
        assert_eq!(
            encode(&mut module, "mov", vec![indexed_r5, r8.clone()]),
            [0x18, 0x45, 0x20, 0x00]
        );
        let r5 = reg(&mut module, "r5", 5);
        let absolute = mem(&mut module, None, Some(0x200));
        assert_eq!(
            encode(&mut module, "mov", vec![r5, absolute.clone()]),
            [0x82, 0x45, 0x00, 0x02]
        );
        assert_eq!(
            encode(&mut module, "mov", vec![absolute, r8]),
            [0x18, 0x42, 0x00, 0x02]
        );
        let indexed_r6 = mem(&mut module, Some(("r6", 6)), Some(0x30));
        assert_eq!(
            encode(&mut module, "pop", vec![indexed_r6]),
            [0xb6, 0x41, 0x30, 0x00]
        );
        let autoincrement = autoinc(&mut module, "r5", 5);
        let r6 = reg(&mut module, "r6", 6);
        assert_eq!(
            encode(&mut module, "mov", vec![autoincrement, r6]),
            [0x36, 0x45]
        );
    }

    #[test]
    fn decodes_known_and_raw_words() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        for (bytes, mnemonic) in [
            (&[0x03, 0x43][..], "nop"),
            (&[0x15, 0x53][..], "inc"),
            (&[0x30, 0x41][..], "ret"),
            (&[0xb0, 0x12, 0x34, 0x12][..], "call"),
            (&[0xff, 0x3f][..], "jmp"),
            (&[0x18, 0x42, 0x00, 0x02][..], "mov"),
            (&[0x35, 0x41][..], "pop"),
            (&[0xff, 0x1f][..], "insn"),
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
    fn encodes_msp430x_extension_word_forms() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        let r9_r8 = vec![reg(&mut module, "r9", 9), reg(&mut module, "r8", 8)];
        assert_eq!(
            encode(&mut module, "xorx.a", r9_r8),
            [0x00, 0x18, 0x48, 0xe9]
        );

        let source = imm(0x12345);
        let dest = mem(&mut module, Some(("r15", 15)), Some(0x45678));
        assert_eq!(
            encode(&mut module, "xorx.a", vec![source, dest]),
            [0x84, 0x18, 0xff, 0xe0, 0x45, 0x23, 0x78, 0x56]
        );

        let r6 = reg(&mut module, "r6", 6);
        assert_eq!(
            encode(&mut module, "rrux", vec![r6]),
            [0x40, 0x19, 0x06, 0x10]
        );
        let r5 = reg(&mut module, "r5", 5);
        assert_eq!(
            encode(&mut module, "swpbx.a", vec![r5]),
            [0x00, 0x18, 0x85, 0x10]
        );
        assert_eq!(encode(&mut module, "rpt", vec![imm(4)]), [0x43, 0x18]);
        let r10 = reg(&mut module, "r10", 10);
        assert_eq!(encode(&mut module, "rptz.a", vec![r10]), [0x8a, 0x19]);
    }

    #[test]
    fn official_extension_layout_aliases_and_reserved_edges_are_exact() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));

        let r8 = reg(&mut module, "r8", 8);
        assert_eq!(encode(&mut module, "clra", vec![r8]), [0x08, 0x43]);

        let absolute = mem(&mut module, None, Some(0x12345));
        assert_eq!(
            encode(&mut module, "pushx.b", vec![absolute.clone()]),
            [0x41, 0x18, 0x52, 0x12, 0x45, 0x23]
        );
        assert_eq!(
            encode(&mut module, "swpbx.a", vec![absolute]),
            [0x01, 0x18, 0x92, 0x10, 0x45, 0x23]
        );
        let indexed = mem(&mut module, Some(("r5", 5)), Some(0xabcde));
        assert_eq!(
            encode(&mut module, "rrcx.a", vec![indexed]),
            [0x0a, 0x18, 0x55, 0x10, 0xde, 0xbc]
        );

        let repeat = target(&mut module, "rpt", vec![imm(4)]);
        let repeated_add = vec![reg(&mut module, "r5", 5), reg(&mut module, "r6", 6), repeat];
        assert_eq!(
            encode(&mut module, "addx", repeated_add),
            [0x43, 0x18, 0x06, 0x55]
        );
        let r10 = reg(&mut module, "r10", 10);
        let repeat_zero = target(&mut module, "rptz", vec![r10]);
        let r5 = reg(&mut module, "r5", 5);
        assert_eq!(
            encode(&mut module, "rrax.a", vec![r5, repeat_zero]),
            [0x8a, 0x19, 0x45, 0x11]
        );

        for bytes in [
            &[0x30, 0x10, 0x34, 0x12][..],
            &[0xa0, 0x13, 0x34, 0x12][..],
            &[0x70, 0x18, 0x67, 0x45][..],
        ] {
            let (decoded, len) = some!(must!(backend().decode_instruction(&mut module, bytes)));
            assert_eq!(len, 2);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                some!(bytes.get(..2))
            );
        }

        let r5 = reg(&mut module, "r5", 5);
        for suffixed in [
            "mova.a", "cmpa.a", "adda.a", "suba.a", "calla.a", "bra.a", "reta.a", "clra.a",
            "tsta.a", "incda.a", "decda.a", "swpb.b", "sxt.b", "call.b", "reti.b",
        ] {
            assert!(
                encode_result(&mut module, suffixed, vec![r5.clone(), r5.clone()]).is_err(),
                "{suffixed}"
            );
        }
        assert!(encode_result(&mut module, "rrc", vec![imm(0)]).is_err());
        let r3_memory = mem(&mut module, Some(("r3", 3)), Some(4));
        assert!(encode_result(&mut module, "mov", vec![r3_memory, r5]).is_err());
    }

    #[test]
    fn official_form_inventory_and_numeric_boundaries_are_covered() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        assert_eq!(INSTRUCTION_FORMS, 218);

        for base in [
            "adc", "clr", "dadc", "dec", "decd", "inc", "incd", "inv", "pop", "rla", "rlc", "sbc",
            "tst",
        ] {
            for suffix in ["", ".b"] {
                let mnemonic = format!("{base}{suffix}");
                let operand = reg(&mut module, "r5", 5);
                assert_ne!(encode(&mut module, &mnemonic, vec![operand]), [] as [u8; 0]);
            }
        }
        for mnemonic in [
            "br", "clrc", "clrn", "clrz", "dint", "eint", "nop", "ret", "setc", "setn", "setz",
        ] {
            let operands = if mnemonic == "br" {
                vec![reg(&mut module, "r5", 5)]
            } else {
                vec![]
            };
            assert_ne!(encode(&mut module, mnemonic, operands), [] as [u8; 0]);
        }

        for base in [
            "adcx", "clrx", "dadcx", "decx", "decdx", "incx", "incdx", "invx", "popx", "rlax",
            "rlcx", "sbcx", "tstx",
        ] {
            for suffix in ["", ".b", ".a"] {
                let mnemonic = format!("{base}{suffix}");
                let operand = reg(&mut module, "r5", 5);
                assert_ne!(encode(&mut module, &mnemonic, vec![operand]), [] as [u8; 0]);
            }
        }
        for mnemonic in ["bra", "clra", "decda", "incda", "reta", "tsta"] {
            let operands = if mnemonic == "reta" {
                vec![]
            } else {
                vec![reg(&mut module, "r5", 5)]
            };
            assert_ne!(encode(&mut module, mnemonic, operands), [] as [u8; 0]);
        }
        for mnemonic in ["rpt", "rpt.a", "rptz", "rptz.a"] {
            assert_eq!(encode(&mut module, mnemonic, vec![imm(1)]).len(), 2);
        }

        for offset in [-512, 511] {
            assert_eq!(encode(&mut module, "jmp", vec![imm(offset)]).len(), 2);
        }
        for offset in [-513, 512] {
            assert!(encode_result(&mut module, "jmp", vec![imm(offset)]).is_err());
        }

        for value in [-32_768, 65_535] {
            let dest = reg(&mut module, "r5", 5);
            assert_eq!(encode(&mut module, "mov", vec![imm(value), dest]).len(), 4);
        }
        for value in [-32_769, 65_536] {
            let dest = reg(&mut module, "r5", 5);
            assert!(encode_result(&mut module, "mov", vec![imm(value), dest]).is_err());
        }
        for value in [-524_288, 1_048_575] {
            let dest = reg(&mut module, "r5", 5);
            assert_eq!(
                encode(&mut module, "movx.a", vec![imm(value), dest]).len(),
                6
            );
        }
        for value in [-524_289, 1_048_576] {
            let dest = reg(&mut module, "r5", 5);
            assert!(encode_result(&mut module, "movx.a", vec![imm(value), dest]).is_err());
        }

        for count in [1, 16] {
            assert_eq!(encode(&mut module, "rpt", vec![imm(count)]).len(), 2);
            let register = reg(&mut module, "r15", 15);
            assert_eq!(
                encode(&mut module, "pushm.a", vec![imm(count), register]).len(),
                2
            );
        }
        for count in [0, 17] {
            assert!(encode_result(&mut module, "rpt", vec![imm(count)]).is_err());
        }
        for count in [1, 4] {
            let register = reg(&mut module, "r5", 5);
            assert_eq!(
                encode(&mut module, "rrum.a", vec![imm(count), register]).len(),
                2
            );
        }
        for count in [0, 5] {
            let register = reg(&mut module, "r5", 5);
            assert!(encode_result(&mut module, "rrum.a", vec![imm(count), register]).is_err());
        }
    }

    #[test]
    fn encodes_msp430x_compact_address_forms() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        let r8 = reg(&mut module, "r8", 8);
        assert_eq!(
            encode(&mut module, "mova", vec![imm(0x12345), r8]),
            [0x88, 0x01, 0x45, 0x23]
        );
        assert_eq!(
            encode(&mut module, "calla", vec![imm(0x12345)]),
            [0xb1, 0x13, 0x45, 0x23]
        );
        let r14 = reg(&mut module, "r14", 14);
        assert_eq!(
            encode(&mut module, "pushm.a", vec![imm(2), r14.clone()]),
            [0x1e, 0x14]
        );
        assert_eq!(
            encode(&mut module, "popm.a", vec![imm(2), r14]),
            [0x1d, 0x16]
        );
        let r5 = reg(&mut module, "r5", 5);
        assert_eq!(
            encode(&mut module, "rrcm.a", vec![imm(3), r5]),
            [0x45, 0x08]
        );
        assert_eq!(encode(&mut module, "reta", vec![]), [0x10, 0x01]);
    }

    #[test]
    fn decodes_msp430x_forms() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        for (bytes, mnemonic) in [
            (&[0x00, 0x18, 0x48, 0xe9][..], "xorx.a"),
            (
                &[0x84, 0x18, 0xff, 0xe0, 0x45, 0x23, 0x78, 0x56][..],
                "xorx.a",
            ),
            (&[0x40, 0x19, 0x06, 0x10][..], "rrux"),
            (&[0x00, 0x18, 0x85, 0x10][..], "swpbx.a"),
            (&[0x43, 0x18][..], "rpt"),
            (&[0x8a, 0x19][..], "rptz.a"),
            (&[0x88, 0x01, 0x45, 0x23][..], "mova"),
            (&[0xb1, 0x13, 0x45, 0x23][..], "calla"),
            (&[0x1e, 0x14][..], "pushm.a"),
            (&[0x1d, 0x16][..], "popm.a"),
            (&[0x45, 0x08][..], "rrcm.a"),
            (&[0x10, 0x01][..], "reta"),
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
    fn exhaustive_primary_words_round_trip_without_cached_encodings() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));

        for word in u16::MIN..=u16::MAX {
            let mut bytes = word.to_le_bytes().to_vec();
            bytes.extend_from_slice(&[0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a, 0xf0, 0xde]);
            let (mut instruction, len) =
                some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert!((2..=bytes.len()).contains(&len), "{word:04x}");
            instruction.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                some!(bytes.get(..len)),
                "{word:04x}"
            );
        }
    }

    #[test]
    fn exhaustive_extension_selectors_round_trip_or_remain_raw() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        let following_forms: &[(u16, &[u16])] = &[
            (0x4567, &[]),
            (0x4596, &[0x1234, 0x5678]),
            (0x1005, &[]),
            (0x1015, &[0x9abc]),
            (0x1230, &[0xdef0]),
        ];

        for extension in 0x1800_u16..=0x1fff {
            for (word, extras) in following_forms {
                let mut bytes = extension.to_le_bytes().to_vec();
                push_word(&mut bytes, *word);
                for extra in *extras {
                    push_word(&mut bytes, *extra);
                }
                let (mut instruction, len) =
                    some!(must!(backend.decode_instruction(&mut module, &bytes)));
                instruction.encoding = None;
                assert_eq!(
                    must!(backend.encode_instruction(&module, &instruction)),
                    some!(bytes.get(..len)),
                    "extension {extension:04x}, instruction {word:04x}"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "MSP430 mnemonic coverage is table-sized"
    )]
    fn mnemonic_families_and_helper_edges_are_covered() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));

        let mut preserved = Instruction::new(0, must!(module.intern("anything")));
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(backend().encode_instruction(&module, &preserved)),
            [0xaa, 0xbb]
        );
        assert!(must!(backend().decode_instruction(&mut module, &[])).is_none());
        assert_eq!(
            encode(&mut module, ".word", vec![imm(0x4303)]),
            [0x03, 0x43]
        );

        for def in super::DOUBLE_OPS {
            for suffix in ["", ".b"] {
                let mnemonic = format!("{}{}", def.mnemonic, suffix);
                let result = encode_with(&mut module, &mnemonic, |module| {
                    vec![reg(module, "r5", 5), reg(module, "r6", 6)]
                });
                assert!(!result.is_empty(), "{mnemonic}");
            }
        }

        for mnemonic in [
            "rrc", "rrc.b", "rra", "rra.b", "push", "push.b", "swpb", "sxt", "call", "reti", "adc",
            "adc.b", "dadc", "sbc", "tst", "dec", "decd", "inc", "incd", "inv", "clr", "pop",
            "pop.b", "rla", "rla.b", "rlc", "rlc.b",
        ] {
            let operands = match mnemonic {
                "reti" => vec![],
                "call" => vec![imm(0x1234)],
                _ => vec![reg(&mut module, "r5", 5)],
            };
            assert!(
                !encode(&mut module, mnemonic, operands).is_empty(),
                "{mnemonic}"
            );
        }

        for mnemonic in ["br", "bra"] {
            assert!(
                !encode(&mut module, mnemonic, vec![imm(0x20)]).is_empty(),
                "{mnemonic}"
            );
        }
        for mnemonic in [
            "jne", "jnz", "jeq", "jz", "jnc", "jlo", "jc", "jhs", "jn", "jge", "jl", "jmp",
        ] {
            assert!(
                !encode(&mut module, mnemonic, vec![imm(0)]).is_empty(),
                "{mnemonic}"
            );
        }
        for mnemonic in [
            "clrc", "clrn", "clrz", "dint", "eint", "setc", "setn", "setz", "nop", "ret", "reta",
        ] {
            assert!(
                !encode(&mut module, mnemonic, vec![]).is_empty(),
                "{mnemonic}"
            );
        }

        for base in [
            "movx", "addx", "addcx", "subcx", "subx", "cmpx", "daddx", "bitx", "bicx", "bisx",
            "xorx", "andx",
        ] {
            for suffix in ["", ".b", ".a"] {
                let mnemonic = format!("{base}{suffix}");
                let result = encode_with(&mut module, &mnemonic, |module| {
                    vec![reg(module, "r9", 9), reg(module, "r8", 8)]
                });
                assert!(!result.is_empty(), "{mnemonic}");
            }
        }

        for base in ["rrcx", "rrux", "rrax", "pushx"] {
            for suffix in ["", ".b", ".a"] {
                let mnemonic = format!("{base}{suffix}");
                assert!(
                    !encode_with(&mut module, &mnemonic, |module| {
                        vec![reg(module, "r6", 6)]
                    })
                    .is_empty(),
                    "{mnemonic}"
                );
            }
        }
        for base in ["swpbx", "sxtx"] {
            for suffix in ["", ".a"] {
                let mnemonic = format!("{base}{suffix}");
                assert!(
                    !encode_with(&mut module, &mnemonic, |module| {
                        vec![reg(module, "r6", 6)]
                    })
                    .is_empty(),
                    "{mnemonic}"
                );
            }
        }
        for mnemonic in [
            "adcx", "adcx.b", "adcx.a", "dadcx", "sbcx", "tstx", "decx", "decdx", "incx", "incdx",
            "invx", "clrx", "popx", "popx.a", "rlax", "rlax.a", "rlcx", "rlcx.a",
        ] {
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    vec![reg(module, "r6", 6)]
                })
                .is_empty(),
                "{mnemonic}"
            );
        }

        for mnemonic in ["cmpa", "adda", "suba", "clra", "tsta", "incda", "decda"] {
            let operands = match mnemonic {
                "clra" | "tsta" | "incda" | "decda" => vec![reg(&mut module, "r8", 8)],
                _ => vec![imm(0x12345), reg(&mut module, "r8", 8)],
            };
            assert!(
                !encode(&mut module, mnemonic, operands).is_empty(),
                "{mnemonic}"
            );
        }
        assert_ne!(
            encode_with(&mut module, "mova", |module| {
                vec![
                    reg(module, "r8", 8),
                    mem(module, Some(("r9", 9)), Some(0x20)),
                ]
            }),
            [] as [u8; 0]
        );
        assert_ne!(
            encode_with(&mut module, "calla", |module| {
                vec![mem(module, Some(("r9", 9)), Some(0x20))]
            }),
            [] as [u8; 0]
        );
        for source in [
            expr(0x2345),
            mem(&mut module, Some(("r9", 9)), None),
            mem(&mut module, None, Some(0x12345)),
            {
                let r9 = reg(&mut module, "r9", 9);
                target(&mut module, "autoincrement", vec![r9])
            },
            {
                let r9 = reg(&mut module, "r9", 9);
                target(&mut module, "indirect", vec![r9])
            },
            target(&mut module, "absolute", vec![imm(0x12345)]),
            target(&mut module, "symbolic", vec![imm(0x2345)]),
        ] {
            assert_ne!(
                encode_with(&mut module, "mova", |module| {
                    vec![source.clone(), reg(module, "r8", 8)]
                }),
                [] as [u8; 0]
            );
        }
        for dest in [
            expr(0x2345),
            mem(&mut module, None, Some(0x12345)),
            target(&mut module, "absolute", vec![imm(0x12345)]),
            target(&mut module, "symbolic", vec![imm(0x2345)]),
        ] {
            assert_ne!(
                encode_with(&mut module, "mova", |module| {
                    vec![reg(module, "r8", 8), dest.clone()]
                }),
                [] as [u8; 0]
            );
        }
        for operand in [
            reg(&mut module, "r8", 8),
            expr(0x2345),
            mem(&mut module, Some(("r9", 9)), None),
            mem(&mut module, None, Some(0x12345)),
            {
                let r9 = reg(&mut module, "r9", 9);
                target(&mut module, "autoincrement", vec![r9])
            },
            {
                let r9 = reg(&mut module, "r9", 9);
                target(&mut module, "indirect", vec![r9])
            },
            target(&mut module, "absolute", vec![imm(0x12345)]),
            target(&mut module, "symbolic", vec![imm(0x2345)]),
        ] {
            assert!(
                !encode(&mut module, "bra", vec![operand.clone()]).is_empty(),
                "bra operand {operand:?}"
            );
            assert!(
                !encode(&mut module, "calla", vec![operand]).is_empty(),
                "calla operand"
            );
        }
        for mnemonic in ["cmpa", "adda", "suba"] {
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    vec![reg(module, "r9", 9), reg(module, "r8", 8)]
                })
                .is_empty(),
                "{mnemonic} register"
            );
        }
        for mnemonic in ["mov", "mov.b", "movx", "movx.b", "movx.a", "addx", "addx.a"] {
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    vec![
                        target(module, "absolute", vec![imm(0x1234)]),
                        target(module, "symbolic", vec![imm(0x2345)]),
                    ]
                })
                .is_empty(),
                "{mnemonic} target operands"
            );
        }
        for mnemonic in ["mov", "movx.a"] {
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    let r9 = reg(module, "r9", 9);
                    vec![target(module, "indirect", vec![r9]), reg(module, "r8", 8)]
                })
                .is_empty(),
                "{mnemonic} indirect source"
            );
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    let r9 = reg(module, "r9", 9);
                    vec![
                        target(module, "autoincrement", vec![r9]),
                        reg(module, "r8", 8),
                    ]
                })
                .is_empty(),
                "{mnemonic} autoincrement source"
            );
        }

        for mnemonic in ["pushm", "pushm.a", "popm", "popm.a"] {
            assert!(
                !encode_with(&mut module, mnemonic, |module| {
                    vec![imm(2), reg(module, "r14", 14)]
                })
                .is_empty(),
                "{mnemonic}"
            );
        }
        for base in ["rrcm", "rram", "rlam", "rrum"] {
            for suffix in ["", ".a"] {
                let mnemonic = format!("{base}{suffix}");
                assert!(
                    !encode_with(&mut module, &mnemonic, |module| {
                        vec![imm(2), reg(module, "r5", 5)]
                    })
                    .is_empty(),
                    "{mnemonic}"
                );
            }
        }

        assert_eq!(super::split_size_suffix("mov.b"), ("mov", true, true));
        assert_eq!(
            super::split_data_size_suffix("movx.a"),
            ("movx", super::DataSize::Address, true)
        );
        assert_eq!(super::extended_double_opcode("movx"), Some(4));
        assert_eq!(super::extended_double_opcode("bad"), None);
        for opcode in 4..=15 {
            assert_ne!(super::double_mnemonic(opcode), "");
        }
        for cond in 0..=7 {
            assert!(super::jump_condition(super::jump_mnemonic(cond)).is_some());
        }
        assert_eq!(super::jump_condition("bad"), None);
        assert!(super::normal_extension_size(0x0040, false).is_ok());
        assert!(super::normal_extension_size(0x0000, false).is_err());
        assert!(super::swpb_sxt_extension_size(0x0040, true).is_err());
        assert_eq!(super::address_imm_mnemonic(0x9), "cmpa");
        assert_eq!(super::address_reg_mnemonic(0xc), "mova");
        assert_eq!(super::repeat_mnemonic(false, true), "rpt.a");
        assert_eq!(super::single_mnemonic(1, true), None);
        assert_eq!(super::single_mnemonic(3, true), None);
        assert_eq!(super::single_mnemonic(5, false), Some("call"));
        assert_eq!(super::single_mnemonic(5, true), None);
        assert_eq!(
            super::multi_shift_mnemonic(3, super::DataSize::Word),
            "rrum"
        );
        for opcode in 4..=15 {
            for size in [
                super::DataSize::Word,
                super::DataSize::Byte,
                super::DataSize::Address,
            ] {
                assert_ne!(super::extended_double_mnemonic(opcode, size), "");
            }
        }
        for base in [
            "adcx", "clrx", "dadcx", "decx", "decdx", "incx", "incdx", "invx", "popx", "pushx",
            "rlax", "rlcx", "rrax", "rrcx", "rrux", "sbcx", "swpbx", "sxtx", "tstx",
        ] {
            for size in [
                super::DataSize::Word,
                super::DataSize::Byte,
                super::DataSize::Address,
            ] {
                assert_ne!(super::sized_x_mnemonic(base, size), "");
            }
        }
        for name in [
            "pc", "r0", "sp", "r1", "sr", "cg1", "r2", "cg2", "r3", "r4", "r5", "r6", "r7", "r8",
            "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        ] {
            let mut register = reg_value(&mut module, name, 0);
            register.index = None;
            assert!(super::register_index(&module, &register).is_ok(), "{name}");
        }
        let pushm_b_operands = vec![imm(1), reg(&mut module, "r4", 4)];
        assert!(super::encode_instruction(&module, "pushm.b", &pushm_b_operands).is_err());
        let popm_operands = vec![imm(4), reg(&mut module, "r1", 1)];
        assert_eq!(
            super::encode_instruction(&module, "popm", &popm_operands).unwrap(),
            [0x3e, 0x17]
        );
        let rrcm_b_operands = vec![imm(1), reg(&mut module, "r4", 4)];
        assert!(super::encode_instruction(&module, "rrcm.b", &rrcm_b_operands).is_err());
        let rrcm_operands = vec![imm(5), reg(&mut module, "r4", 4)];
        assert!(super::encode_instruction(&module, "rrcm", &rrcm_operands).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "MSP430 decoder edge coverage is table-sized"
    )]
    fn direct_decoder_and_operand_edges_are_covered() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Msp430));
        let mut bytes = Vec::new();

        assert!(
            super::encode_repeat_extension(&module, false, super::DataSize::Byte, &[imm(1)])
                .is_err()
        );
        assert!(
            super::decode_extended_double(&mut module, &[0x40, 0x18, 0x05, 0x43], 0x1840, 0x4305)
                .is_ok()
        );
        assert!(
            super::decode_extended_double(&mut module, &[0x40, 0x18, 0x35, 0x41], 0x1840, 0x4135)
                .is_ok()
        );
        assert!(
            super::decode_extended_single(&mut module, &[0x00, 0x18, 0x85, 0x12], 0x1800, 0x1285)
                .is_ok()
        );
        assert!(
            super::reject_nonregister_repeat(Some(super::RepeatEncoding {
                zero_carry: false,
                register: false,
                value: 1,
            }))
            .is_err()
        );
        assert!(!super::source_uses_extension_high(3, 0));
        assert!(super::split_repeat_operand(&module, &[], 1, "repeat").is_err());
        assert!(super::split_repeat_operand(&module, &[imm(0), imm(1)], 1, "repeat").is_err());
        let wrong_repeat = target(&mut module, "wrong-repeat", vec![imm(1)]);
        assert!(
            super::split_repeat_operand(&module, &[imm(0), wrong_repeat], 1, "repeat").is_err()
        );

        assert!(super::decode_single(&mut module, &[0xc0, 0x10], 0x10c0).is_ok());
        assert!(super::decode_single(&mut module, &[0x80, 0x13], 0x1380).is_ok());
        assert!(
            super::decode_single(&mut module, &[0xb0, 0x12], 0x12b0)
                .unwrap()
                .is_none()
        );
        assert!(
            super::decode_double(&mut module, &[0x10, 0x40], 0x4010)
                .unwrap()
                .is_none()
        );
        assert!(
            super::decode_double(&mut module, &[0x95, 0x45, 0x34, 0x12], 0x4595)
                .unwrap()
                .is_none()
        );
        assert!(super::decode_extension_word(&mut module, &[0x43, 0x18], 0x1843).is_ok());
        assert!(
            super::decode_extension_word(&mut module, &[0x40, 0x18, 0x03, 0x43], 0x1840).is_ok()
        );
        assert!(
            super::decode_extension_word(&mut module, &[0x00, 0x18, 0x48, 0xe9], 0x1800).is_ok()
        );

        for id in [0x0, 0x1, 0xc, 0xd, 0xe, 0xf] {
            let word = super::address_word(1, id, 2);
            assert!(super::decode_address_or_shift(&mut module, &word.to_le_bytes(), word).is_ok());
        }
        for id in [0x2, 0x3, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb] {
            bytes.clear();
            let word = super::address_word(1, id, 2);
            push_word(&mut bytes, word);
            push_word(&mut bytes, 0x2345);
            assert!(super::decode_address_or_shift(&mut module, &bytes, word).is_ok());
            assert!(
                super::decode_address_or_shift(&mut module, &word.to_le_bytes(), word)
                    .unwrap()
                    .is_none()
            );
        }
        for word in [0x0045_u16, 0x0145, 0x0245, 0x0345] {
            assert!(super::decode_address_or_shift(&mut module, &word.to_le_bytes(), word).is_ok());
        }

        for mode in [0x0040_u16, 0x0060, 0x0070] {
            let word = 0x1300 | mode | 5;
            assert!(super::decode_calla(&mut module, &word.to_le_bytes(), word).is_ok());
        }
        for mode in [0x0050, 0x0080, 0x0090, 0x00b0] {
            bytes.clear();
            let word = 0x1300 | mode | 5;
            push_word(&mut bytes, word);
            push_word(&mut bytes, 0x1234);
            assert!(super::decode_calla(&mut module, &bytes, word).is_ok());
            assert!(
                super::decode_calla(&mut module, &word.to_le_bytes(), word)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(super::decode_calla(&mut module, &[0x00, 0x13], 0x1300).is_ok());

        for word in [0x1400, 0x1500, 0x1600, 0x1700, 0x16ff, 0x1200] {
            assert!(super::decode_pushm_popm(&mut module, word).is_ok());
        }
        for extension in [0x1840, 0x18c0, 0x1900, 0x1980] {
            assert!(
                super::decode_repeat_extension(&mut module, extension, &extension.to_le_bytes())
                    .is_ok()
            );
        }

        let dest = reg(&mut module, "r5", 5);
        let auto_sp = autoinc(&mut module, "sp", 1);
        assert!(
            super::decode_extended_emulated_alias(
                &mut module,
                0x4,
                super::DataSize::Word,
                &auto_sp,
                &dest,
                &[0, 0],
            )
            .unwrap()
            .is_some()
        );
        for (opcode, source) in [
            (0x4, imm(0)),
            (0x6, imm(0)),
            (0xa, imm(0)),
            (0x7, imm(0)),
            (0x9, imm(0)),
            (0x5, imm(1)),
            (0x5, imm(2)),
            (0x8, imm(1)),
            (0x8, imm(2)),
            (0xe, imm(-1)),
        ] {
            assert!(
                super::decode_extended_emulated_alias(
                    &mut module,
                    opcode,
                    super::DataSize::Word,
                    &source,
                    &dest,
                    &[0, 0],
                )
                .unwrap()
                .is_some()
            );
        }
        assert!(
            super::decode_extended_emulated_alias(
                &mut module,
                0x5,
                super::DataSize::Word,
                &dest,
                &dest,
                &[0, 0],
            )
            .unwrap()
            .is_some()
        );
        assert!(
            super::decode_extended_emulated_alias(
                &mut module,
                0xf,
                super::DataSize::Word,
                &imm(3),
                &dest,
                &[0, 0],
            )
            .unwrap()
            .is_none()
        );

        assert!(
            super::decode_emulated_alias(&mut module, 0x4, false, &dest, &dest, 0x4303, &[0, 0])
                .unwrap()
                .is_some()
        );
        assert!(
            super::decode_emulated_alias(&mut module, 0x4, false, &dest, &dest, 0x4130, &[0, 0])
                .unwrap()
                .is_some()
        );
        assert!(
            super::decode_emulated_alias(&mut module, 0x4, false, &auto_sp, &dest, 0, &[0, 0])
                .unwrap()
                .is_some()
        );
        let pc = reg(&mut module, "pc", 0);
        assert!(
            super::decode_emulated_alias(&mut module, 0x4, false, &dest, &pc, 0, &[0, 0])
                .unwrap()
                .is_some()
        );
        let sr = reg(&mut module, "sr", 2);
        for (opcode, source) in [
            (0xc, imm(1)),
            (0xc, imm(2)),
            (0xc, imm(4)),
            (0xc, imm(8)),
            (0xd, imm(1)),
            (0xd, imm(2)),
            (0xd, imm(4)),
            (0xd, imm(8)),
        ] {
            assert!(
                super::decode_emulated_alias(&mut module, opcode, false, &source, &sr, 0, &[0, 0])
                    .unwrap()
                    .is_some()
            );
        }
        for (opcode, source) in [
            (0x6, imm(0)),
            (0xa, imm(0)),
            (0x7, imm(0)),
            (0x9, imm(0)),
            (0x5, imm(1)),
            (0x5, imm(2)),
            (0x8, imm(1)),
            (0x8, imm(2)),
            (0xe, imm(-1)),
        ] {
            assert!(
                super::decode_emulated_alias(
                    &mut module,
                    opcode,
                    false,
                    &source,
                    &dest,
                    0,
                    &[0, 0]
                )
                .unwrap()
                .is_some()
            );
        }
        assert!(
            super::decode_emulated_alias(&mut module, 0x6, false, &dest, &dest, 0, &[0, 0])
                .unwrap()
                .is_some()
        );
        assert!(
            super::decode_emulated_alias(&mut module, 0xf, false, &imm(3), &dest, 0, &[0, 0])
                .unwrap()
                .is_none()
        );

        let expression = Operand::Expression(Expr::Integer(0x1234));
        let memory_indexed = memory(&mut module, Some(("r5", 5)), Some(0x20));
        let memory_indirect = memory(&mut module, Some(("r5", 5)), None);
        let memory_absolute = memory(&mut module, None, Some(0x1234));
        let memory_empty = MemoryOperand::new();
        let mut memory_indexed_bad = MemoryOperand::new();
        memory_indexed_bad.index = Some(Register {
            name: must!(module.intern("r6")),
            class: None,
            index: Some(6),
        });
        let mut memory_scaled = memory(&mut module, Some(("r5", 5)), Some(0x20));
        memory_scaled.scale = 2;

        let indirect_r5 = {
            let r5 = reg(&mut module, "r5", 5);
            target(&mut module, "indirect", vec![r5])
        };
        for operand in [
            reg(&mut module, "r5", 5),
            imm(0),
            expression.clone(),
            Operand::Memory(memory_indexed.clone()),
            Operand::Memory(memory_indirect),
            Operand::Memory(memory_absolute.clone()),
            target(&mut module, "absolute", vec![imm(0x1234)]),
            target(&mut module, "symbolic", vec![imm(0x1234)]),
            indirect_r5,
        ] {
            assert!(
                super::encode_source_operand(&module, &operand).is_ok(),
                "{operand:?}"
            );
            assert!(
                super::encode_source_x_operand(&module, &operand).is_ok(),
                "{operand:?}"
            );
        }
        for operand in [
            reg(&mut module, "r5", 5),
            expression,
            Operand::Memory(memory_indexed),
            Operand::Memory(memory_absolute),
            target(&mut module, "absolute", vec![imm(0x1234)]),
            target(&mut module, "symbolic", vec![imm(0x1234)]),
        ] {
            assert!(
                super::encode_dest_operand(&module, &operand).is_ok(),
                "{operand:?}"
            );
            assert!(
                super::encode_dest_x_operand(&module, &operand).is_ok(),
                "{operand:?}"
            );
        }
        for bad in [
            Operand::VectorLane(0),
            Operand::Memory(memory_empty),
            Operand::Memory(memory_indexed_bad),
            Operand::Memory(memory_scaled),
            target(&mut module, "bad", vec![imm(0)]),
        ] {
            assert!(super::encode_source_operand(&module, &bad).is_err());
            assert!(super::encode_dest_operand(&module, &bad).is_err());
            assert!(super::encode_source_x_operand(&module, &bad).is_err());
            assert!(super::encode_dest_x_operand(&module, &bad).is_err());
        }
        let pc_register = reg(&mut module, "pc", 0);
        let pc_auto = target(&mut module, "autoincrement", vec![pc_register]);
        assert!(super::encode_source_operand(&module, &pc_auto).is_err());
        assert!(super::encode_source_x_operand(&module, &pc_auto).is_err());

        for value in [0, 1, 2, 4, 8, -1, 0x1234] {
            assert!(super::encode_immediate_source(value).is_ok());
            assert!(super::encode_immediate_x_source(value).is_ok());
        }
        assert!(super::encode_immediate_source(0x1_0000).is_err());
        assert!(super::encode_immediate_x_source(0x10_0000).is_err());
        let mut offset = 2_usize;
        assert!(
            super::decode_source_operand(&mut module, &[0, 0], &mut offset, 0, 1)
                .unwrap()
                .is_none()
        );
        offset = 2;
        assert!(
            super::decode_dest_operand(&mut module, &[0, 0], &mut offset, 0, 1)
                .unwrap()
                .is_none()
        );
        offset = 2;
        assert!(
            super::decode_source_x_operand(&mut module, &[0, 0], &mut offset, 0, 1, 1)
                .unwrap()
                .is_none()
        );
        offset = 2;
        assert!(
            super::decode_dest_x_operand(&mut module, &[0, 0], &mut offset, 0, 1, 1)
                .unwrap()
                .is_none()
        );
        offset = 2;
        assert!(
            super::decode_source_operand(&mut module, &[0, 0, 0, 0], &mut offset, 0, 4).is_err()
        );
        assert!(super::decode_dest_operand(&mut module, &[0, 0, 0, 0], &mut offset, 0, 2).is_err());
        assert!(
            super::decode_source_x_operand(&mut module, &[0, 0, 0, 0], &mut offset, 0, 4, 0)
                .is_err()
        );
        assert!(
            super::decode_dest_x_operand(&mut module, &[0, 0, 0, 0], &mut offset, 0, 2, 0).is_err()
        );
        for (reg, mode) in [(0, 1), (2, 1), (5, 1), (5, 2), (0, 3)] {
            offset = 0;
            assert!(
                super::decode_source_x_operand(
                    &mut module,
                    &[0x45, 0x23],
                    &mut offset,
                    reg,
                    mode,
                    1
                )
                .unwrap()
                .is_some()
            );
        }
        offset = 0;
        assert!(
            super::decode_source_x_operand(&mut module, &[], &mut offset, 0, 3, 1)
                .unwrap()
                .is_none()
        );
        for reg in [0, 2, 5] {
            offset = 0;
            assert!(
                super::decode_dest_x_operand(&mut module, &[0x45, 0x23], &mut offset, reg, 1, 1)
                    .unwrap()
                    .is_some()
            );
        }

        assert!(super::read_word(&[], usize::MAX).is_none());
        offset = usize::MAX;
        assert!(super::read_extension(&[0, 0], &mut offset).is_none());
        assert_eq!(super::raw_bytes(&[1], 2), Vec::<u8>::new());

        for op in [UnaryOp::Neg, UnaryOp::BitNot, UnaryOp::LogicalNot] {
            assert!(super::expr_value(&Expr::unary(op, Expr::Integer(1)), "expr").is_ok());
        }
        for op in [
            BinaryOp::Add,
            BinaryOp::Sub,
            BinaryOp::Mul,
            BinaryOp::Div,
            BinaryOp::Rem,
            BinaryOp::BitAnd,
            BinaryOp::BitOr,
            BinaryOp::BitXor,
            BinaryOp::Shl,
            BinaryOp::Shr,
            BinaryOp::Eq,
            BinaryOp::Ne,
            BinaryOp::Lt,
            BinaryOp::Gt,
            BinaryOp::Le,
            BinaryOp::Ge,
        ] {
            assert!(
                super::expr_value(
                    &Expr::binary(op, Expr::Integer(8), Expr::Integer(2)),
                    "expr",
                )
                .is_ok()
            );
        }
        assert!(
            super::expr_value(
                &Expr::binary(BinaryOp::Div, Expr::Integer(8), Expr::Integer(0)),
                "expr",
            )
            .is_err()
        );
        assert!(
            super::expr_value(
                &Expr::binary(BinaryOp::Rem, Expr::Integer(8), Expr::Integer(0)),
                "expr",
            )
            .is_err()
        );
        for (op, lhs, rhs, expected) in [
            (BinaryOp::Eq, 2, 2, -1),
            (BinaryOp::Ne, 2, 2, 0),
            (BinaryOp::Lt, 2, 8, -1),
            (BinaryOp::Gt, 2, 8, 0),
            (BinaryOp::Le, 2, 8, -1),
            (BinaryOp::Ge, 2, 8, 0),
        ] {
            assert_eq!(
                super::expr_value(
                    &Expr::binary(op, Expr::Integer(lhs), Expr::Integer(rhs)),
                    "expr",
                )
                .unwrap(),
                expected
            );
        }
        let text = must!(module.intern(".text"));
        let section = must!(module.add_section(AsmSection::new(
            text,
            SectionKind::Text,
            2,
            SectionFlags::code(),
        )));
        assert_eq!(
            super::expr_value(&Expr::SectionOffset { section, offset: 4 }, "expr").unwrap(),
            4
        );
        let symbol = must!(module.intern("symbol"));
        assert!(super::expr_value(&Expr::Symbol(symbol), "expr").is_err());
        assert!(super::word_value(65_536, "word").is_err());
        assert!(super::split_u20(1_048_576, "u20").is_err());
        assert!(super::repeat_count(&module, &imm(0), "repeat").is_err());
        assert!(super::operand(&[], 0).is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
        assert!(super::register_operand(&module, &imm(0)).is_err());
        let bad_register = Register {
            name: must!(module.intern("bad")),
            class: None,
            index: None,
        };
        assert!(super::register_index(&module, &bad_register).is_err());
        let out_of_range = Register {
            name: must!(module.intern("r16")),
            class: None,
            index: Some(16),
        };
        assert!(super::register_index(&module, &out_of_range).is_err());
        assert_eq!(super::signed_bits(-1, 10, "signed").unwrap(), 0x03ff);
        assert!(super::signed_bits(-1, 17, "signed").is_err());
        assert!(super::signed_bits(512, 10, "signed").is_err());
        assert_eq!(super::sign_extend(0x03ff, 10), -1);

        let custom_double = super::double("custom", 0x1);
        assert_eq!(custom_double.mnemonic, "custom");
        assert_eq!(custom_double.opcode, 0x1);

        assert!(super::encode_instruction(&module, "bad.b", &[]).is_err());
        assert!(super::encode_instruction(&module, "bad", &[]).is_err());
        assert!(super::encode_instruction(&module, "reti.w", &[]).is_err());
        assert!(super::encode_single_unsized(&module, 0x1080, true, &[]).is_err());

        let r6 = reg(&mut module, "r6", 6);
        assert!(
            super::encode_extended_single(&module, 0x1000, true, super::DataSize::Word, &[imm(1)])
                .is_err()
        );
        assert!(super::encode_instruction(&module, "swpbx.b", core::slice::from_ref(&r6)).is_err());
        let absolute_x = mem(&mut module, None, Some(0x12345));
        assert_ne!(
            super::encode_instruction(&module, "swpbx", core::slice::from_ref(&absolute_x))
                .unwrap(),
            [] as [u8; 0]
        );
        assert_ne!(
            super::encode_instruction(&module, "rlax", core::slice::from_ref(&absolute_x)).unwrap(),
            [] as [u8; 0]
        );

        let r8 = reg(&mut module, "r8", 8);
        let bad_mova = vec![imm(1), imm(2)];
        assert!(super::encode_instruction(&module, "mova", &bad_mova).is_err());
        assert!(super::encode_instruction(&module, "bra", &[Operand::VectorLane(0)]).is_err());
        let empty_memory = Operand::Memory(MemoryOperand::new());
        assert!(
            super::encode_instruction(&module, "mova", &[empty_memory.clone(), r8.clone()])
                .is_err()
        );
        assert!(
            super::encode_instruction(&module, "mova", &[r8.clone(), empty_memory.clone()])
                .is_err()
        );
        let absolute_dest = mem(&mut module, None, Some(0x12345));
        assert_ne!(
            super::encode_instruction(&module, "mova", &[r8.clone(), absolute_dest]).unwrap(),
            [] as [u8; 0]
        );
        let bad_target = target(&mut module, "bad", vec![imm(0)]);
        assert!(super::encode_instruction(&module, "mova", &[r8.clone(), bad_target]).is_err());
        let bad_source_target = target(&mut module, "bad", vec![imm(0)]);
        assert!(
            super::encode_instruction(&module, "mova", &[bad_source_target, r8.clone()]).is_err()
        );

        assert!(
            super::encode_instruction(&module, "cmpa", &[Operand::VectorLane(0), r8.clone()])
                .is_err()
        );
        assert_ne!(
            super::encode_instruction(&module, "calla", &[expr(0x12345)]).unwrap(),
            [] as [u8; 0]
        );
        let calla_absolute = mem(&mut module, None, Some(0x12345));
        assert_ne!(
            super::encode_instruction(&module, "calla", &[calla_absolute]).unwrap(),
            [] as [u8; 0]
        );
        assert!(
            super::encode_instruction(&module, "calla", core::slice::from_ref(&empty_memory))
                .is_err()
        );
        let calla_sym = target(&mut module, "symbolic", vec![imm(0x12345)]);
        assert_ne!(
            super::encode_instruction(&module, "calla", &[calla_sym]).unwrap(),
            [] as [u8; 0]
        );
        let calla_bad = target(&mut module, "bad", vec![imm(0)]);
        assert!(super::encode_instruction(&module, "calla", &[calla_bad]).is_err());
        assert!(super::encode_instruction(&module, "calla", &[Operand::VectorLane(0)]).is_err());
        assert!(
            super::encode_pushm_popm(&module, true, super::DataSize::Byte, &[imm(1), r8.clone()])
                .is_err()
        );

        assert!(super::decode_instruction(&mut module, &0x1c00_u16.to_le_bytes()).is_ok());
        assert!(super::decode_single(&mut module, &0x1300_u16.to_le_bytes(), 0x1300).is_ok());
        let mut extension_bytes = Vec::new();
        push_word(&mut extension_bytes, 0x1c00);
        push_word(&mut extension_bytes, 0x0000);
        assert!(super::decode_extension_word(&mut module, &extension_bytes, 0x1c00).is_ok());
        extension_bytes.clear();
        push_word(&mut extension_bytes, 0x1843);
        push_word(&mut extension_bytes, 0x0000);
        assert!(super::decode_extension_word(&mut module, &extension_bytes, 0x1843).is_ok());

        let truncated_x_double_source = [0x40, 0x18, 0x95, 0x45];
        assert!(
            super::decode_extended_double(&mut module, &truncated_x_double_source, 0x1840, 0x4595)
                .unwrap()
                .is_none()
        );
        let truncated_x_double_dest = [0x40, 0x18, 0x85, 0x45];
        assert!(
            super::decode_extended_double(&mut module, &truncated_x_double_dest, 0x1840, 0x4585)
                .unwrap()
                .is_none()
        );
        let truncated_x_single = [0x40, 0x18, 0x15, 0x10];
        assert!(
            super::decode_extended_single(&mut module, &truncated_x_single, 0x1840, 0x1015)
                .unwrap()
                .is_none()
        );
        assert!(
            super::decode_extended_single(&mut module, &[0x40, 0x18, 0x05, 0x10], 0x0040, 0x1005)
                .is_ok()
        );
        assert!(
            super::decode_extended_single(&mut module, &[0x40, 0x18, 0x05, 0x11], 0x0040, 0x1105)
                .is_ok()
        );
        assert!(
            super::decode_extended_single(&mut module, &[0x40, 0x18, 0x85, 0x11], 0x0040, 0x1185)
                .is_ok()
        );
        assert!(
            super::decode_extended_single(&mut module, &[0x40, 0x18, 0x85, 0x12], 0x0040, 0x1285)
                .is_ok()
        );
        // Non-writable destination (R3 constant generator) in extended single falls back to raw.
        let (raw_nonwritable, raw_len) = some!(must!(
            backend().decode_instruction(&mut module, &[0x40, 0x18, 0x03, 0x10])
        ));
        assert_eq!(raw_len, 2);
        assert_eq!(must!(module.resolve(raw_nonwritable.mnemonic)), "insn");
        // Register-mode extended double with ZC=1 and repeat count 1 decodes with `rptz(#1)`.
        let rptz_bytes = [0x40, 0x19, 0x05, 0x54];
        let (rptz_insn, rptz_len) = some!(must!(
            backend().decode_instruction(&mut module, &rptz_bytes)
        ));
        assert_eq!(rptz_len, 4);
        assert_eq!(must!(module.resolve(rptz_insn.mnemonic)), "addx");
        assert_eq!(
            must!(backend().encode_instruction(&module, &rptz_insn)),
            rptz_bytes
        );

        assert!(
            super::decode_extended_emulated_alias(
                &mut module,
                0x6,
                super::DataSize::Word,
                &r8,
                &r8,
                &[0, 0],
            )
            .unwrap()
            .is_some()
        );
        assert!(
            super::decode_extended_emulated_alias(
                &mut module,
                0x4,
                super::DataSize::Word,
                &r8,
                &r8,
                &[0, 0],
            )
            .unwrap()
            .is_none()
        );

        assert_eq!(super::split_size_suffix("mov.w"), ("mov", false, true));
        assert_eq!(
            super::split_data_size_suffix("movx.w"),
            ("movx", super::DataSize::Word, true)
        );
        assert_eq!(
            super::normal_extension_size(0x0040, true).unwrap(),
            super::DataSize::Byte
        );
        assert_eq!(
            super::swpb_sxt_extension_size(0x0040, false).unwrap(),
            super::DataSize::Word
        );
        assert_eq!(super::repeat_mnemonic(true, false), "rptz");
        assert!(super::immediate_i128(&module, &Operand::VectorLane(0), "imm").is_err());
        assert!(super::operand_i128(&module, &Operand::VectorLane(0), "imm").is_err());
        assert!(super::operand_word(&module, &Operand::VectorLane(0), "word").is_err());
        assert_eq!(super::checked_shift(1, 128, true), None);
        let wide_reg = reg_value(&mut module, "r0", 256);
        assert!(super::register_index(&module, &wide_reg).is_err());
    }

    fn reg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(reg_value(module, name, index))
    }

    fn reg_value(module: &mut AsmModule, name: &str, index: u16) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        }
    }

    fn mem(
        module: &mut AsmModule,
        base: Option<(&str, u16)>,
        displacement: Option<i128>,
    ) -> Operand {
        Operand::Memory(memory(module, base, displacement))
    }

    fn memory(
        module: &mut AsmModule,
        base: Option<(&str, u16)>,
        displacement: Option<i128>,
    ) -> MemoryOperand {
        let mut memory = MemoryOperand::new();
        if let Some((name, index)) = base {
            memory.base = Some(Register {
                name: must!(module.intern(name)),
                class: None,
                index: Some(index),
            });
        }
        memory.displacement = displacement.map(Expr::Integer);
        memory
    }

    fn autoinc(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern("autoincrement")),
            fields: vec![reg(module, name, index)],
        }
    }

    fn target(module: &mut AsmModule, kind: &str, fields: Vec<Operand>) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(kind)),
            fields,
        }
    }

    fn push_word(bytes: &mut Vec<u8>, word: u16) {
        bytes.extend_from_slice(&word.to_le_bytes());
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    const fn expr(value: i128) -> Operand {
        Operand::Expression(Expr::Integer(value))
    }
}

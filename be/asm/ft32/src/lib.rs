#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const ALIASES: &[&str] = &["ft32", "ft32-unknown-elf"];
const RAW_FORMS: usize = 2;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (FTDI/Bridgetek FT32 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Fixed 32-bit little-endian FT32 ISA: primary ALU/shift/bit, compare, extended ALU/mul/div/stream/string, RAM/PM memory, constant load, direct/indirect control flow, stack/frame/system instructions, and raw preservation fallback",
    },
    TableProvenance {
        source: "Stratum first-party FT32 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Independent clean-room Rust encoder and decoder with cache-free round-trip verification",
    },
];

const OPERAND_KINDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "condition_code",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "alu",
    "compare",
    "extended",
    "memory",
    "control-flow",
    "stack",
    "raw",
];

/// Total number of declared FT32 instruction forms (structured forms plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x4000_4000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x40, 0x00, 0x40],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA000_0000,
        mnemonic: "return",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0xA0],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x7800_0000,
        mnemonic: "halt",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x78],
        big: None,
    },
];

/// Metadata for the structured FT32 backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Ft32,
    aliases: ALIASES,
    modes: &["ft32"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// FT32 structured encoder and decoder backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Ft32
    }

    /// Returns the total declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the FT32 backend metadata.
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
        if matches!(mnemonic, "insn32" | "insn" | ".insn" | ".word" | ".inst") {
            let word = expect_single_u32(&instruction.operands)?;
            return Ok(word.to_le_bytes().to_vec());
        }
        if matches!(mnemonic, "insn8" | ".byte") {
            let byte = expect_single_u8(&instruction.operands)?;
            return Ok(vec![byte]);
        }
        let (base, dw, has_suffix) = split_width(mnemonic);
        let def = find_def(base).ok_or(Error::Unsupported("ft32 instruction"))?;
        if has_suffix && !def.form.accepts_width() {
            return Err(Error::Unsupported("ft32 instruction"));
        }
        let word = encode_def(module, def, dw, &instruction.operands)?;
        Ok(word.to_le_bytes().to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        let Some([b0, b1, b2, b3]) = bytes.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            let byte = *bytes.first().ok_or(Error::Malformed("ft32 byte"))?;
            let mnemonic = module.intern("insn8")?;
            let mut instruction = Instruction::new(0, mnemonic);
            instruction.features.push(module.intern("raw")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(byte))));
            instruction.encoding = Some(InstructionEncoding {
                bytes: vec![byte],
                canonical: false,
            });
            return Ok(Some((instruction, 1)));
        };
        let raw = [b0, b1, b2, b3];
        let word = u32::from_le_bytes(raw);
        if let Some(instruction) = decode_word(module, word, raw)? {
            return Ok(Some((instruction, 4)));
        }
        let mnemonic = module.intern("insn32")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 4)))
    }
}

/// Returns the FT32 backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Alu3,
    Move,
    Cmp2,
    Ext3,
    Ext2,
    MemIdx,
    MemIdxSti,
    MemAbs,
    MemAbsSta,
    Lpm,
    Ldk,
    DirectUncond,
    DirectCond,
    DirectExt,
    IndirectUncond,
    IndirectCond,
    IndirectExt,
    Push,
    RegRd,
    Link,
    Fixed,
}

impl Form {
    const fn accepts_width(self) -> bool {
        matches!(
            self,
            Self::Alu3
                | Self::Move
                | Self::Cmp2
                | Self::Ext3
                | Self::Ext2
                | Self::MemIdx
                | Self::MemIdxSti
                | Self::MemAbs
                | Self::MemAbsSta
                | Self::Lpm
                | Self::Ldk
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
    base: u32,
}

const DEFS: &[Def] = &[
    // Primary ALU (op5 = 0x08)
    Def {
        mnemonic: "add",
        form: Form::Alu3,
        base: 0x4000_0000,
    },
    Def {
        mnemonic: "ror",
        form: Form::Alu3,
        base: 0x4000_0001,
    },
    Def {
        mnemonic: "sub",
        form: Form::Alu3,
        base: 0x4000_0002,
    },
    Def {
        mnemonic: "ldl",
        form: Form::Alu3,
        base: 0x4000_0003,
    },
    Def {
        mnemonic: "and",
        form: Form::Alu3,
        base: 0x4000_0004,
    },
    Def {
        mnemonic: "or",
        form: Form::Alu3,
        base: 0x4000_0005,
    },
    Def {
        mnemonic: "xor",
        form: Form::Alu3,
        base: 0x4000_0006,
    },
    Def {
        mnemonic: "xnor",
        form: Form::Alu3,
        base: 0x4000_0007,
    },
    Def {
        mnemonic: "ashl",
        form: Form::Alu3,
        base: 0x4000_0008,
    },
    Def {
        mnemonic: "lshr",
        form: Form::Alu3,
        base: 0x4000_0009,
    },
    Def {
        mnemonic: "ashr",
        form: Form::Alu3,
        base: 0x4000_000A,
    },
    Def {
        mnemonic: "bins",
        form: Form::Alu3,
        base: 0x4000_000B,
    },
    Def {
        mnemonic: "bexts",
        form: Form::Alu3,
        base: 0x4000_000C,
    },
    Def {
        mnemonic: "bextu",
        form: Form::Alu3,
        base: 0x4000_000D,
    },
    Def {
        mnemonic: "flip",
        form: Form::Alu3,
        base: 0x4000_000E,
    },
    Def {
        mnemonic: "move",
        form: Form::Move,
        base: 0x4000_4000,
    },
    Def {
        mnemonic: "nop",
        form: Form::Fixed,
        base: 0x4000_4000,
    },
    // Compare / flag-setting ALU (op5 = 0x0B, rd = 30)
    Def {
        mnemonic: "addcc",
        form: Form::Cmp2,
        base: 0x59E0_0000,
    },
    Def {
        mnemonic: "cmp",
        form: Form::Cmp2,
        base: 0x59E0_0002,
    },
    Def {
        mnemonic: "tst",
        form: Form::Cmp2,
        base: 0x59E0_0004,
    },
    Def {
        mnemonic: "btst",
        form: Form::Cmp2,
        base: 0x59E0_000C,
    },
    // Extended ALU / mul / div / stream / string (op5 = 0x1E)
    Def {
        mnemonic: "udiv",
        form: Form::Ext3,
        base: 0xF000_0000,
    },
    Def {
        mnemonic: "umod",
        form: Form::Ext3,
        base: 0xF000_0001,
    },
    Def {
        mnemonic: "div",
        form: Form::Ext3,
        base: 0xF000_0002,
    },
    Def {
        mnemonic: "mod",
        form: Form::Ext3,
        base: 0xF000_0003,
    },
    Def {
        mnemonic: "strcmp",
        form: Form::Ext3,
        base: 0xF000_0004,
    },
    Def {
        mnemonic: "memcpy",
        form: Form::Ext3,
        base: 0xF000_0005,
    },
    Def {
        mnemonic: "strlen",
        form: Form::Ext2,
        base: 0xF000_4006,
    },
    Def {
        mnemonic: "memset",
        form: Form::Ext3,
        base: 0xF000_0007,
    },
    Def {
        mnemonic: "mul",
        form: Form::Ext3,
        base: 0xF000_0008,
    },
    Def {
        mnemonic: "muluh",
        form: Form::Ext3,
        base: 0xF000_0009,
    },
    Def {
        mnemonic: "stpcpy",
        form: Form::Ext2,
        base: 0xF000_400A,
    },
    Def {
        mnemonic: "streamin",
        form: Form::Ext3,
        base: 0xF000_000C,
    },
    Def {
        mnemonic: "streamini",
        form: Form::Ext3,
        base: 0xF000_000D,
    },
    Def {
        mnemonic: "streamout",
        form: Form::Ext3,
        base: 0xF000_000E,
    },
    Def {
        mnemonic: "streamouti",
        form: Form::Ext3,
        base: 0xF000_000F,
    },
    // Indexed RAM / PM access
    Def {
        mnemonic: "ldi",
        form: Form::MemIdx,
        base: 0xA800_0000,
    },
    Def {
        mnemonic: "sti",
        form: Form::MemIdxSti,
        base: 0xB000_0000,
    },
    Def {
        mnemonic: "lpmi",
        form: Form::MemIdx,
        base: 0xC800_0000,
    },
    Def {
        mnemonic: "exi",
        form: Form::MemIdx,
        base: 0xE800_0000,
    },
    // Absolute RAM access
    Def {
        mnemonic: "exa",
        form: Form::MemAbs,
        base: 0x3800_0000,
    },
    Def {
        mnemonic: "sta",
        form: Form::MemAbsSta,
        base: 0xB800_0000,
    },
    Def {
        mnemonic: "lda",
        form: Form::MemAbs,
        base: 0xC000_0000,
    },
    // Absolute PM load & constant load
    Def {
        mnemonic: "lpm",
        form: Form::Lpm,
        base: 0x6800_0000,
    },
    Def {
        mnemonic: "ldk",
        form: Form::Ldk,
        base: 0x6000_0000,
    },
    // Direct control flow (op5 = 0x00)
    Def {
        mnemonic: "jmp",
        form: Form::DirectUncond,
        base: 0x0030_0000,
    },
    Def {
        mnemonic: "call",
        form: Form::DirectUncond,
        base: 0x0034_0000,
    },
    Def {
        mnemonic: "jmpc",
        form: Form::DirectCond,
        base: 0x0020_0000,
    },
    Def {
        mnemonic: "callc",
        form: Form::DirectCond,
        base: 0x0024_0000,
    },
    Def {
        mnemonic: "jmpx",
        form: Form::DirectExt,
        base: 0x0000_0000,
    },
    Def {
        mnemonic: "callx",
        form: Form::DirectExt,
        base: 0x0004_0000,
    },
    // Indirect control flow (op5 = 0x01)
    Def {
        mnemonic: "jmpi",
        form: Form::IndirectUncond,
        base: 0x0830_0000,
    },
    Def {
        mnemonic: "calli",
        form: Form::IndirectUncond,
        base: 0x0834_0000,
    },
    Def {
        mnemonic: "jmpic",
        form: Form::IndirectCond,
        base: 0x0820_0000,
    },
    Def {
        mnemonic: "jmpix",
        form: Form::IndirectExt,
        base: 0x0800_0000,
    },
    // Stack, frame, return, halt
    Def {
        mnemonic: "push",
        form: Form::Push,
        base: 0x8400_0000,
    },
    Def {
        mnemonic: "pop",
        form: Form::RegRd,
        base: 0x8C00_0000,
    },
    Def {
        mnemonic: "link",
        form: Form::Link,
        base: 0x9400_0000,
    },
    Def {
        mnemonic: "unlink",
        form: Form::RegRd,
        base: 0x9800_0000,
    },
    Def {
        mnemonic: "return",
        form: Form::Fixed,
        base: 0xA000_0000,
    },
    Def {
        mnemonic: "reti",
        form: Form::Fixed,
        base: 0xA400_0000,
    },
    Def {
        mnemonic: "halt",
        form: Form::Fixed,
        base: 0x7800_0000,
    },
];

const REG_NAMES: [&str; 32] = [
    "$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7", "$r8", "$r9", "$r10", "$r11", "$r12",
    "$r13", "$r14", "$r15", "$r16", "$r17", "$r18", "$r19", "$r20", "$r21", "$r22", "$r23", "$r24",
    "$r25", "$r26", "$r27", "$r28", "$r29", "$r30", "$r31",
];

fn find_def(name: &str) -> Option<&'static Def> {
    DEFS.iter().find(|def| def.mnemonic == name)
}

fn split_width(mnemonic: &str) -> (&str, u32, bool) {
    if let Some(base) = mnemonic.strip_suffix(".b") {
        (base, 0, true)
    } else if let Some(base) = mnemonic.strip_suffix(".s") {
        (base, 1, true)
    } else if let Some(base) = mnemonic.strip_suffix(".l") {
        (base, 2, true)
    } else {
        (mnemonic, 2, false)
    }
}

const fn width_suffix(dw: u32) -> &'static str {
    match dw {
        0 => ".b",
        1 => ".s",
        _ => ".l",
    }
}

fn parse_reg_name(name: &str) -> Option<u32> {
    match name {
        "$fp" => Some(29),
        "$cc" => Some(30),
        "$sp" => Some(31),
        _ => {
            let digits = name.strip_prefix("$r")?;
            let index: u32 = digits.parse().ok()?;
            (index < 32).then_some(index)
        }
    }
}

fn reg_operand(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected ft32 register"));
    };
    if let Some(index) = reg.index {
        let index = u32::from(index);
        if index < 32 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("ft32 register index"));
    }
    let name = module.resolve(reg.name)?;
    parse_reg_name(name).ok_or(Error::Malformed("unknown ft32 register"))
}

fn cond_reg_index(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let reg = reg_operand(module, operand)?;
    reg.checked_sub(28)
        .ok_or(Error::ValueOutOfRange("ft32 condition register"))
}

fn imm_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Malformed("expected ft32 immediate")),
    }
}

fn parse_cc_name(name: &str) -> Option<(u32, u32)> {
    match name {
        "nz" => Some((0, 0)),
        "z" => Some((0, 1)),
        "ae" | "nc" => Some((1, 0)),
        "b" | "c" => Some((1, 1)),
        "no" => Some((2, 0)),
        "o" => Some((2, 1)),
        "ns" => Some((3, 0)),
        "s" => Some((3, 1)),
        "lt" => Some((4, 0)),
        "gte" => Some((4, 1)),
        "lte" => Some((5, 0)),
        "gt" => Some((5, 1)),
        "be" => Some((6, 0)),
        "a" => Some((6, 1)),
        _ => None,
    }
}

const fn cc_name(cb: u32, pol: u32) -> Option<&'static str> {
    match (cb, pol) {
        (0, 0) => Some("nz"),
        (0, 1) => Some("z"),
        (1, 0) => Some("ae"),
        (1, 1) => Some("b"),
        (2, 0) => Some("no"),
        (2, 1) => Some("o"),
        (3, 0) => Some("ns"),
        (3, 1) => Some("s"),
        (4, 0) => Some("lt"),
        (4, 1) => Some("gte"),
        (5, 0) => Some("lte"),
        (5, 1) => Some("gt"),
        (6, 0) => Some("be"),
        (6, 1) => Some("a"),
        _ => None,
    }
}

fn cc_operand(module: &AsmModule, operand: &Operand) -> Result<(u32, u32)> {
    let symbol = match operand {
        Operand::ConditionCode(sym) | Operand::Opaque(sym) => *sym,
        _ => return Err(Error::Malformed("expected ft32 condition code")),
    };
    let name = module.resolve(symbol)?;
    parse_cc_name(name).ok_or(Error::Malformed("unknown ft32 condition code"))
}

fn encode_signed(value: i128, bits: u32) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if value < min || value > max {
        return Err(Error::ValueOutOfRange("ft32 signed immediate"));
    }
    let mask = (1_u32 << bits) - 1;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to fit in bits <= 20"
    )]
    Ok((value as u32) & mask)
}

fn encode_unsigned(value: i128, max: i128) -> Result<u32> {
    if value < 0 || value > max {
        return Err(Error::ValueOutOfRange("ft32 unsigned immediate"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to non-negative value <= u32::MAX"
    )]
    Ok(value as u32)
}

fn encode_imm_signed_or_unsigned(value: i128, bits: u32) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << bits) - 1;
    if value < min || value > max {
        return Err(Error::ValueOutOfRange("ft32 immediate"));
    }
    let mask = (1_u32 << bits) - 1;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to fit in bits <= 20"
    )]
    Ok((value as u32) & mask)
}

fn encode_pa18(value: i128) -> Result<u32> {
    if value < 0 || (value >> 2) > 0x3_FFFF {
        return Err(Error::ValueOutOfRange("ft32 program address"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to fit in 18-bit word address"
    )]
    Ok(((value >> 2) as u32) & 0x3_FFFF)
}

fn encode_r2_or_simm10(module: &AsmModule, operand: &Operand) -> Result<u32> {
    if let Operand::Register(_) = operand {
        let r2 = reg_operand(module, operand)?;
        return Ok(r2 << 4);
    }
    let imm = encode_signed(imm_operand(operand)?, 10)?;
    Ok((1 << 14) | (imm << 4))
}

fn expect_len(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() != expected {
        return Err(Error::Malformed("ft32 operand count"));
    }
    Ok(())
}

fn expect_single_u32(operands: &[Operand]) -> Result<u32> {
    expect_len(operands, 1)?;
    let first = operands.first().ok_or(Error::Malformed("operand count"))?;
    let value = imm_operand(first)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange("ft32 raw word"))
}

fn expect_single_u8(operands: &[Operand]) -> Result<u8> {
    expect_len(operands, 1)?;
    let first = operands.first().ok_or(Error::Malformed("operand count"))?;
    let value = imm_operand(first)?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange("ft32 raw byte"))
}

fn encode_def(module: &AsmModule, def: &Def, dw: u32, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            expect_len(operands, 0)?;
            Ok(def.base)
        }
        Form::Alu3 | Form::Ext3 => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let r1 = reg_operand(module, o1)?;
            let op2 = encode_r2_or_simm10(module, o2)?;
            Ok(def.base | (dw << 25) | (rd << 20) | (r1 << 15) | op2)
        }
        Form::Move | Form::Ext2 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let r1 = reg_operand(module, o1)?;
            Ok(def.base | (dw << 25) | (rd << 20) | (r1 << 15))
        }
        Form::Cmp2 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let r1 = reg_operand(module, o0)?;
            let op2 = encode_r2_or_simm10(module, o1)?;
            Ok(def.base | (dw << 25) | (r1 << 15) | op2)
        }
        Form::MemIdx | Form::MemIdxSti | Form::MemAbs | Form::MemAbsSta | Form::Lpm | Form::Ldk => {
            encode_mem_or_ldk(module, def, dw, operands)
        }
        Form::DirectUncond
        | Form::DirectCond
        | Form::DirectExt
        | Form::IndirectUncond
        | Form::IndirectCond
        | Form::IndirectExt => encode_cf(module, def, operands),
        Form::Push => {
            let [o0] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            Ok(def.base | (reg_operand(module, o0)? << 15))
        }
        Form::RegRd => {
            let [o0] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            Ok(def.base | (reg_operand(module, o0)? << 20))
        }
        Form::Link => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let imm16 = encode_imm_signed_or_unsigned(imm_operand(o1)?, 16)?;
            Ok(def.base | (rd << 20) | imm16)
        }
    }
}

fn encode_mem_or_ldk(module: &AsmModule, def: &Def, dw: u32, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::MemIdx => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let r1 = reg_operand(module, o1)?;
            let imm8 = encode_signed(imm_operand(o2)?, 8)?;
            Ok(def.base | (dw << 25) | (rd << 20) | (r1 << 15) | imm8)
        }
        Form::MemIdxSti => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rbase = reg_operand(module, o0)?;
            let imm8 = encode_signed(imm_operand(o1)?, 8)?;
            let rsrc = reg_operand(module, o2)?;
            Ok(def.base | (dw << 25) | (rbase << 20) | (rsrc << 15) | imm8)
        }
        Form::MemAbs => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let addr17 = encode_unsigned(imm_operand(o1)?, 0x1_FFFF)?;
            Ok(def.base | (dw << 25) | (rd << 20) | addr17)
        }
        Form::MemAbsSta => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let addr17 = encode_unsigned(imm_operand(o0)?, 0x1_FFFF)?;
            let rsrc = reg_operand(module, o1)?;
            Ok(def.base | (dw << 25) | (rsrc << 20) | addr17)
        }
        Form::Lpm => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let pa18 = encode_pa18(imm_operand(o1)?)?;
            Ok(def.base | (dw << 25) | (rd << 20) | pa18)
        }
        _ => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let imm20 = encode_imm_signed_or_unsigned(imm_operand(o1)?, 20)?;
            Ok(def.base | (dw << 25) | (rd << 20) | imm20)
        }
    }
}

fn encode_cf(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::DirectUncond => {
            let [o0] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            Ok(def.base | encode_pa18(imm_operand(o0)?)?)
        }
        Form::DirectCond => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let (cb, pol) = cc_operand(module, o0)?;
            let pa18 = encode_pa18(imm_operand(o1)?)?;
            Ok(def.base | (cb << 22) | (pol << 19) | pa18)
        }
        Form::DirectExt => {
            let [o0, o1, o2, o3] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let cb = encode_unsigned(imm_operand(o0)?, 31)?;
            let cr = cond_reg_index(module, o1)?;
            let pol = encode_unsigned(imm_operand(o2)?, 1)?;
            let pa18 = encode_pa18(imm_operand(o3)?)?;
            Ok(def.base | (cb << 22) | (cr << 20) | (pol << 19) | pa18)
        }
        Form::IndirectUncond => {
            let [o0] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            Ok(def.base | (reg_operand(module, o0)? << 4))
        }
        Form::IndirectCond => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let (cb, pol) = cc_operand(module, o0)?;
            let r2 = reg_operand(module, o1)?;
            Ok(def.base | (cb << 22) | (pol << 19) | (r2 << 4))
        }
        _ => {
            let [o0, o1, o2, o3] = operands else {
                return Err(Error::Malformed("ft32 operand count"));
            };
            let cb = encode_unsigned(imm_operand(o0)?, 31)?;
            let cr = cond_reg_index(module, o1)?;
            let pol = encode_unsigned(imm_operand(o2)?, 1)?;
            let r2 = reg_operand(module, o3)?;
            Ok(def.base | (cb << 22) | (cr << 20) | (pol << 19) | (r2 << 4))
        }
    }
}

fn make_reg(module: &mut AsmModule, index: u32) -> Result<Operand> {
    let idx = usize::try_from(index)
        .ok()
        .ok_or(Error::ValueOutOfRange("ft32 register"))?;
    let name = *REG_NAMES
        .get(idx)
        .ok_or(Error::ValueOutOfRange("ft32 register"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(
            u16::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("ft32 register"))?,
        ),
    }))
}

fn sign_extend(bits: u32, width: u32) -> i128 {
    let sign_bit = 1_u32 << (width - 1);
    if (bits & sign_bit) != 0 {
        i128::from(bits) - (1_i128 << width)
    } else {
        i128::from(bits)
    }
}

fn decode_op2(module: &mut AsmModule, word: u32) -> Result<Option<Operand>> {
    if ((word >> 14) & 1) == 0 {
        if ((word >> 9) & 0x1F) != 0 {
            return Ok(None);
        }
        return make_reg(module, (word >> 4) & 0x1F).map(Some);
    }
    let simm10 = sign_extend((word >> 4) & 0x3FF, 10);
    Ok(Some(Operand::Immediate(Expr::Integer(simm10))))
}

fn make_insn(
    module: &mut AsmModule,
    name: &str,
    opcode: u32,
    operands: Vec<Operand>,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mnemonic = module.intern(name)?;
    let mut instruction = Instruction::new(opcode, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word == 0x4000_4000 {
        return make_insn(module, "nop", word, Vec::new(), raw).map(Some);
    }
    if word == 0xA000_0000 {
        return make_insn(module, "return", word, Vec::new(), raw).map(Some);
    }
    if word == 0xA400_0000 {
        return make_insn(module, "reti", word, Vec::new(), raw).map(Some);
    }
    if word == 0x7800_0000 {
        return make_insn(module, "halt", word, Vec::new(), raw).map(Some);
    }

    let op5 = (word >> 27) & 0x1F;
    let dw = (word >> 25) & 0x3;
    let rd = (word >> 20) & 0x1F;
    let r1 = (word >> 15) & 0x1F;
    let subop = word & 0xF;

    match op5 {
        0x00 => decode_direct_cf(module, word, raw),
        0x01 => decode_indirect_cf(module, word, raw),
        0x08 => decode_alu3(module, word, dw, rd, r1, subop, raw),
        0x0B => decode_cmp2(module, word, dw, rd, r1, subop, raw),
        0x1E => decode_ext(module, word, dw, rd, r1, subop, raw),
        0x15 | 0x16 | 0x19 | 0x1D => decode_mem_idx(module, word, op5, dw, rd, r1, raw),
        0x07 | 0x17 | 0x18 => decode_mem_abs(module, word, op5, dw, rd, raw),
        0x0D => decode_lpm(module, word, dw, rd, raw),
        0x0C => decode_ldk(module, word, dw, rd, raw),
        0x10..=0x13 => decode_stack_frame(module, word, rd, r1, raw),
        _ => Ok(None),
    }
}

fn decode_direct_cf(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let cb = (word >> 22) & 0x1F;
    let cr = (word >> 20) & 0x3;
    let pol = (word >> 19) & 0x1;
    let is_call = ((word >> 18) & 0x1) != 0;
    let addr = i128::from(word & 0x3_FFFF) << 2;
    let target = Operand::Immediate(Expr::Integer(addr));
    if cb == 0 && cr == 3 && pol == 0 {
        let name = if is_call { "call" } else { "jmp" };
        return make_insn(module, name, word & 0xFFFC_0000, vec![target], raw).map(Some);
    }
    if cr == 2
        && let Some(cc) = cc_name(cb, pol)
    {
        let name = if is_call { "callc" } else { "jmpc" };
        let cc_op = Operand::ConditionCode(module.intern(cc)?);
        return make_insn(module, name, word & 0xFFFC_0000, vec![cc_op, target], raw).map(Some);
    }
    let name = if is_call { "callx" } else { "jmpx" };
    let ops = vec![
        Operand::Immediate(Expr::Integer(i128::from(cb))),
        make_reg(module, 28 + cr)?,
        Operand::Immediate(Expr::Integer(i128::from(pol))),
        target,
    ];
    make_insn(module, name, word & 0xF804_0000, ops, raw).map(Some)
}

fn decode_indirect_cf(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if (word & 0x0003_FE0F) != 0 {
        return Ok(None);
    }
    let cb = (word >> 22) & 0x1F;
    let cr = (word >> 20) & 0x3;
    let pol = (word >> 19) & 0x1;
    let is_call = ((word >> 18) & 0x1) != 0;
    let r2 = make_reg(module, (word >> 4) & 0x1F)?;
    if cb == 0 && cr == 3 && pol == 0 {
        let name = if is_call { "calli" } else { "jmpi" };
        return make_insn(module, name, word & 0xFFFF_FE0F, vec![r2], raw).map(Some);
    }
    if is_call {
        return Ok(None);
    }
    if cr == 2
        && let Some(cc) = cc_name(cb, pol)
    {
        let cc_op = Operand::ConditionCode(module.intern(cc)?);
        return make_insn(module, "jmpic", word & 0xFFFF_FE0F, vec![cc_op, r2], raw).map(Some);
    }
    let ops = vec![
        Operand::Immediate(Expr::Integer(i128::from(cb))),
        make_reg(module, 28 + cr)?,
        Operand::Immediate(Expr::Integer(i128::from(pol))),
        r2,
    ];
    make_insn(module, "jmpix", 0x0800_0000, ops, raw).map(Some)
}

fn decode_alu3(
    module: &mut AsmModule,
    word: u32,
    dw: u32,
    rd: u32,
    r1: u32,
    subop: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 {
        return Ok(None);
    }
    let base_name = match subop {
        0x0 => "add",
        0x1 => "ror",
        0x2 => "sub",
        0x3 => "ldl",
        0x4 => "and",
        0x5 => "or",
        0x6 => "xor",
        0x7 => "xnor",
        0x8 => "ashl",
        0x9 => "lshr",
        0xA => "ashr",
        0xB => "bins",
        0xC => "bexts",
        0xD => "bextu",
        0xE => "flip",
        _ => return Ok(None),
    };
    let Some(op2) = decode_op2(module, word)? else {
        return Ok(None);
    };
    let name = format!("{base_name}{}", width_suffix(dw));
    let ops = vec![make_reg(module, rd)?, make_reg(module, r1)?, op2];
    make_insn(module, &name, 0x4000_0000 | subop, ops, raw).map(Some)
}

fn decode_cmp2(
    module: &mut AsmModule,
    word: u32,
    dw: u32,
    rd: u32,
    r1: u32,
    subop: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 || rd != 30 {
        return Ok(None);
    }
    let base_name = match subop {
        0x0 => "addcc",
        0x2 => "cmp",
        0x4 => "tst",
        0xC => "btst",
        _ => return Ok(None),
    };
    let Some(op2) = decode_op2(module, word)? else {
        return Ok(None);
    };
    let name = format!("{base_name}{}", width_suffix(dw));
    let ops = vec![make_reg(module, r1)?, op2];
    make_insn(module, &name, 0x59E0_0000 | subop, ops, raw).map(Some)
}

fn decode_ext(
    module: &mut AsmModule,
    word: u32,
    dw: u32,
    rd: u32,
    r1: u32,
    subop: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 {
        return Ok(None);
    }
    if matches!(subop, 0x6 | 0xA) {
        if ((word >> 4) & 0x7FF) != 0x400 {
            return Ok(None);
        }
        let base_name = if subop == 0x6 { "strlen" } else { "stpcpy" };
        let name = format!("{base_name}{}", width_suffix(dw));
        let ops = vec![make_reg(module, rd)?, make_reg(module, r1)?];
        return make_insn(module, &name, 0xF000_4000 | subop, ops, raw).map(Some);
    }
    let base_name = match subop {
        0x0 => "udiv",
        0x1 => "umod",
        0x2 => "div",
        0x3 => "mod",
        0x4 => "strcmp",
        0x5 => "memcpy",
        0x7 => "memset",
        0x8 => "mul",
        0x9 => "muluh",
        0xC => "streamin",
        0xD => "streamini",
        0xE => "streamout",
        0xF => "streamouti",
        _ => return Ok(None),
    };
    let Some(op2) = decode_op2(module, word)? else {
        return Ok(None);
    };
    let name = format!("{base_name}{}", width_suffix(dw));
    let ops = vec![make_reg(module, rd)?, make_reg(module, r1)?, op2];
    make_insn(module, &name, 0xF000_0000 | subop, ops, raw).map(Some)
}

fn decode_mem_idx(
    module: &mut AsmModule,
    word: u32,
    op5: u32,
    dw: u32,
    reg_a: u32,
    reg_b: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 || ((word >> 8) & 0x7F) != 0 {
        return Ok(None);
    }
    let imm8 = Operand::Immediate(Expr::Integer(sign_extend(word & 0xFF, 8)));
    let (base_name, ops) = match op5 {
        0x15 => (
            "ldi",
            vec![make_reg(module, reg_a)?, make_reg(module, reg_b)?, imm8],
        ),
        0x16 => (
            "sti",
            vec![make_reg(module, reg_a)?, imm8, make_reg(module, reg_b)?],
        ),
        0x19 => (
            "lpmi",
            vec![make_reg(module, reg_a)?, make_reg(module, reg_b)?, imm8],
        ),
        _ => (
            "exi",
            vec![make_reg(module, reg_a)?, make_reg(module, reg_b)?, imm8],
        ),
    };
    let name = format!("{base_name}{}", width_suffix(dw));
    make_insn(module, &name, op5 << 27, ops, raw).map(Some)
}

fn decode_mem_abs(
    module: &mut AsmModule,
    word: u32,
    op5: u32,
    dw: u32,
    reg: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 || ((word >> 17) & 0x7) != 0 {
        return Ok(None);
    }
    let addr = Operand::Immediate(Expr::Integer(i128::from(word & 0x1_FFFF)));
    let (base_name, ops) = match op5 {
        0x07 => ("exa", vec![make_reg(module, reg)?, addr]),
        0x17 => ("sta", vec![addr, make_reg(module, reg)?]),
        _ => ("lda", vec![make_reg(module, reg)?, addr]),
    };
    let name = format!("{base_name}{}", width_suffix(dw));
    make_insn(module, &name, op5 << 27, ops, raw).map(Some)
}

fn decode_lpm(
    module: &mut AsmModule,
    word: u32,
    dw: u32,
    rd: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 || ((word >> 18) & 0x3) != 0 {
        return Ok(None);
    }
    let addr = Operand::Immediate(Expr::Integer(i128::from(word & 0x3_FFFF) << 2));
    let name = format!("lpm{}", width_suffix(dw));
    let ops = vec![make_reg(module, rd)?, addr];
    make_insn(module, &name, 0x6800_0000, ops, raw).map(Some)
}

fn decode_ldk(
    module: &mut AsmModule,
    word: u32,
    dw: u32,
    rd: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if dw > 2 {
        return Ok(None);
    }
    let imm20 = Operand::Immediate(Expr::Integer(i128::from(word & 0xF_FFFF)));
    let name = format!("ldk{}", width_suffix(dw));
    let ops = vec![make_reg(module, rd)?, imm20];
    make_insn(module, &name, 0x6000_0000, ops, raw).map(Some)
}

fn decode_stack_frame(
    module: &mut AsmModule,
    word: u32,
    rd: u32,
    r1: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if (word & 0xFFF0_7FFF) == 0x8400_0000 {
        let ops = vec![make_reg(module, r1)?];
        return make_insn(module, "push", 0x8400_0000, ops, raw).map(Some);
    }
    if (word & 0xFE0F_FFFF) == 0x8C00_0000 {
        let ops = vec![make_reg(module, rd)?];
        return make_insn(module, "pop", 0x8C00_0000, ops, raw).map(Some);
    }
    if (word & 0xFE0F_0000) == 0x9400_0000 {
        let imm16 = Operand::Immediate(Expr::Integer(i128::from(word & 0xFFFF)));
        let ops = vec![make_reg(module, rd)?, imm16];
        return make_insn(module, "link", 0x9400_0000, ops, raw).map(Some);
    }
    if (word & 0xFE0F_FFFF) == 0x9800_0000 {
        let ops = vec![make_reg(module, rd)?];
        return make_insn(module, "unlink", 0x9800_0000, ops, raw).map(Some);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_asm::AsmTarget;

    fn roundtrip_word(word: u32, expected_mnemonic: &str, canonical: bool) {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        let raw = word.to_le_bytes();
        let (mut insn, consumed) = b.decode_instruction(&mut module, &raw).unwrap().unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), expected_mnemonic);
        assert_eq!(insn.encoding.as_ref().unwrap().canonical, canonical);
        assert_eq!(b.encode_instruction(&module, &insn).unwrap(), raw);
        insn.encoding = None;
        assert_eq!(b.encode_instruction(&module, &insn).unwrap(), raw);
    }

    fn encode_manual(mnemonic: &str, operands: Vec<Operand>) -> Result<Vec<u8>> {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        let sym = module.intern(mnemonic)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        backend().encode_instruction(&module, &insn)
    }

    #[test]
    fn metadata_and_smoke_table_are_consistent() {
        let b = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Ft32);
        assert_eq!(Backend.family(), IsaFamily::Ft32);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);
        const { assert!(INSTRUCTION_FORMS > 1) };
        assert_eq!(INSTRUCTIONS.len(), 3);
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn roundtrips_all_structured_instruction_families() {
        // Fixed instructions
        roundtrip_word(0x4000_4000, "nop", true);
        roundtrip_word(0xA000_0000, "return", true);
        roundtrip_word(0xA400_0000, "reti", true);
        roundtrip_word(0x7800_0000, "halt", true);

        // Primary ALU (all 15 subops, reg & imm, .b/.s/.l)
        for (subop, name) in [
            (0x0, "add"),
            (0x1, "ror"),
            (0x2, "sub"),
            (0x3, "ldl"),
            (0x4, "and"),
            (0x5, "or"),
            (0x6, "xor"),
            (0x7, "xnor"),
            (0x8, "ashl"),
            (0x9, "lshr"),
            (0xA, "ashr"),
            (0xB, "bins"),
            (0xC, "bexts"),
            (0xD, "bextu"),
            (0xE, "flip"),
        ] {
            // reg form (.l)
            roundtrip_word(
                0x4400_0000 | (1 << 20) | (2 << 15) | (3 << 4) | subop,
                &format!("{name}.l"),
                true,
            );
            // negative simm10 form (.s)
            roundtrip_word(
                0x4200_4000 | (4 << 20) | (5 << 15) | (0x3FF << 4) | subop,
                &format!("{name}.s"),
                true,
            );
            // positive simm10 form (.b)
            roundtrip_word(
                0x4000_4000 | (6 << 20) | (7 << 15) | (0x1FF << 4) | subop,
                &format!("{name}.b"),
                true,
            );
        }

        // Compare ALU
        for (subop, name) in [(0x0, "addcc"), (0x2, "cmp"), (0x4, "tst"), (0xC, "btst")] {
            roundtrip_word(
                0x5DE0_0000 | (3 << 15) | (4 << 4) | subop,
                &format!("{name}.l"),
                true,
            );
            roundtrip_word(
                0x59E0_4000 | (3 << 15) | (0x200 << 4) | subop,
                &format!("{name}.b"),
                true,
            );
        }
    }

    #[test]
    fn roundtrips_extended_memory_and_control_flow_families() {
        // Extended ALU (3-op and 2-op)
        for (subop, name) in [
            (0x0, "udiv"),
            (0x1, "umod"),
            (0x2, "div"),
            (0x3, "mod"),
            (0x4, "strcmp"),
            (0x5, "memcpy"),
            (0x7, "memset"),
            (0x8, "mul"),
            (0x9, "muluh"),
            (0xC, "streamin"),
            (0xD, "streamini"),
            (0xE, "streamout"),
            (0xF, "streamouti"),
        ] {
            roundtrip_word(
                0xF400_0000 | (1 << 20) | (2 << 15) | (3 << 4) | subop,
                &format!("{name}.l"),
                true,
            );
            roundtrip_word(
                0xF200_4000 | (1 << 20) | (2 << 15) | (7 << 4) | subop,
                &format!("{name}.s"),
                true,
            );
        }
        roundtrip_word(0xF400_4006 | (2 << 20) | (3 << 15), "strlen.l", true);
        roundtrip_word(0xF000_400A | (4 << 20) | (5 << 15), "stpcpy.b", true);

        // Indexed memory
        roundtrip_word(0xAC00_0000 | (1 << 20) | (2 << 15) | 0x80, "ldi.l", true);
        roundtrip_word(0xB400_0000 | (2 << 20) | (3 << 15) | 0x7F, "sti.l", true);
        roundtrip_word(0xCA00_0000 | (4 << 20) | (5 << 15) | 0x04, "lpmi.s", true);
        roundtrip_word(0xE800_0000 | (6 << 20) | (7 << 15) | 0xFF, "exi.b", true);

        // Absolute memory
        roundtrip_word(0x3C00_0000 | (1 << 20) | 0x1_2345, "exa.l", true);
        roundtrip_word(0xBA00_0000 | (2 << 20) | 0x0_4321, "sta.s", true);
        roundtrip_word(0xC000_0000 | (3 << 20) | 0x1_FFFF, "lda.b", true);

        // LPM and LDK
        roundtrip_word(0x6C00_0000 | (4 << 20) | 0x1_2345, "lpm.l", true);
        roundtrip_word(0x6400_0000 | (5 << 20) | 0xF_FFFF, "ldk.l", true);

        // Direct control flow
        roundtrip_word(0x0030_0010, "jmp", true);
        roundtrip_word(0x0034_0020, "call", true);
        for cb in 0..=6 {
            for pol in 0..=1 {
                roundtrip_word(0x0020_0000 | (cb << 22) | (pol << 19) | 0x42, "jmpc", true);
                roundtrip_word(0x0024_0000 | (cb << 22) | (pol << 19) | 0x43, "callc", true);
                roundtrip_word(
                    0x0820_0000 | (cb << 22) | (pol << 19) | (9 << 4),
                    "jmpic",
                    true,
                );
            }
        }
        roundtrip_word((7 << 22) | (1 << 20) | (1 << 19) | 0x11, "jmpx", true);
        roundtrip_word((7 << 22) | (2 << 20) | 0x12, "jmpx", true);
        roundtrip_word(0x0004_0000 | (31 << 22) | 0x22, "callx", true);

        // Indirect control flow
        roundtrip_word(0x0830_0000 | (12 << 4), "jmpi", true);
        roundtrip_word(0x0834_0000 | (13 << 4), "calli", true);
        roundtrip_word(
            0x0800_0000 | (15 << 22) | (3 << 20) | (1 << 19) | (5 << 4),
            "jmpix",
            true,
        );

        // Stack / frame
        roundtrip_word(0x8400_0000 | (29 << 15), "push", true);
        roundtrip_word(0x8C00_0000 | (29 << 20), "pop", true);
        roundtrip_word(0x9400_0000 | (29 << 20) | 0x0040, "link", true);
        roundtrip_word(0x9800_0000 | (29 << 20), "unlink", true);
    }

    #[test]
    fn encodes_move_aliases_and_register_name_resolution() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        for (alias, idx) in [("$fp", 29_u32), ("$cc", 30), ("$sp", 31), ("$r0", 0)] {
            let mut insn = Instruction::new(0, module.intern("move").unwrap());
            insn.operands = vec![
                Operand::Register(Register {
                    name: module.intern(alias).unwrap(),
                    class: None,
                    index: None,
                }),
                Operand::Register(Register {
                    name: module.intern("$r1").unwrap(),
                    class: None,
                    index: Some(1),
                }),
            ];
            let expected = (0x4400_4000 | (idx << 20) | (1 << 15)).to_le_bytes();
            assert_eq!(
                backend().encode_instruction(&module, &insn).unwrap(),
                expected
            );
        }
        // Alias condition codes nc / c via Opaque
        for (cc, cb, pol) in [("nc", 1_u32, 0_u32), ("c", 1, 1)] {
            let mut insn = Instruction::new(0, module.intern("jmpc").unwrap());
            insn.operands = vec![
                Operand::Opaque(module.intern(cc).unwrap()),
                Operand::Expression(Expr::Integer(8)),
            ];
            let expected = (0x0020_0000 | (cb << 22) | (pol << 19) | 2).to_le_bytes();
            assert_eq!(
                backend().encode_instruction(&module, &insn).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn raw_preservation_handles_unallocated_words_and_trailing_bytes() {
        // Unallocated words across every group
        for word in [
            0x4600_0000, // dw = 3 on Alu3
            0x4400_000F, // subop = 0xF on Alu3
            0x4400_0200, // non-zero bits[13:9] on Alu3 reg
            0x5FE0_0000, // dw = 3 on Cmp2
            0x5DC0_0000, // rd != 30 on Cmp2
            0x5DE0_0001, // invalid subop on Cmp2
            0x5DE0_0200, // non-zero bits[13:9] on Cmp2
            0xF600_0000, // dw = 3 on Ext
            0xF400_0006, // strlen with I=0
            0xF400_000B, // invalid subop 0xB on Ext
            0xF400_0200, // non-zero bits[13:9] on Ext
            0xAE00_0000, // dw = 3 on MemIdx
            0xAC00_0100, // non-zero bits[14:8] on MemIdx
            0xC600_0000, // dw = 3 on MemAbs
            0xC402_0000, // non-zero bits[19:17] on MemAbs
            0x6E00_0000, // dw = 3 on Lpm
            0x6C04_0000, // non-zero bits[19:18] on Lpm
            0x6600_0000, // dw = 3 on Ldk
            0x0830_0001, // non-zero low bits on indirect cf
            0x0824_0000, // unsupported callic
            0x8000_0000, // unallocated stack/frame
            0xF800_0000, // unallocated op5=0x1F
        ] {
            roundtrip_word(word, "insn32", false);
        }

        // Trailing short bytes decode as insn8 and round-trip
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        for byte in [0x00_u8, 0x5A, 0xFF] {
            let (mut insn, consumed) = backend()
                .decode_instruction(&mut module, &[byte])
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 1);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
            assert!(!insn.encoding.as_ref().unwrap().canonical);
            insn.encoding = None;
            assert_eq!(
                backend().encode_instruction(&module, &insn).unwrap(),
                [byte]
            );
        }
    }

    #[test]
    fn rejects_invalid_mnemonics_operands_and_ranges() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        let r0 = make_reg(&mut module, 0).unwrap();
        let bad_reg_idx = Operand::Register(Register {
            name: module.intern("$r32").unwrap(),
            class: None,
            index: Some(32),
        });
        let bad_reg_name = Operand::Register(Register {
            name: module.intern("$r99").unwrap(),
            class: None,
            index: None,
        });
        let imm0 = Operand::Immediate(Expr::Integer(0));
        let bad_cc = Operand::ConditionCode(module.intern("bad").unwrap());

        assert!(encode_manual("unknown", vec![]).is_err());
        assert!(encode_manual("nop.b", vec![]).is_err());
        assert!(encode_manual("nop", vec![imm0.clone()]).is_err());
        assert!(encode_manual("add", vec![r0.clone()]).is_err());
        assert!(encode_manual("move", vec![r0.clone()]).is_err());
        assert!(encode_manual("cmp", vec![r0.clone()]).is_err());
        assert!(encode_manual("ldi", vec![r0.clone()]).is_err());
        assert!(encode_manual("sti", vec![r0.clone()]).is_err());
        assert!(encode_manual("lda", vec![r0.clone()]).is_err());
        assert!(encode_manual("sta", vec![r0.clone()]).is_err());
        assert!(encode_manual("lpm", vec![r0.clone()]).is_err());
        assert!(encode_manual("ldk", vec![r0.clone()]).is_err());
        assert!(encode_manual("jmp", vec![]).is_err());
        assert!(encode_manual("jmpc", vec![imm0.clone()]).is_err());
        assert!(encode_manual("jmpx", vec![imm0.clone()]).is_err());
        assert!(encode_manual("jmpi", vec![]).is_err());
        assert!(encode_manual("jmpic", vec![imm0.clone()]).is_err());
        assert!(encode_manual("jmpix", vec![imm0.clone()]).is_err());
        assert!(encode_manual("push", vec![]).is_err());
        assert!(encode_manual("pop", vec![]).is_err());
        assert!(encode_manual("link", vec![r0.clone()]).is_err());
        assert!(encode_manual("insn32", vec![]).is_err());
        assert!(encode_manual("insn32", vec![Operand::Immediate(Expr::Integer(-1))]).is_err());
        assert!(encode_manual("insn8", vec![Operand::Immediate(Expr::Integer(256))]).is_err());

        // Type & range errors
        let mut insn = Instruction::new(0, module.intern("push").unwrap());
        insn.operands = vec![bad_reg_idx];
        assert!(backend().encode_instruction(&module, &insn).is_err());
        insn.operands = vec![bad_reg_name];
        assert!(backend().encode_instruction(&module, &insn).is_err());
        insn.operands = vec![imm0.clone()];
        assert!(backend().encode_instruction(&module, &insn).is_err());

        let mut insn = Instruction::new(0, module.intern("jmpc").unwrap());
        insn.operands = vec![bad_cc, imm0.clone()];
        assert!(backend().encode_instruction(&module, &insn).is_err());
        insn.operands = vec![r0.clone(), imm0.clone()];
        assert!(backend().encode_instruction(&module, &insn).is_err());

        assert!(
            encode_manual(
                "add",
                vec![
                    r0.clone(),
                    r0.clone(),
                    Operand::Immediate(Expr::Integer(512))
                ]
            )
            .is_err()
        );
        assert!(
            encode_manual(
                "lda",
                vec![r0.clone(), Operand::Immediate(Expr::Integer(0x2_0000))]
            )
            .is_err()
        );
        assert!(
            encode_manual(
                "ldk",
                vec![r0.clone(), Operand::Immediate(Expr::Integer(-524_289))]
            )
            .is_err()
        );
        assert!(encode_manual("jmp", vec![Operand::Immediate(Expr::Integer(0x10_0000))]).is_err());
        assert!(encode_manual("jmp", vec![r0.clone()]).is_err());
        assert!(encode_manual("jmpx", vec![imm0.clone(), r0, imm0.clone(), imm0]).is_err());
    }

    #[test]
    fn roundtrips_extended_control_flow_and_rejects_range_bounds() {
        // Direct and indirect extended control flow when cb == 0, cr == 3, pol == 1
        // and indirect extended control flow when cr == 2 with non-named cb.
        roundtrip_word((3 << 20) | (1 << 19) | 0x10, "jmpx", true);
        roundtrip_word(
            0x0800_0000 | (3 << 20) | (1 << 19) | (5 << 4),
            "jmpix",
            true,
        );
        roundtrip_word(
            0x0800_0000 | (7 << 22) | (2 << 20) | (5 << 4),
            "jmpix",
            true,
        );

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ft32));
        let r0 = make_reg(&mut module, 0).unwrap();
        assert!(
            encode_manual(
                "add",
                vec![
                    r0.clone(),
                    r0.clone(),
                    Operand::Immediate(Expr::Integer(-513)),
                ]
            )
            .is_err()
        );
        assert!(
            encode_manual(
                "lda",
                vec![r0.clone(), Operand::Immediate(Expr::Integer(-1))]
            )
            .is_err()
        );
        assert!(
            encode_manual(
                "ldk",
                vec![r0, Operand::Immediate(Expr::Integer(0x10_0000))]
            )
            .is_err()
        );
        assert!(encode_manual("jmp", vec![Operand::Immediate(Expr::Integer(-4))]).is_err());
    }
}

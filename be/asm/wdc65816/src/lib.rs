#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};

const DOCUMENTED_FORMS: usize = 256;
const RAW_FORMS: usize = 1;

/// Total number of instruction forms exposed by the WDC 65C816 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_FORMS + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Western Design Center W65C816S Datasheet",
        license: "WDC-copyrighted public datasheet; neutral ISA facts only; no WDC software or prose included",
        baseline: "March 13, 2024; Tables 5-4 to 5-5 and Sections 3.5, 6.3, and 7.8",
    },
    TableProvenance {
        source: "Stratum first-party W65C816S backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Package-local completeness and provenance evidence is recorded in AUDIT.md",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
];

const FEATURES: &[&str] = &["base", "emulation", "native", "m16", "x16", "raw"];

/// Representative fixed forms for callers that inspect checked-in smoke entries directly.
///
/// Completeness is supplied by the 256-entry algorithmic codec, not this smoke table.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xea,
        mnemonic: "nop",
        operands: &[],
        little: &[0xea],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xa9,
        mnemonic: "lda",
        operands: &[OperandKind::Immediate],
        little: &[0xa9, 0x2a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x5c,
        mnemonic: "jml",
        operands: &[OperandKind::Expression],
        little: &[0x5c, 0x56, 0x34, 0x12],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for WDC 65C816.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Wdc65816,
    aliases: &[
        "wdc65816", "w65c816", "w65c816s", "65c816", "65816", "w65c802", "65c802", "65802",
    ],
    modes: &["emulation", "native"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized WDC 65C816 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Wdc65816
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

/// Constructs a new WDC 65C816 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Implied,
    Accumulator,
    Immediate8,
    ImmediateM,
    ImmediateX,
    Direct,
    DirectX,
    DirectY,
    Absolute,
    AbsoluteX,
    AbsoluteY,
    AbsoluteLong,
    AbsoluteLongX,
    DirectIndirect,
    DirectIndirectLong,
    DirectIndirectIndexed,
    DirectIndirectLongIndexed,
    IndexedIndirect,
    StackRelative,
    StackRelativeIndirectIndexed,
    Relative8,
    Relative16,
    AbsoluteIndirect,
    AbsoluteIndexedIndirect,
    AbsoluteIndirectLong,
    BlockMove,
    Address16,
}

impl Mode {
    const fn len(self) -> usize {
        match self {
            Self::Implied | Self::Accumulator => 1,
            Self::Immediate8
            | Self::ImmediateM
            | Self::ImmediateX
            | Self::Direct
            | Self::DirectX
            | Self::DirectY
            | Self::DirectIndirect
            | Self::DirectIndirectLong
            | Self::DirectIndirectIndexed
            | Self::DirectIndirectLongIndexed
            | Self::IndexedIndirect
            | Self::StackRelative
            | Self::StackRelativeIndirectIndexed
            | Self::Relative8 => 2,
            Self::Absolute
            | Self::AbsoluteX
            | Self::AbsoluteY
            | Self::Relative16
            | Self::AbsoluteIndirect
            | Self::AbsoluteIndexedIndirect
            | Self::AbsoluteIndirectLong
            | Self::BlockMove
            | Self::Address16 => 3,
            Self::AbsoluteLong | Self::AbsoluteLongX => 4,
        }
    }
}

const fn decoded_instruction_len(mode: Mode, width: ImmediateWidth) -> usize {
    if matches!(mode, Mode::ImmediateM | Mode::ImmediateX) && matches!(width, ImmediateWidth::Word)
    {
        3
    } else {
        mode.len()
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    mnemonic: &'static str,
    mode: Mode,
    opcode: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexRegister {
    X,
    Y,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuRegister {
    A,
    X,
    Y,
    S,
}

impl CpuRegister {
    const fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::X => "x",
            Self::Y => "y",
            Self::S => "s",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::A => 0,
            Self::X => 1,
            Self::Y => 2,
            Self::S => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmediateWidth {
    Byte,
    Word,
}

#[derive(Debug, Clone, Copy)]
enum AddressRequest {
    Implied,
    Accumulator,
    Immediate {
        value: i128,
        width: Option<ImmediateWidth>,
    },
    Direct(i128),
    Indexed {
        value: i128,
        index: IndexRegister,
    },
    Relative(i128),
    Exact {
        mode: Mode,
        value: Option<i128>,
    },
    BlockMove {
        source: i128,
        destination: i128,
    },
}

#[derive(Debug, Clone, Copy)]
struct Selected {
    def: OpDef,
    value: Option<i128>,
    second: Option<i128>,
    width: ImmediateWidth,
}

const fn op(mnemonic: &'static str, mode: Mode, opcode: u8) -> OpDef {
    OpDef {
        mnemonic,
        mode,
        opcode,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the 65816 has a dense 256-opcode one-byte table"
)]
#[rustfmt::skip]
const fn def_for_opcode(opcode: u8) -> OpDef {
    match opcode {
        0x00 => op("brk", Mode::Immediate8, 0x00),
        0x01 => op("ora", Mode::IndexedIndirect, 0x01),
        0x02 => op("cop", Mode::Immediate8, 0x02),
        0x03 => op("ora", Mode::StackRelative, 0x03),
        0x04 => op("tsb", Mode::Direct, 0x04),
        0x05 => op("ora", Mode::Direct, 0x05),
        0x06 => op("asl", Mode::Direct, 0x06),
        0x07 => op("ora", Mode::DirectIndirectLong, 0x07),
        0x08 => op("php", Mode::Implied, 0x08),
        0x09 => op("ora", Mode::ImmediateM, 0x09),
        0x0a => op("asl", Mode::Accumulator, 0x0a),
        0x0b => op("phd", Mode::Implied, 0x0b),
        0x0c => op("tsb", Mode::Absolute, 0x0c),
        0x0d => op("ora", Mode::Absolute, 0x0d),
        0x0e => op("asl", Mode::Absolute, 0x0e),
        0x0f => op("ora", Mode::AbsoluteLong, 0x0f),
        0x10 => op("bpl", Mode::Relative8, 0x10),
        0x11 => op("ora", Mode::DirectIndirectIndexed, 0x11),
        0x12 => op("ora", Mode::DirectIndirect, 0x12),
        0x13 => op("ora", Mode::StackRelativeIndirectIndexed, 0x13),
        0x14 => op("trb", Mode::Direct, 0x14),
        0x15 => op("ora", Mode::DirectX, 0x15),
        0x16 => op("asl", Mode::DirectX, 0x16),
        0x17 => op("ora", Mode::DirectIndirectLongIndexed, 0x17),
        0x18 => op("clc", Mode::Implied, 0x18),
        0x19 => op("ora", Mode::AbsoluteY, 0x19),
        0x1a => op("inc", Mode::Accumulator, 0x1a),
        0x1b => op("tcs", Mode::Implied, 0x1b),
        0x1c => op("trb", Mode::Absolute, 0x1c),
        0x1d => op("ora", Mode::AbsoluteX, 0x1d),
        0x1e => op("asl", Mode::AbsoluteX, 0x1e),
        0x1f => op("ora", Mode::AbsoluteLongX, 0x1f),
        0x20 => op("jsr", Mode::Absolute, 0x20),
        0x21 => op("and", Mode::IndexedIndirect, 0x21),
        0x22 => op("jsl", Mode::AbsoluteLong, 0x22),
        0x23 => op("and", Mode::StackRelative, 0x23),
        0x24 => op("bit", Mode::Direct, 0x24),
        0x25 => op("and", Mode::Direct, 0x25),
        0x26 => op("rol", Mode::Direct, 0x26),
        0x27 => op("and", Mode::DirectIndirectLong, 0x27),
        0x28 => op("plp", Mode::Implied, 0x28),
        0x29 => op("and", Mode::ImmediateM, 0x29),
        0x2a => op("rol", Mode::Accumulator, 0x2a),
        0x2b => op("pld", Mode::Implied, 0x2b),
        0x2c => op("bit", Mode::Absolute, 0x2c),
        0x2d => op("and", Mode::Absolute, 0x2d),
        0x2e => op("rol", Mode::Absolute, 0x2e),
        0x2f => op("and", Mode::AbsoluteLong, 0x2f),
        0x30 => op("bmi", Mode::Relative8, 0x30),
        0x31 => op("and", Mode::DirectIndirectIndexed, 0x31),
        0x32 => op("and", Mode::DirectIndirect, 0x32),
        0x33 => op("and", Mode::StackRelativeIndirectIndexed, 0x33),
        0x34 => op("bit", Mode::DirectX, 0x34),
        0x35 => op("and", Mode::DirectX, 0x35),
        0x36 => op("rol", Mode::DirectX, 0x36),
        0x37 => op("and", Mode::DirectIndirectLongIndexed, 0x37),
        0x38 => op("sec", Mode::Implied, 0x38),
        0x39 => op("and", Mode::AbsoluteY, 0x39),
        0x3a => op("dec", Mode::Accumulator, 0x3a),
        0x3b => op("tsc", Mode::Implied, 0x3b),
        0x3c => op("bit", Mode::AbsoluteX, 0x3c),
        0x3d => op("and", Mode::AbsoluteX, 0x3d),
        0x3e => op("rol", Mode::AbsoluteX, 0x3e),
        0x3f => op("and", Mode::AbsoluteLongX, 0x3f),
        0x40 => op("rti", Mode::Implied, 0x40),
        0x41 => op("eor", Mode::IndexedIndirect, 0x41),
        0x42 => op("wdm", Mode::Immediate8, 0x42),
        0x43 => op("eor", Mode::StackRelative, 0x43),
        0x44 => op("mvp", Mode::BlockMove, 0x44),
        0x45 => op("eor", Mode::Direct, 0x45),
        0x46 => op("lsr", Mode::Direct, 0x46),
        0x47 => op("eor", Mode::DirectIndirectLong, 0x47),
        0x48 => op("pha", Mode::Implied, 0x48),
        0x49 => op("eor", Mode::ImmediateM, 0x49),
        0x4a => op("lsr", Mode::Accumulator, 0x4a),
        0x4b => op("phk", Mode::Implied, 0x4b),
        0x4c => op("jmp", Mode::Absolute, 0x4c),
        0x4d => op("eor", Mode::Absolute, 0x4d),
        0x4e => op("lsr", Mode::Absolute, 0x4e),
        0x4f => op("eor", Mode::AbsoluteLong, 0x4f),
        0x50 => op("bvc", Mode::Relative8, 0x50),
        0x51 => op("eor", Mode::DirectIndirectIndexed, 0x51),
        0x52 => op("eor", Mode::DirectIndirect, 0x52),
        0x53 => op("eor", Mode::StackRelativeIndirectIndexed, 0x53),
        0x54 => op("mvn", Mode::BlockMove, 0x54),
        0x55 => op("eor", Mode::DirectX, 0x55),
        0x56 => op("lsr", Mode::DirectX, 0x56),
        0x57 => op("eor", Mode::DirectIndirectLongIndexed, 0x57),
        0x58 => op("cli", Mode::Implied, 0x58),
        0x59 => op("eor", Mode::AbsoluteY, 0x59),
        0x5a => op("phy", Mode::Implied, 0x5a),
        0x5b => op("tcd", Mode::Implied, 0x5b),
        0x5c => op("jml", Mode::AbsoluteLong, 0x5c),
        0x5d => op("eor", Mode::AbsoluteX, 0x5d),
        0x5e => op("lsr", Mode::AbsoluteX, 0x5e),
        0x5f => op("eor", Mode::AbsoluteLongX, 0x5f),
        0x60 => op("rts", Mode::Implied, 0x60),
        0x61 => op("adc", Mode::IndexedIndirect, 0x61),
        0x62 => op("per", Mode::Relative16, 0x62),
        0x63 => op("adc", Mode::StackRelative, 0x63),
        0x64 => op("stz", Mode::Direct, 0x64),
        0x65 => op("adc", Mode::Direct, 0x65),
        0x66 => op("ror", Mode::Direct, 0x66),
        0x67 => op("adc", Mode::DirectIndirectLong, 0x67),
        0x68 => op("pla", Mode::Implied, 0x68),
        0x69 => op("adc", Mode::ImmediateM, 0x69),
        0x6a => op("ror", Mode::Accumulator, 0x6a),
        0x6b => op("rtl", Mode::Implied, 0x6b),
        0x6c => op("jmp", Mode::AbsoluteIndirect, 0x6c),
        0x6d => op("adc", Mode::Absolute, 0x6d),
        0x6e => op("ror", Mode::Absolute, 0x6e),
        0x6f => op("adc", Mode::AbsoluteLong, 0x6f),
        0x70 => op("bvs", Mode::Relative8, 0x70),
        0x71 => op("adc", Mode::DirectIndirectIndexed, 0x71),
        0x72 => op("adc", Mode::DirectIndirect, 0x72),
        0x73 => op("adc", Mode::StackRelativeIndirectIndexed, 0x73),
        0x74 => op("stz", Mode::DirectX, 0x74),
        0x75 => op("adc", Mode::DirectX, 0x75),
        0x76 => op("ror", Mode::DirectX, 0x76),
        0x77 => op("adc", Mode::DirectIndirectLongIndexed, 0x77),
        0x78 => op("sei", Mode::Implied, 0x78),
        0x79 => op("adc", Mode::AbsoluteY, 0x79),
        0x7a => op("ply", Mode::Implied, 0x7a),
        0x7b => op("tdc", Mode::Implied, 0x7b),
        0x7c => op("jmp", Mode::AbsoluteIndexedIndirect, 0x7c),
        0x7d => op("adc", Mode::AbsoluteX, 0x7d),
        0x7e => op("ror", Mode::AbsoluteX, 0x7e),
        0x7f => op("adc", Mode::AbsoluteLongX, 0x7f),
        0x80 => op("bra", Mode::Relative8, 0x80),
        0x81 => op("sta", Mode::IndexedIndirect, 0x81),
        0x82 => op("brl", Mode::Relative16, 0x82),
        0x83 => op("sta", Mode::StackRelative, 0x83),
        0x84 => op("sty", Mode::Direct, 0x84),
        0x85 => op("sta", Mode::Direct, 0x85),
        0x86 => op("stx", Mode::Direct, 0x86),
        0x87 => op("sta", Mode::DirectIndirectLong, 0x87),
        0x88 => op("dey", Mode::Implied, 0x88),
        0x89 => op("bit", Mode::ImmediateM, 0x89),
        0x8a => op("txa", Mode::Implied, 0x8a),
        0x8b => op("phb", Mode::Implied, 0x8b),
        0x8c => op("sty", Mode::Absolute, 0x8c),
        0x8d => op("sta", Mode::Absolute, 0x8d),
        0x8e => op("stx", Mode::Absolute, 0x8e),
        0x8f => op("sta", Mode::AbsoluteLong, 0x8f),
        0x90 => op("bcc", Mode::Relative8, 0x90),
        0x91 => op("sta", Mode::DirectIndirectIndexed, 0x91),
        0x92 => op("sta", Mode::DirectIndirect, 0x92),
        0x93 => op("sta", Mode::StackRelativeIndirectIndexed, 0x93),
        0x94 => op("sty", Mode::DirectX, 0x94),
        0x95 => op("sta", Mode::DirectX, 0x95),
        0x96 => op("stx", Mode::DirectY, 0x96),
        0x97 => op("sta", Mode::DirectIndirectLongIndexed, 0x97),
        0x98 => op("tya", Mode::Implied, 0x98),
        0x99 => op("sta", Mode::AbsoluteY, 0x99),
        0x9a => op("txs", Mode::Implied, 0x9a),
        0x9b => op("txy", Mode::Implied, 0x9b),
        0x9c => op("stz", Mode::Absolute, 0x9c),
        0x9d => op("sta", Mode::AbsoluteX, 0x9d),
        0x9e => op("stz", Mode::AbsoluteX, 0x9e),
        0x9f => op("sta", Mode::AbsoluteLongX, 0x9f),
        0xa0 => op("ldy", Mode::ImmediateX, 0xa0),
        0xa1 => op("lda", Mode::IndexedIndirect, 0xa1),
        0xa2 => op("ldx", Mode::ImmediateX, 0xa2),
        0xa3 => op("lda", Mode::StackRelative, 0xa3),
        0xa4 => op("ldy", Mode::Direct, 0xa4),
        0xa5 => op("lda", Mode::Direct, 0xa5),
        0xa6 => op("ldx", Mode::Direct, 0xa6),
        0xa7 => op("lda", Mode::DirectIndirectLong, 0xa7),
        0xa8 => op("tay", Mode::Implied, 0xa8),
        0xa9 => op("lda", Mode::ImmediateM, 0xa9),
        0xaa => op("tax", Mode::Implied, 0xaa),
        0xab => op("plb", Mode::Implied, 0xab),
        0xac => op("ldy", Mode::Absolute, 0xac),
        0xad => op("lda", Mode::Absolute, 0xad),
        0xae => op("ldx", Mode::Absolute, 0xae),
        0xaf => op("lda", Mode::AbsoluteLong, 0xaf),
        0xb0 => op("bcs", Mode::Relative8, 0xb0),
        0xb1 => op("lda", Mode::DirectIndirectIndexed, 0xb1),
        0xb2 => op("lda", Mode::DirectIndirect, 0xb2),
        0xb3 => op("lda", Mode::StackRelativeIndirectIndexed, 0xb3),
        0xb4 => op("ldy", Mode::DirectX, 0xb4),
        0xb5 => op("lda", Mode::DirectX, 0xb5),
        0xb6 => op("ldx", Mode::DirectY, 0xb6),
        0xb7 => op("lda", Mode::DirectIndirectLongIndexed, 0xb7),
        0xb8 => op("clv", Mode::Implied, 0xb8),
        0xb9 => op("lda", Mode::AbsoluteY, 0xb9),
        0xba => op("tsx", Mode::Implied, 0xba),
        0xbb => op("tyx", Mode::Implied, 0xbb),
        0xbc => op("ldy", Mode::AbsoluteX, 0xbc),
        0xbd => op("lda", Mode::AbsoluteX, 0xbd),
        0xbe => op("ldx", Mode::AbsoluteY, 0xbe),
        0xbf => op("lda", Mode::AbsoluteLongX, 0xbf),
        0xc0 => op("cpy", Mode::ImmediateX, 0xc0),
        0xc1 => op("cmp", Mode::IndexedIndirect, 0xc1),
        0xc2 => op("rep", Mode::Immediate8, 0xc2),
        0xc3 => op("cmp", Mode::StackRelative, 0xc3),
        0xc4 => op("cpy", Mode::Direct, 0xc4),
        0xc5 => op("cmp", Mode::Direct, 0xc5),
        0xc6 => op("dec", Mode::Direct, 0xc6),
        0xc7 => op("cmp", Mode::DirectIndirectLong, 0xc7),
        0xc8 => op("iny", Mode::Implied, 0xc8),
        0xc9 => op("cmp", Mode::ImmediateM, 0xc9),
        0xca => op("dex", Mode::Implied, 0xca),
        0xcb => op("wai", Mode::Implied, 0xcb),
        0xcc => op("cpy", Mode::Absolute, 0xcc),
        0xcd => op("cmp", Mode::Absolute, 0xcd),
        0xce => op("dec", Mode::Absolute, 0xce),
        0xcf => op("cmp", Mode::AbsoluteLong, 0xcf),
        0xd0 => op("bne", Mode::Relative8, 0xd0),
        0xd1 => op("cmp", Mode::DirectIndirectIndexed, 0xd1),
        0xd2 => op("cmp", Mode::DirectIndirect, 0xd2),
        0xd3 => op("cmp", Mode::StackRelativeIndirectIndexed, 0xd3),
        0xd4 => op("pei", Mode::DirectIndirect, 0xd4),
        0xd5 => op("cmp", Mode::DirectX, 0xd5),
        0xd6 => op("dec", Mode::DirectX, 0xd6),
        0xd7 => op("cmp", Mode::DirectIndirectLongIndexed, 0xd7),
        0xd8 => op("cld", Mode::Implied, 0xd8),
        0xd9 => op("cmp", Mode::AbsoluteY, 0xd9),
        0xda => op("phx", Mode::Implied, 0xda),
        0xdb => op("stp", Mode::Implied, 0xdb),
        0xdc => op("jml", Mode::AbsoluteIndirectLong, 0xdc),
        0xdd => op("cmp", Mode::AbsoluteX, 0xdd),
        0xde => op("dec", Mode::AbsoluteX, 0xde),
        0xdf => op("cmp", Mode::AbsoluteLongX, 0xdf),
        0xe0 => op("cpx", Mode::ImmediateX, 0xe0),
        0xe1 => op("sbc", Mode::IndexedIndirect, 0xe1),
        0xe2 => op("sep", Mode::Immediate8, 0xe2),
        0xe3 => op("sbc", Mode::StackRelative, 0xe3),
        0xe4 => op("cpx", Mode::Direct, 0xe4),
        0xe5 => op("sbc", Mode::Direct, 0xe5),
        0xe6 => op("inc", Mode::Direct, 0xe6),
        0xe7 => op("sbc", Mode::DirectIndirectLong, 0xe7),
        0xe8 => op("inx", Mode::Implied, 0xe8),
        0xe9 => op("sbc", Mode::ImmediateM, 0xe9),
        0xea => op("nop", Mode::Implied, 0xea),
        0xeb => op("xba", Mode::Implied, 0xeb),
        0xec => op("cpx", Mode::Absolute, 0xec),
        0xed => op("sbc", Mode::Absolute, 0xed),
        0xee => op("inc", Mode::Absolute, 0xee),
        0xef => op("sbc", Mode::AbsoluteLong, 0xef),
        0xf0 => op("beq", Mode::Relative8, 0xf0),
        0xf1 => op("sbc", Mode::DirectIndirectIndexed, 0xf1),
        0xf2 => op("sbc", Mode::DirectIndirect, 0xf2),
        0xf3 => op("sbc", Mode::StackRelativeIndirectIndexed, 0xf3),
        0xf4 => op("pea", Mode::Address16, 0xf4),
        0xf5 => op("sbc", Mode::DirectX, 0xf5),
        0xf6 => op("inc", Mode::DirectX, 0xf6),
        0xf7 => op("sbc", Mode::DirectIndirectLongIndexed, 0xf7),
        0xf8 => op("sed", Mode::Implied, 0xf8),
        0xf9 => op("sbc", Mode::AbsoluteY, 0xf9),
        0xfa => op("plx", Mode::Implied, 0xfa),
        0xfb => op("xce", Mode::Implied, 0xfb),
        0xfc => op("jsr", Mode::AbsoluteIndexedIndirect, 0xfc),
        0xfd => op("sbc", Mode::AbsoluteX, 0xfd),
        0xfe => op("inc", Mode::AbsoluteX, 0xfe),
        0xff => op("sbc", Mode::AbsoluteLongX, 0xff),
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if let Some(raw) = encode_raw(mnemonic, operands)? {
        return Ok(raw);
    }
    let accumulator_alias = is_accumulator_alias(mnemonic);
    let mnemonic = canonical_alias(mnemonic);
    let mut request = request_for_operands(module, mnemonic, operands)?;
    if accumulator_alias && matches!(request, AddressRequest::Implied) {
        request = AddressRequest::Accumulator;
    }
    let selected = select_def(module, mnemonic, request)?;
    encode_selected(selected)
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    let def = def_for_opcode(opcode);
    let width = decoded_immediate_width(module, def.mode)?;
    let needed = decoded_instruction_len(def.mode, width);
    if bytes.len() < needed {
        return Ok(None);
    }
    let operand_bytes = bytes.get(1..needed).unwrap_or_default();
    let operands = decoded_operands(module, def, operand_bytes, width)?;
    let mnemonic = module.intern(def.mnemonic)?;
    let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
    instruction.operands = operands;
    match (def.mode, width) {
        (Mode::ImmediateM, ImmediateWidth::Word) => {
            instruction.features.push(module.intern("m16")?);
        }
        (Mode::ImmediateX, ImmediateWidth::Word) => {
            instruction.features.push(module.intern("x16")?);
        }
        _ => {}
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes.get(..needed).unwrap_or(bytes).to_vec(),
        canonical: true,
    });
    Ok(Some((instruction, needed)))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if !is_raw_mnemonic(mnemonic) {
        return Ok(None);
    }
    if operands.is_empty() {
        return Err(Error::Unsupported("raw byte operands"));
    }
    let mut bytes = Vec::with_capacity(operands.len());
    for operand in operands {
        let value = raw_operand_value(operand)?;
        bytes.push(byte_value(value, "raw byte")?);
    }
    Ok(Some(bytes))
}

fn raw_operand_value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr),
        _ => Err(Error::Unsupported("wdc65816 raw byte operand")),
    }
}

fn request_for_operands(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<AddressRequest> {
    match operands {
        [] => Ok(AddressRequest::Implied),
        [Operand::Register(register)] => match register_kind(module, register)? {
            Some(CpuRegister::A) => Ok(AddressRequest::Accumulator),
            _ => Err(Error::Unsupported("wdc65816 register operand")),
        },
        [Operand::Immediate(expr)] => {
            let value = expr_value(expr)?;
            if !has_immediate_mode(mnemonic) && has_relative_mode(mnemonic) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Immediate { value, width: None })
            }
        }
        [Operand::Expression(expr)] => {
            let value = expr_value(expr)?;
            if has_relative_mode(mnemonic) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Direct(value))
            }
        }
        [Operand::Memory(memory)] => memory_request(module, memory),
        [Operand::TargetSpecific { kind, fields }] => {
            target_specific_request(module.resolve(*kind)?, fields)
        }
        [first, second] => Ok(AddressRequest::BlockMove {
            source: operand_value(first)?,
            destination: operand_value(second)?,
        }),
        _ => Err(Error::Unsupported("wdc65816 operand form")),
    }
}

fn memory_request(module: &AsmModule, memory: &MemoryOperand) -> Result<AddressRequest> {
    if memory.base.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("wdc65816 memory operand"));
    }
    let value = memory.displacement.as_ref().map_or(Ok(0), expr_value)?;
    match memory.index {
        None => Ok(AddressRequest::Direct(value)),
        Some(register) => match register_kind(module, &register)? {
            Some(CpuRegister::X) => Ok(AddressRequest::Indexed {
                value,
                index: IndexRegister::X,
            }),
            Some(CpuRegister::Y) => Ok(AddressRequest::Indexed {
                value,
                index: IndexRegister::Y,
            }),
            _ => Err(Error::Unsupported("wdc65816 memory index")),
        },
    }
}

fn target_specific_request(kind: &str, fields: &[Operand]) -> Result<AddressRequest> {
    let value = first_field_value(fields)?;
    let request = match kind {
        "imm16" | "immediate16" => AddressRequest::Immediate {
            value,
            width: Some(ImmediateWidth::Word),
        },
        "direct" | "dp" => AddressRequest::Exact {
            mode: Mode::Direct,
            value: Some(value),
        },
        "direct_x" | "dp_x" => AddressRequest::Exact {
            mode: Mode::DirectX,
            value: Some(value),
        },
        "direct_y" | "dp_y" => AddressRequest::Exact {
            mode: Mode::DirectY,
            value: Some(value),
        },
        "absolute" | "abs" => AddressRequest::Exact {
            mode: Mode::Absolute,
            value: Some(value),
        },
        "absolute_x" | "abs_x" => AddressRequest::Exact {
            mode: Mode::AbsoluteX,
            value: Some(value),
        },
        "absolute_y" | "abs_y" => AddressRequest::Exact {
            mode: Mode::AbsoluteY,
            value: Some(value),
        },
        "absolute_long" | "long" => AddressRequest::Exact {
            mode: Mode::AbsoluteLong,
            value: Some(value),
        },
        "absolute_long_x" | "long_x" => AddressRequest::Exact {
            mode: Mode::AbsoluteLongX,
            value: Some(value),
        },
        "direct_indirect" => AddressRequest::Exact {
            mode: Mode::DirectIndirect,
            value: Some(value),
        },
        "direct_indirect_long" => AddressRequest::Exact {
            mode: Mode::DirectIndirectLong,
            value: Some(value),
        },
        "direct_indirect_indexed" => AddressRequest::Exact {
            mode: Mode::DirectIndirectIndexed,
            value: Some(value),
        },
        "direct_indirect_long_indexed" => AddressRequest::Exact {
            mode: Mode::DirectIndirectLongIndexed,
            value: Some(value),
        },
        "indexed_indirect" => AddressRequest::Exact {
            mode: Mode::IndexedIndirect,
            value: Some(value),
        },
        "stack_relative" => AddressRequest::Exact {
            mode: Mode::StackRelative,
            value: Some(value),
        },
        "stack_relative_indirect_indexed" => AddressRequest::Exact {
            mode: Mode::StackRelativeIndirectIndexed,
            value: Some(value),
        },
        "relative8" => AddressRequest::Exact {
            mode: Mode::Relative8,
            value: Some(value),
        },
        "relative16" => AddressRequest::Exact {
            mode: Mode::Relative16,
            value: Some(value),
        },
        "absolute_indirect" => AddressRequest::Exact {
            mode: Mode::AbsoluteIndirect,
            value: Some(value),
        },
        "absolute_indexed_indirect" => AddressRequest::Exact {
            mode: Mode::AbsoluteIndexedIndirect,
            value: Some(value),
        },
        "absolute_indirect_long" => AddressRequest::Exact {
            mode: Mode::AbsoluteIndirectLong,
            value: Some(value),
        },
        "address16" => AddressRequest::Exact {
            mode: Mode::Address16,
            value: Some(value),
        },
        "block_move" => block_move_request(fields)?,
        _ => return Err(Error::Unsupported("wdc65816 target-specific operand")),
    };
    Ok(request)
}

fn block_move_request(fields: &[Operand]) -> Result<AddressRequest> {
    match fields {
        [source, destination] => Ok(AddressRequest::BlockMove {
            source: operand_value(source)?,
            destination: operand_value(destination)?,
        }),
        _ => Err(Error::Unsupported("wdc65816 block move operand")),
    }
}

fn first_field_value(fields: &[Operand]) -> Result<i128> {
    match fields {
        [field, ..] => operand_value(field),
        [] => Err(Error::Unsupported("wdc65816 target-specific operand")),
    }
}

fn operand_value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr),
        _ => Err(Error::Unsupported("wdc65816 numeric operand")),
    }
}

fn expr_value(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("wdc65816 relocatable expression")),
    }
}

fn target_mode_is(module: &AsmModule, expected: &str) -> Result<bool> {
    let Some(mode) = module.target().mode else {
        return Ok(false);
    };
    Ok(module.resolve(mode)?.eq_ignore_ascii_case(expected))
}

fn target_has_feature(module: &AsmModule, expected: &str) -> Result<bool> {
    for feature in &module.target().features {
        if module.resolve(*feature)?.eq_ignore_ascii_case(expected) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn decoded_immediate_width(module: &AsmModule, mode: Mode) -> Result<ImmediateWidth> {
    let feature = match mode {
        Mode::ImmediateM => "m16",
        Mode::ImmediateX => "x16",
        _ => return Ok(ImmediateWidth::Byte),
    };
    if !target_has_feature(module, feature)? {
        return Ok(ImmediateWidth::Byte);
    }
    if target_mode_is(module, "emulation")? {
        return Err(Error::Unsupported(
            "wdc65816 16-bit immediate state in emulation mode",
        ));
    }
    Ok(ImmediateWidth::Word)
}

fn select_def(module: &AsmModule, mnemonic: &str, request: AddressRequest) -> Result<Selected> {
    match request {
        AddressRequest::Implied => selected_exact(mnemonic, Mode::Implied, None),
        AddressRequest::Accumulator => selected_exact(mnemonic, Mode::Accumulator, None),
        AddressRequest::Immediate { value, width } => {
            selected_immediate(module, mnemonic, value, width)
        }
        AddressRequest::Direct(value) => selected_direct(mnemonic, value),
        AddressRequest::Indexed { value, index } => selected_indexed(mnemonic, value, index),
        AddressRequest::Relative(value) => selected_relative(mnemonic, value),
        AddressRequest::Exact { mode, value } => selected_exact(mnemonic, mode, value),
        AddressRequest::BlockMove {
            source,
            destination,
        } => selected_block_move(mnemonic, source, destination),
    }
}

fn selected_immediate(
    module: &AsmModule,
    mnemonic: &str,
    value: i128,
    requested_width: Option<ImmediateWidth>,
) -> Result<Selected> {
    if let Some(def) = find_def(mnemonic, Mode::Immediate8) {
        if requested_width == Some(ImmediateWidth::Word) {
            return Err(Error::Unsupported("16-bit immediate form"));
        }
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    if let Some(def) = find_def(mnemonic, Mode::ImmediateM) {
        let width = selected_variable_immediate_width(module, def.mode, value, requested_width)?;
        return selected(def, Some(value), None, width);
    }
    if let Some(def) = find_def(mnemonic, Mode::ImmediateX) {
        let width = selected_variable_immediate_width(module, def.mode, value, requested_width)?;
        return selected(def, Some(value), None, width);
    }
    Err(Error::Unsupported("wdc65816 immediate form"))
}

fn selected_variable_immediate_width(
    module: &AsmModule,
    mode: Mode,
    value: i128,
    requested_width: Option<ImmediateWidth>,
) -> Result<ImmediateWidth> {
    if requested_width == Some(ImmediateWidth::Word) {
        if target_mode_is(module, "emulation")? {
            return Err(Error::Unsupported(
                "wdc65816 16-bit immediate in emulation mode",
            ));
        }
        return Ok(ImmediateWidth::Word);
    }
    if decoded_immediate_width(module, mode)? == ImmediateWidth::Word {
        return Ok(ImmediateWidth::Word);
    }
    if target_mode_is(module, "emulation")? {
        return Ok(ImmediateWidth::Byte);
    }
    Ok(width_for_immediate(value))
}

fn selected_direct(mnemonic: &str, value: i128) -> Result<Selected> {
    if fits_byte(value)
        && let Some(def) = find_def(mnemonic, Mode::Direct)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    if fits_word(value)
        && let Some(def) = find_def(mnemonic, Mode::Absolute)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    if fits_word(value)
        && let Some(def) = find_def(mnemonic, Mode::Address16)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    if fits_long(value)
        && let Some(def) = find_def(mnemonic, Mode::AbsoluteLong)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    Err(Error::Unsupported("wdc65816 address form"))
}

fn selected_indexed(mnemonic: &str, value: i128, index: IndexRegister) -> Result<Selected> {
    match index {
        IndexRegister::X => {
            if fits_byte(value)
                && let Some(def) = find_def(mnemonic, Mode::DirectX)
            {
                return selected(def, Some(value), None, ImmediateWidth::Byte);
            }
            if fits_word(value)
                && let Some(def) = find_def(mnemonic, Mode::AbsoluteX)
            {
                return selected(def, Some(value), None, ImmediateWidth::Byte);
            }
            if let (true, Some(def)) = (fits_long(value), find_def(mnemonic, Mode::AbsoluteLongX)) {
                return selected(def, Some(value), None, ImmediateWidth::Byte);
            }
        }
        IndexRegister::Y => {
            if fits_byte(value)
                && let Some(def) = find_def(mnemonic, Mode::DirectY)
            {
                return selected(def, Some(value), None, ImmediateWidth::Byte);
            }
            if fits_word(value)
                && let Some(def) = find_def(mnemonic, Mode::AbsoluteY)
            {
                return selected(def, Some(value), None, ImmediateWidth::Byte);
            }
        }
    }
    Err(Error::Unsupported("wdc65816 indexed address form"))
}

fn selected_relative(mnemonic: &str, value: i128) -> Result<Selected> {
    if fits_relative8(value)
        && let Some(def) = find_def(mnemonic, Mode::Relative8)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    if fits_relative16(value)
        && let Some(def) = find_def(mnemonic, Mode::Relative16)
    {
        return selected(def, Some(value), None, ImmediateWidth::Byte);
    }
    Err(Error::ValueOutOfRange("wdc65816 relative offset"))
}

fn selected_exact(mnemonic: &str, mode: Mode, value: Option<i128>) -> Result<Selected> {
    let Some(def) = find_def(mnemonic, mode) else {
        return Err(Error::Unsupported("wdc65816 addressing mode"));
    };
    selected(def, value, None, ImmediateWidth::Byte)
}

fn selected_block_move(mnemonic: &str, source: i128, destination: i128) -> Result<Selected> {
    let Some(def) = find_def(mnemonic, Mode::BlockMove) else {
        return Err(Error::Unsupported("wdc65816 block move form"));
    };
    selected(def, Some(source), Some(destination), ImmediateWidth::Byte)
}

fn selected(
    def: OpDef,
    value: Option<i128>,
    second: Option<i128>,
    width: ImmediateWidth,
) -> Result<Selected> {
    validate_selected(def.mode, value, second, width)?;
    Ok(Selected {
        def,
        value,
        second,
        width,
    })
}

fn validate_selected(
    mode: Mode,
    value: Option<i128>,
    second: Option<i128>,
    width: ImmediateWidth,
) -> Result<()> {
    match mode {
        Mode::Implied | Mode::Accumulator => {
            if value.is_some() || second.is_some() {
                return Err(Error::Unsupported("wdc65816 operand form"));
            }
        }
        Mode::Immediate8
        | Mode::Direct
        | Mode::DirectX
        | Mode::DirectY
        | Mode::DirectIndirect
        | Mode::DirectIndirectLong
        | Mode::DirectIndirectIndexed
        | Mode::DirectIndirectLongIndexed
        | Mode::IndexedIndirect
        | Mode::StackRelative
        | Mode::StackRelativeIndirectIndexed => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 operand value"));
            };
            let _ = byte_value(value, "wdc65816 byte operand")?;
        }
        Mode::ImmediateM | Mode::ImmediateX => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 operand value"));
            };
            match width {
                ImmediateWidth::Byte => {
                    let _ = byte_value(value, "wdc65816 immediate")?;
                }
                ImmediateWidth::Word => {
                    let _ = word_value(value, "wdc65816 immediate")?;
                }
            }
        }
        Mode::Absolute
        | Mode::AbsoluteX
        | Mode::AbsoluteY
        | Mode::AbsoluteIndirect
        | Mode::AbsoluteIndexedIndirect
        | Mode::AbsoluteIndirectLong
        | Mode::Address16 => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 operand value"));
            };
            let _ = word_value(value, "wdc65816 address")?;
        }
        Mode::AbsoluteLong | Mode::AbsoluteLongX => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 operand value"));
            };
            let _ = long_value(value)?;
        }
        Mode::Relative8 => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 relative operand"));
            };
            let _ = relative_byte(value)?;
        }
        Mode::Relative16 => {
            let Some(value) = value else {
                return Err(Error::Unsupported("wdc65816 relative operand"));
            };
            let _ = relative_word(value)?;
        }
        Mode::BlockMove => {
            let Some(source) = value else {
                return Err(Error::Unsupported("wdc65816 block move operand"));
            };
            let Some(destination) = second else {
                return Err(Error::Unsupported("wdc65816 block move operand"));
            };
            let _ = byte_value(source, "wdc65816 source bank")?;
            let _ = byte_value(destination, "wdc65816 destination bank")?;
        }
    }
    Ok(())
}

fn encode_selected(selected: Selected) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(selected.def.mode.len());
    bytes.push(selected.def.opcode);
    match selected.def.mode {
        Mode::Implied | Mode::Accumulator => {}
        Mode::Immediate8
        | Mode::Direct
        | Mode::DirectX
        | Mode::DirectY
        | Mode::DirectIndirect
        | Mode::DirectIndirectLong
        | Mode::DirectIndirectIndexed
        | Mode::DirectIndirectLongIndexed
        | Mode::IndexedIndirect
        | Mode::StackRelative
        | Mode::StackRelativeIndirectIndexed => {
            bytes.push(byte_value(
                selected.value.unwrap_or_default(),
                "wdc65816 byte operand",
            )?);
        }
        Mode::ImmediateM | Mode::ImmediateX => match selected.width {
            ImmediateWidth::Byte => bytes.push(byte_value(
                selected.value.unwrap_or_default(),
                "wdc65816 immediate",
            )?),
            ImmediateWidth::Word => bytes.extend_from_slice(&word_value(
                selected.value.unwrap_or_default(),
                "wdc65816 immediate",
            )?),
        },
        Mode::Absolute
        | Mode::AbsoluteX
        | Mode::AbsoluteY
        | Mode::AbsoluteIndirect
        | Mode::AbsoluteIndexedIndirect
        | Mode::AbsoluteIndirectLong
        | Mode::Address16 => bytes.extend_from_slice(&word_value(
            selected.value.unwrap_or_default(),
            "wdc65816 address",
        )?),
        Mode::AbsoluteLong | Mode::AbsoluteLongX => {
            bytes.extend_from_slice(&long_value(selected.value.unwrap_or_default())?);
        }
        Mode::Relative8 => bytes.push(relative_byte(selected.value.unwrap_or_default())?),
        Mode::Relative16 => {
            bytes.extend_from_slice(&relative_word(selected.value.unwrap_or_default())?);
        }
        Mode::BlockMove => {
            bytes.push(byte_value(
                selected.second.unwrap_or_default(),
                "wdc65816 destination bank",
            )?);
            bytes.push(byte_value(
                selected.value.unwrap_or_default(),
                "wdc65816 source bank",
            )?);
        }
    }
    Ok(bytes)
}

fn decoded_operands(
    module: &mut AsmModule,
    def: OpDef,
    bytes: &[u8],
    width: ImmediateWidth,
) -> Result<Vec<Operand>> {
    let mode = def.mode;
    let byte = i128::from(byte_at(bytes, 0));
    let word = i128::from(word_number(bytes));
    let long = i128::from(long_at(bytes));
    let operands = match mode {
        Mode::Implied => vec![],
        Mode::Accumulator => vec![Operand::Register(register(module, CpuRegister::A)?)],
        Mode::ImmediateM | Mode::ImmediateX if width == ImmediateWidth::Word => {
            let field = Operand::Immediate(Expr::Integer(word));
            vec![target_operand("imm16", &[field], module)?]
        }
        Mode::Immediate8 | Mode::ImmediateM | Mode::ImmediateX => {
            vec![Operand::Immediate(Expr::Integer(byte))]
        }
        Mode::Direct => decoded_memory(module, byte, None)?,
        Mode::DirectX => decoded_memory(module, byte, Some(IndexRegister::X))?,
        Mode::DirectY => decoded_memory(module, byte, Some(IndexRegister::Y))?,
        Mode::Absolute => decoded_target_value(module, "absolute", word)?,
        Mode::AbsoluteX => decoded_x_target(module, "absolute_x", word)?,
        Mode::AbsoluteY => decoded_y_target(module, "absolute_y", word)?,
        Mode::AbsoluteLong => decoded_target_value(module, "absolute_long", long)?,
        Mode::AbsoluteLongX => decoded_x_target(module, "absolute_long_x", long)?,
        Mode::DirectIndirect => decoded_target_value(module, "direct_indirect", byte)?,
        Mode::DirectIndirectLong => decoded_target_value(module, "direct_indirect_long", byte)?,
        Mode::DirectIndirectIndexed => decoded_y_target(module, "direct_indirect_indexed", byte)?,
        Mode::DirectIndirectLongIndexed => {
            decoded_y_target(module, "direct_indirect_long_indexed", byte)?
        }
        Mode::IndexedIndirect => decoded_x_target(module, "indexed_indirect", byte)?,
        Mode::StackRelative => decoded_s_target(module, "stack_relative", byte)?,
        Mode::StackRelativeIndirectIndexed => {
            decoded_stack_relative_indirect_indexed(module, byte)?
        }
        Mode::Relative8 => vec![Operand::Immediate(Expr::Integer(i128::from(
            i8::from_ne_bytes([byte_at(bytes, 0)]),
        )))],
        Mode::Relative16 => vec![Operand::Immediate(Expr::Integer(i128::from(
            i16::from_le_bytes(word_at(bytes)),
        )))],
        Mode::AbsoluteIndirect => decoded_target_value(module, "absolute_indirect", word)?,
        Mode::AbsoluteIndexedIndirect => {
            decoded_x_target(module, "absolute_indexed_indirect", word)?
        }
        Mode::AbsoluteIndirectLong => decoded_target_value(module, "absolute_indirect_long", word)?,
        Mode::BlockMove => vec![
            Operand::Immediate(Expr::Integer(i128::from(byte_at(bytes, 1)))),
            Operand::Immediate(Expr::Integer(byte)),
        ],
        Mode::Address16 => vec![Operand::Expression(Expr::Integer(word))],
    };
    Ok(operands)
}

fn decoded_memory(
    module: &mut AsmModule,
    value: i128,
    index: Option<IndexRegister>,
) -> Result<Vec<Operand>> {
    let operand = memory_operand(module, value, index)?;
    Ok(vec![operand])
}

fn decoded_target_value(module: &mut AsmModule, kind: &str, value: i128) -> Result<Vec<Operand>> {
    let field = Operand::Expression(Expr::Integer(value));
    let operand = target_operand(kind, &[field], module)?;
    Ok(vec![operand])
}

fn decoded_target_value_register(
    module: &mut AsmModule,
    kind: &str,
    value: i128,
    register_kind: CpuRegister,
) -> Result<Vec<Operand>> {
    let fields = [
        Operand::Expression(Expr::Integer(value)),
        Operand::Register(register(module, register_kind)?),
    ];
    let operand = target_operand(kind, &fields, module)?;
    Ok(vec![operand])
}

fn decoded_x_target(module: &mut AsmModule, kind: &str, value: i128) -> Result<Vec<Operand>> {
    decoded_target_value_register(module, kind, value, CpuRegister::X)
}

fn decoded_y_target(module: &mut AsmModule, kind: &str, value: i128) -> Result<Vec<Operand>> {
    decoded_target_value_register(module, kind, value, CpuRegister::Y)
}

fn decoded_s_target(module: &mut AsmModule, kind: &str, value: i128) -> Result<Vec<Operand>> {
    decoded_target_value_register(module, kind, value, CpuRegister::S)
}

fn decoded_stack_relative_indirect_indexed(
    module: &mut AsmModule,
    value: i128,
) -> Result<Vec<Operand>> {
    let fields = [
        Operand::Expression(Expr::Integer(value)),
        Operand::Register(register(module, CpuRegister::S)?),
        Operand::Register(register(module, CpuRegister::Y)?),
    ];
    let operand = target_operand("stack_relative_indirect_indexed", &fields, module)?;
    Ok(vec![operand])
}

fn target_operand(kind: &str, fields: &[Operand], module: &mut AsmModule) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: fields.to_vec(),
    })
}

fn memory_operand(
    module: &mut AsmModule,
    value: i128,
    index: Option<IndexRegister>,
) -> Result<Operand> {
    let index = match index {
        Some(IndexRegister::X) => Some(register(module, CpuRegister::X)?),
        Some(IndexRegister::Y) => Some(register(module, CpuRegister::Y)?),
        None => None,
    };
    Ok(Operand::Memory(MemoryOperand {
        base: None,
        index,
        scale: 1,
        displacement: Some(Expr::Integer(value)),
    }))
}

fn register(module: &mut AsmModule, register: CpuRegister) -> Result<Register> {
    Ok(Register {
        name: module.intern(register.name())?,
        class: Some(module.intern("wdc65816")?),
        index: Some(register.index()),
    })
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<Option<CpuRegister>> {
    let kind = match module.resolve(register.name)? {
        "a" | "acc" | "accumulator" => Some(CpuRegister::A),
        "x" => Some(CpuRegister::X),
        "y" => Some(CpuRegister::Y),
        "s" | "sp" => Some(CpuRegister::S),
        _ => None,
    };
    Ok(kind)
}

fn canonical_alias(mnemonic: &str) -> &str {
    if mnemonic.eq_ignore_ascii_case("blt") {
        "bcc"
    } else if mnemonic.eq_ignore_ascii_case("bge") {
        "bcs"
    } else if mnemonic.eq_ignore_ascii_case("cma") {
        "cmp"
    } else if mnemonic.eq_ignore_ascii_case("dea") {
        "dec"
    } else if mnemonic.eq_ignore_ascii_case("ina") {
        "inc"
    } else if mnemonic.eq_ignore_ascii_case("tad") {
        "tcd"
    } else if mnemonic.eq_ignore_ascii_case("tas") {
        "tcs"
    } else if mnemonic.eq_ignore_ascii_case("tda") {
        "tdc"
    } else if mnemonic.eq_ignore_ascii_case("tsa") {
        "tsc"
    } else if mnemonic.eq_ignore_ascii_case("swa") {
        "xba"
    } else {
        mnemonic
    }
}

fn is_accumulator_alias(mnemonic: &str) -> bool {
    mnemonic.eq_ignore_ascii_case("dea") || mnemonic.eq_ignore_ascii_case("ina")
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    ["insn", ".byte", ".db", ".inst", "db"]
        .iter()
        .any(|raw| mnemonic.eq_ignore_ascii_case(raw))
}

fn mnemonic_matches(def: OpDef, requested: &str) -> bool {
    if def.mnemonic.eq_ignore_ascii_case(requested) {
        return true;
    }
    (requested.eq_ignore_ascii_case("jmp")
        && def.mnemonic == "jml"
        && matches!(def.mode, Mode::AbsoluteLong | Mode::AbsoluteIndirectLong))
        || (requested.eq_ignore_ascii_case("jsr")
            && def.mnemonic == "jsl"
            && def.mode == Mode::AbsoluteLong)
}

fn find_def(mnemonic: &str, mode: Mode) -> Option<OpDef> {
    let mut opcode = u8::MIN;
    loop {
        let def = def_for_opcode(opcode);
        if mnemonic_matches(def, mnemonic) && def.mode == mode {
            return Some(def);
        }
        if opcode == u8::MAX {
            return None;
        }
        opcode = opcode.wrapping_add(1);
    }
}

fn has_immediate_mode(mnemonic: &str) -> bool {
    find_def(mnemonic, Mode::Immediate8).is_some()
        || find_def(mnemonic, Mode::ImmediateM).is_some()
        || find_def(mnemonic, Mode::ImmediateX).is_some()
}

fn has_relative_mode(mnemonic: &str) -> bool {
    find_def(mnemonic, Mode::Relative8).is_some() || find_def(mnemonic, Mode::Relative16).is_some()
}

fn width_for_immediate(value: i128) -> ImmediateWidth {
    if fits_byte(value) {
        ImmediateWidth::Byte
    } else {
        ImmediateWidth::Word
    }
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !fits_byte(value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(u8::try_from(value & 0xff).unwrap_or_default())
}

fn word_value(value: i128, what: &'static str) -> Result<[u8; 2]> {
    if !fits_word(value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let value = u16::try_from(value & 0xffff).unwrap_or_default();
    Ok(value.to_le_bytes())
}

fn long_value(value: i128) -> Result<[u8; 3]> {
    if !fits_long(value) {
        return Err(Error::ValueOutOfRange("wdc65816 long address"));
    }
    let value = u32::try_from(value & 0x00ff_ffff).unwrap_or_default();
    let bytes = value.to_le_bytes();
    Ok([byte_at(&bytes, 0), byte_at(&bytes, 1), byte_at(&bytes, 2)])
}

fn relative_byte(value: i128) -> Result<u8> {
    if !fits_relative8(value) {
        return Err(Error::ValueOutOfRange("wdc65816 8-bit relative offset"));
    }
    Ok(value.to_le_bytes()[0])
}

fn relative_word(value: i128) -> Result<[u8; 2]> {
    if !fits_relative16(value) {
        return Err(Error::ValueOutOfRange("wdc65816 16-bit relative offset"));
    }
    let bytes = value.to_le_bytes();
    Ok([byte_at(&bytes, 0), byte_at(&bytes, 1)])
}

fn fits_byte(value: i128) -> bool {
    (i128::from(i8::MIN)..=i128::from(u8::MAX)).contains(&value)
}

fn fits_word(value: i128) -> bool {
    (i128::from(i16::MIN)..=i128::from(u16::MAX)).contains(&value)
}

fn fits_long(value: i128) -> bool {
    (-0x0080_0000..=0x00ff_ffff).contains(&value)
}

fn fits_relative8(value: i128) -> bool {
    (i128::from(i8::MIN)..=i128::from(i8::MAX)).contains(&value)
}

fn fits_relative16(value: i128) -> bool {
    (i128::from(i16::MIN)..=i128::from(i16::MAX)).contains(&value)
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or_default()
}

fn word_at(bytes: &[u8]) -> [u8; 2] {
    [byte_at(bytes, 0), byte_at(bytes, 1)]
}

fn word_number(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(word_at(bytes))
}

fn long_at(bytes: &[u8]) -> u32 {
    u32::from(byte_at(bytes, 0))
        | (u32::from(byte_at(bytes, 1)) << 8)
        | (u32::from(byte_at(bytes, 2)) << 16)
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, CpuRegister, DOCUMENTED_FORMS, ImmediateWidth, IndexRegister, METADATA, Mode,
        def_for_opcode, encode_instruction, register,
    };
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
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

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Wdc65816))
    }

    fn sample_value(mode: Mode) -> i128 {
        match mode {
            Mode::Implied | Mode::Accumulator => 0,
            Mode::Immediate8
            | Mode::ImmediateM
            | Mode::ImmediateX
            | Mode::Direct
            | Mode::DirectX
            | Mode::DirectY
            | Mode::DirectIndirect
            | Mode::DirectIndirectLong
            | Mode::DirectIndirectIndexed
            | Mode::DirectIndirectLongIndexed
            | Mode::IndexedIndirect
            | Mode::StackRelative
            | Mode::StackRelativeIndirectIndexed
            | Mode::Relative8 => 0x44,
            Mode::Absolute
            | Mode::AbsoluteX
            | Mode::AbsoluteY
            | Mode::Relative16
            | Mode::AbsoluteIndirect
            | Mode::AbsoluteIndexedIndirect
            | Mode::AbsoluteIndirectLong
            | Mode::Address16 => 0x1234,
            Mode::AbsoluteLong | Mode::AbsoluteLongX => 0x12_3456,
            Mode::BlockMove => 0x12,
        }
    }

    fn bytes_for_mode(def: super::OpDef) -> alloc::vec::Vec<u8> {
        let mut bytes = std::vec![def.opcode];
        let value = sample_value(def.mode);
        match def.mode {
            Mode::Implied | Mode::Accumulator => {}
            Mode::Immediate8
            | Mode::ImmediateM
            | Mode::ImmediateX
            | Mode::Direct
            | Mode::DirectX
            | Mode::DirectY
            | Mode::DirectIndirect
            | Mode::DirectIndirectLong
            | Mode::DirectIndirectIndexed
            | Mode::DirectIndirectLongIndexed
            | Mode::IndexedIndirect
            | Mode::StackRelative
            | Mode::StackRelativeIndirectIndexed
            | Mode::Relative8 => bytes.push(must!(u8::try_from(value))),
            Mode::Absolute
            | Mode::AbsoluteX
            | Mode::AbsoluteY
            | Mode::Relative16
            | Mode::AbsoluteIndirect
            | Mode::AbsoluteIndexedIndirect
            | Mode::AbsoluteIndirectLong
            | Mode::Address16 => {
                bytes.extend_from_slice(&must!(u16::try_from(value)).to_le_bytes());
            }
            Mode::AbsoluteLong | Mode::AbsoluteLongX => {
                bytes.extend_from_slice(&[0x56, 0x34, 0x12]);
            }
            Mode::BlockMove => bytes.extend_from_slice(&[0x34, 0x12]),
        }
        bytes
    }

    fn zero_bytes_for_mode(def: super::OpDef) -> alloc::vec::Vec<u8> {
        let mut bytes = std::vec![def.opcode];
        bytes.resize(def.mode.len(), 0);
        bytes
    }

    fn encode_form(module: &mut AsmModule, def: super::OpDef) -> alloc::vec::Vec<u8> {
        let mnemonic = def.mnemonic;
        macro_rules! target_form {
            ($kind:literal) => {{
                let operand = target(module, $kind, sample_value(def.mode));
                must!(encode_instruction(module, mnemonic, &[operand]))
            }};
        }
        match def.mode {
            Mode::Implied => must!(encode_instruction(module, mnemonic, &[])),
            Mode::Accumulator => {
                let operand = Operand::Register(must!(register(module, CpuRegister::A)));
                must!(encode_instruction(module, mnemonic, &[operand]))
            }
            Mode::Immediate8 | Mode::ImmediateM | Mode::ImmediateX => must!(encode_instruction(
                module,
                mnemonic,
                &[Operand::Immediate(Expr::Integer(sample_value(def.mode)))],
            )),
            Mode::Direct => target_form!("direct"),
            Mode::DirectX => target_form!("direct_x"),
            Mode::DirectY => target_form!("direct_y"),
            Mode::Absolute => target_form!("absolute"),
            Mode::AbsoluteX => target_form!("absolute_x"),
            Mode::AbsoluteY => target_form!("absolute_y"),
            Mode::AbsoluteLong => target_form!("absolute_long"),
            Mode::AbsoluteLongX => target_form!("absolute_long_x"),
            Mode::DirectIndirect => target_form!("direct_indirect"),
            Mode::DirectIndirectLong => target_form!("direct_indirect_long"),
            Mode::DirectIndirectIndexed => target_form!("direct_indirect_indexed"),
            Mode::DirectIndirectLongIndexed => target_form!("direct_indirect_long_indexed"),
            Mode::IndexedIndirect => target_form!("indexed_indirect"),
            Mode::StackRelative => target_form!("stack_relative"),
            Mode::StackRelativeIndirectIndexed => target_form!("stack_relative_indirect_indexed"),
            Mode::Relative8 => target_form!("relative8"),
            Mode::Relative16 => target_form!("relative16"),
            Mode::AbsoluteIndirect => target_form!("absolute_indirect"),
            Mode::AbsoluteIndexedIndirect => target_form!("absolute_indexed_indirect"),
            Mode::AbsoluteIndirectLong => target_form!("absolute_indirect_long"),
            Mode::BlockMove => must!(encode_instruction(
                module,
                mnemonic,
                &[
                    Operand::Immediate(Expr::Integer(0x12)),
                    Operand::Immediate(Expr::Integer(0x34)),
                ],
            )),
            Mode::Address16 => target_form!("address16"),
        }
    }

    fn target(module: &mut AsmModule, kind: &str, value: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must!(module.intern(kind)),
            fields: std::vec![Operand::Expression(Expr::Integer(value))],
        }
    }

    fn x_register(module: &mut AsmModule) -> Register {
        must!(register(module, CpuRegister::X))
    }

    fn y_register(module: &mut AsmModule) -> Register {
        must!(register(module, CpuRegister::Y))
    }

    fn module_with_state(mode: Option<&str>, features: &[&str]) -> AsmModule {
        let mut module = module();
        if let Some(mode) = mode {
            let symbol = must!(module.intern(mode));
            module.target_mut().mode = Some(symbol);
        }
        for feature in features {
            let symbol = must!(module.intern(feature));
            module.target_mut().features.push(symbol);
        }
        module
    }

    fn mode_name(mode: Mode) -> &'static str {
        match mode {
            Mode::Implied => "I",
            Mode::Accumulator => "A",
            Mode::Immediate8 => "I8",
            Mode::ImmediateM => "IM",
            Mode::ImmediateX => "IX",
            Mode::Direct => "D",
            Mode::DirectX => "DX",
            Mode::DirectY => "DY",
            Mode::Absolute => "AB",
            Mode::AbsoluteX => "AX",
            Mode::AbsoluteY => "AY",
            Mode::AbsoluteLong => "AL",
            Mode::AbsoluteLongX => "ALX",
            Mode::DirectIndirect => "DI",
            Mode::DirectIndirectLong => "DIL",
            Mode::DirectIndirectIndexed => "DIY",
            Mode::DirectIndirectLongIndexed => "DILY",
            Mode::IndexedIndirect => "DIX",
            Mode::StackRelative => "SR",
            Mode::StackRelativeIndirectIndexed => "SRI",
            Mode::Relative8 => "R8",
            Mode::Relative16 => "R16",
            Mode::AbsoluteIndirect => "AI",
            Mode::AbsoluteIndexedIndirect => "AIX",
            Mode::AbsoluteIndirectLong => "AIL",
            Mode::BlockMove => "BM",
            Mode::Address16 => "AD16",
        }
    }

    const SOURCE_MNEMONIC_ROWS: [&str; 16] = [
        "brk ora cop ora tsb ora asl ora php ora asl phd tsb ora asl ora",
        "bpl ora ora ora trb ora asl ora clc ora inc tcs trb ora asl ora",
        "jsr and jsl and bit and rol and plp and rol pld bit and rol and",
        "bmi and and and bit and rol and sec and dec tsc bit and rol and",
        "rti eor wdm eor mvp eor lsr eor pha eor lsr phk jmp eor lsr eor",
        "bvc eor eor eor mvn eor lsr eor cli eor phy tcd jml eor lsr eor",
        "rts adc per adc stz adc ror adc pla adc ror rtl jmp adc ror adc",
        "bvs adc adc adc stz adc ror adc sei adc ply tdc jmp adc ror adc",
        "bra sta brl sta sty sta stx sta dey bit txa phb sty sta stx sta",
        "bcc sta sta sta sty sta stx sta tya sta txs txy stz sta stz sta",
        "ldy lda ldx lda ldy lda ldx lda tay lda tax plb ldy lda ldx lda",
        "bcs lda lda lda ldy lda ldx lda clv lda tsx tyx ldy lda ldx lda",
        "cpy cmp rep cmp cpy cmp dec cmp iny cmp dex wai cpy cmp dec cmp",
        "bne cmp cmp cmp pei cmp dec cmp cld cmp phx stp jml cmp dec cmp",
        "cpx sbc sep sbc cpx sbc inc sbc inx sbc nop xba cpx sbc inc sbc",
        "beq sbc sbc sbc pea sbc inc sbc sed sbc plx xce jsr sbc inc sbc",
    ];

    const SOURCE_MODE_ROWS: [&str; 16] = [
        "I8 DIX I8 SR D D D DIL I IM A I AB AB AB AL",
        "R8 DIY DI SRI D DX DX DILY I AY A I AB AX AX ALX",
        "AB DIX AL SR D D D DIL I IM A I AB AB AB AL",
        "R8 DIY DI SRI DX DX DX DILY I AY A I AX AX AX ALX",
        "I DIX I8 SR BM D D DIL I IM A I AB AB AB AL",
        "R8 DIY DI SRI BM DX DX DILY I AY I I AL AX AX ALX",
        "I DIX R16 SR D D D DIL I IM A I AI AB AB AL",
        "R8 DIY DI SRI DX DX DX DILY I AY I I AIX AX AX ALX",
        "R8 DIX R16 SR D D D DIL I IM I I AB AB AB AL",
        "R8 DIY DI SRI DX DX DY DILY I AY I I AB AX AX ALX",
        "IX DIX IX SR D D D DIL I IM I I AB AB AB AL",
        "R8 DIY DI SRI DX DX DY DILY I AY I I AX AX AY ALX",
        "IX DIX I8 SR D D D DIL I IM I I AB AB AB AL",
        "R8 DIY DI SRI DI DX DX DILY I AY I I AIL AX AX ALX",
        "IX DIX I8 SR D D D DIL I IM I I AB AB AB AL",
        "R8 DIY DI SRI AD16 DX DX DILY I AY I I AIX AX AX ALX",
    ];

    #[test]
    fn metadata_describes_raw_lossless_wdc65816_backend() {
        let backend = Backend;
        assert_eq!(backend.family(), IsaFamily::Wdc65816);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, 257);
        assert!(METADATA.aliases.contains(&"65c816"));
        assert_eq!(
            METADATA.features,
            ["base", "emulation", "native", "m16", "x16", "raw"]
        );
        assert_eq!(
            METADATA.operand_kinds,
            [
                "register",
                "immediate",
                "expression",
                "memory",
                "target_specific"
            ]
        );
        assert_eq!(METADATA.provenance.len(), 2);
        assert_eq!(
            some!(METADATA.provenance.get(1)).license,
            "Apache-2.0 OR MIT"
        );
    }

    #[test]
    fn all_opcode_slots_match_the_source_matrix() {
        let mut count = 0_usize;
        for (row, (mnemonics, modes)) in SOURCE_MNEMONIC_ROWS
            .iter()
            .zip(SOURCE_MODE_ROWS.iter())
            .enumerate()
        {
            assert_eq!(mnemonics.split_whitespace().count(), 16);
            assert_eq!(modes.split_whitespace().count(), 16);
            for (column, (mnemonic, mode)) in mnemonics
                .split_whitespace()
                .zip(modes.split_whitespace())
                .enumerate()
            {
                let opcode = must!(u8::try_from(row * 16 + column));
                let def = def_for_opcode(opcode);
                assert_eq!(def.opcode, opcode);
                assert_eq!(def.mnemonic, mnemonic);
                assert_eq!(mode_name(def.mode), mode);
                count += 1;
            }
        }
        assert_eq!(count, DOCUMENTED_FORMS);
    }

    #[test]
    fn every_opcode_decodes_and_reencodes() {
        let backend = Backend;
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let def = def_for_opcode(opcode);
            for bytes in [bytes_for_mode(def), zero_bytes_for_mode(def)] {
                for prefix_len in 1..bytes.len() {
                    let prefix = some!(bytes.get(..prefix_len));
                    let truncated = must!(backend.decode_instruction(&mut module, prefix));
                    assert!(truncated.is_none());
                }
                let mut input = bytes.clone();
                input.push(0xa5);
                let (mut instruction, len) =
                    some!(must!(backend.decode_instruction(&mut module, &input)));
                assert_eq!(len, bytes.len());
                assert_eq!(must!(module.resolve(instruction.mnemonic)), def.mnemonic);
                assert_ne!(must!(module.resolve(instruction.mnemonic)), "insn");
                assert_eq!(instruction.features, [] as [stratum_asm::Symbol; 0]);
                let encoding = some!(instruction.encoding.as_ref());
                assert!(encoding.canonical);
                assert_eq!(encoding.bytes, bytes);
                instruction.encoding = None;
                assert_eq!(
                    must!(backend.encode_instruction(&module, &instruction)),
                    bytes
                );
            }
        }
    }

    #[test]
    fn every_documented_form_encodes_to_its_opcode() {
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let def = def_for_opcode(opcode);
            assert_eq!(encode_form(&mut module, def), bytes_for_mode(def));
        }
    }

    #[test]
    fn canonical_address_selection_picks_smallest_available_form() {
        let backend = Backend;
        let mut module = module();
        let lda = must!(module.intern("lda"));
        let mut instruction = Instruction::new(0, lda);
        instruction.operands.push(Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(0x44)),
        }));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xa5, 0x44]
        );

        instruction.operands = std::vec![Operand::Memory(MemoryOperand {
            base: None,
            index: Some(x_register(&mut module)),
            scale: 1,
            displacement: Some(Expr::Integer(0x1234)),
        })];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xbd, 0x34, 0x12]
        );

        instruction.operands = std::vec![Operand::Expression(Expr::Integer(0x1234))];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xad, 0x34, 0x12]
        );

        instruction.operands = std::vec![Operand::Expression(Expr::Integer(0x12_3456))];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xaf, 0x56, 0x34, 0x12]
        );
    }

    #[test]
    fn y_indexed_forms_and_long_jumps_encode() {
        let backend = Backend;
        let mut module = module();
        let ldx = must!(module.intern("ldx"));
        let mut instruction = Instruction::new(0, ldx);
        instruction.operands.push(Operand::Memory(MemoryOperand {
            base: None,
            index: Some(y_register(&mut module)),
            scale: 1,
            displacement: Some(Expr::Integer(0x44)),
        }));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xb6, 0x44]
        );

        instruction.operands = std::vec![Operand::Memory(MemoryOperand {
            base: None,
            index: Some(y_register(&mut module)),
            scale: 1,
            displacement: Some(Expr::Integer(0x1234)),
        })];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xbe, 0x34, 0x12]
        );

        let jml = must!(module.intern("jml"));
        instruction = Instruction::new(0, jml);
        instruction
            .operands
            .push(Operand::Expression(Expr::Integer(0x12_3456)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x5c, 0x56, 0x34, 0x12]
        );
    }

    #[test]
    fn variable_width_immediates_encode_byte_or_word() {
        let backend = Backend;
        let mut module = module();
        let lda = must!(module.intern("lda"));
        let mut instruction = Instruction::new(0, lda);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x34)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xa9, 0x34]
        );

        instruction.operands = std::vec![Operand::Immediate(Expr::Integer(0x1234))];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xa9, 0x34, 0x12]
        );

        instruction.operands = std::vec![Operand::TargetSpecific {
            kind: must!(module.intern("imm16")),
            fields: std::vec![Operand::Immediate(Expr::Integer(0x0044))],
        }];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xa9, 0x44, 0x00]
        );

        let sep = must!(module.intern("sep"));
        let mut sep_instruction = Instruction::new(0, sep);
        sep_instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234)));
        assert!(
            backend
                .encode_instruction(&module, &sep_instruction)
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the M/X decode-state regression covers default, emulation, native, and invalid combinations"
    )]
    fn emulation_and_native_immediate_state_controls_decode_width() {
        let backend = Backend;

        let mut default_module = module_with_state(None, &[]);
        let (_, len) = some!(must!(
            backend.decode_instruction(&mut default_module, &[0xa9, 0x34, 0x12])
        ));
        assert_eq!(len, 2);

        let mut emulation = module_with_state(Some("emulation"), &[]);
        let (decoded, len) = some!(must!(
            backend.decode_instruction(&mut emulation, &[0xa9, 0x34, 0x12])
        ));
        assert_eq!(len, 2);
        assert_eq!(decoded.operands, [Operand::Immediate(Expr::Integer(0x34))]);
        assert!(
            encode_instruction(
                &emulation,
                "lda",
                &[Operand::Immediate(Expr::Integer(0x1234))]
            )
            .is_err()
        );
        let imm16 = must!(emulation.intern("imm16"));
        assert!(
            encode_instruction(
                &emulation,
                "lda",
                &[Operand::TargetSpecific {
                    kind: imm16,
                    fields: std::vec![Operand::Immediate(Expr::Integer(0x34))],
                }]
            )
            .is_err()
        );

        let mut native_accumulator = module_with_state(Some("native"), &["m16"]);
        assert!(
            must!(backend.decode_instruction(&mut native_accumulator, &[0xa9, 0x34])).is_none()
        );
        let (mut decoded, len) = some!(must!(
            backend.decode_instruction(&mut native_accumulator, &[0xa9, 0x34, 0x12, 0xea])
        ));
        assert_eq!(len, 3);
        let imm16 = must!(native_accumulator.intern("imm16"));
        let m16 = must!(native_accumulator.intern("m16"));
        assert_eq!(
            decoded.operands,
            [Operand::TargetSpecific {
                kind: imm16,
                fields: std::vec![Operand::Immediate(Expr::Integer(0x1234))],
            }]
        );
        assert_eq!(decoded.features, [m16]);
        decoded.encoding = None;
        assert_eq!(
            must!(backend.encode_instruction(&native_accumulator, &decoded)),
            [0xa9, 0x34, 0x12]
        );
        let (_, len) = some!(must!(
            backend.decode_instruction(&mut native_accumulator, &[0xa2, 0x78, 0x56])
        ));
        assert_eq!(len, 2);
        assert_eq!(
            must!(encode_instruction(
                &native_accumulator,
                "lda",
                &[Operand::Immediate(Expr::Integer(0x44))]
            )),
            [0xa9, 0x44, 0x00]
        );

        let mut native_index = module_with_state(Some("native"), &["x16"]);
        assert!(must!(backend.decode_instruction(&mut native_index, &[0xa2, 0x78])).is_none());
        let (mut decoded, len) = some!(must!(
            backend.decode_instruction(&mut native_index, &[0xa2, 0x78, 0x56, 0xea])
        ));
        assert_eq!(len, 3);
        let imm16 = must!(native_index.intern("imm16"));
        let x16 = must!(native_index.intern("x16"));
        assert_eq!(
            decoded.operands,
            [Operand::TargetSpecific {
                kind: imm16,
                fields: std::vec![Operand::Immediate(Expr::Integer(0x5678))],
            }]
        );
        assert_eq!(decoded.features, [x16]);
        decoded.encoding = None;
        assert_eq!(
            must!(backend.encode_instruction(&native_index, &decoded)),
            [0xa2, 0x78, 0x56]
        );
        let (_, len) = some!(must!(
            backend.decode_instruction(&mut native_index, &[0xa9, 0x34, 0x12])
        ));
        assert_eq!(len, 2);

        let mut invalid_state = module_with_state(Some("emulation"), &["m16"]);
        assert!(
            backend
                .decode_instruction(&mut invalid_state, &[0xa9, 0x34, 0x12])
                .is_err()
        );
        assert!(
            encode_instruction(
                &invalid_state,
                "lda",
                &[Operand::Immediate(Expr::Integer(0x34))]
            )
            .is_err()
        );
    }

    #[test]
    fn wdc_aliases_are_accepted_but_decode_is_canonical() {
        let backend = Backend;
        let mut module = module();

        assert_eq!(
            must!(encode_instruction(
                &module,
                "LDA",
                &[Operand::Immediate(Expr::Integer(1))]
            )),
            [0xa9, 0x01]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "blt",
                &[Operand::Expression(Expr::Integer(-2))]
            )),
            [0x90, 0xfe]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "bge",
                &[Operand::Expression(Expr::Integer(2))]
            )),
            [0xb0, 0x02]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "cma",
                &[Operand::Immediate(Expr::Integer(1))]
            )),
            [0xc9, 0x01]
        );
        for (alias, opcode) in [
            ("dea", 0x3a),
            ("ina", 0x1a),
            ("tad", 0x5b),
            ("tas", 0x1b),
            ("tda", 0x7b),
            ("tsa", 0x3b),
            ("swa", 0xeb),
        ] {
            assert_eq!(must!(encode_instruction(&module, alias, &[])), [opcode]);
        }
        assert_eq!(
            must!(encode_instruction(
                &module,
                "jmp",
                &[Operand::Expression(Expr::Integer(0x12_3456))]
            )),
            [0x5c, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "jsr",
                &[Operand::Expression(Expr::Integer(0x12_3456))]
            )),
            [0x22, 0x56, 0x34, 0x12]
        );
        let indirect_long = target(&mut module, "absolute_indirect_long", 0x1234);
        assert_eq!(
            must!(encode_instruction(&module, "jmp", &[indirect_long])),
            [0xdc, 0x34, 0x12]
        );

        for (bytes, canonical) in [
            (&[0x90, 0x00][..], "bcc"),
            (&[0xb0, 0x00][..], "bcs"),
            (&[0x3a][..], "dec"),
            (&[0x1a][..], "inc"),
            (&[0x5c, 0x00, 0x00, 0x00][..], "jml"),
            (&[0x22, 0x00, 0x00, 0x00][..], "jsl"),
        ] {
            let (decoded, _) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(must!(module.resolve(decoded.mnemonic)), canonical);
        }
    }

    #[test]
    fn block_move_operands_use_source_destination_api_and_destination_source_bytes() {
        let backend = Backend;
        let mut module = module();
        for (mnemonic, opcode) in [("mvn", 0x54), ("mvp", 0x44)] {
            let operands = [
                Operand::Immediate(Expr::Integer(0x12)),
                Operand::Immediate(Expr::Integer(0x34)),
            ];
            assert_eq!(
                must!(encode_instruction(&module, mnemonic, &operands)),
                [opcode, 0x34, 0x12]
            );
            let (mut decoded, len) = some!(must!(
                backend.decode_instruction(&mut module, &[opcode, 0x34, 0x12, 0xea])
            ));
            assert_eq!(len, 3);
            assert_eq!(decoded.operands, operands);
            decoded.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &decoded)),
                [opcode, 0x34, 0x12]
            );
        }
    }

    #[test]
    fn signed_unsigned_and_relative_boundaries_follow_the_datasheet() {
        assert_eq!(must!(super::byte_value(-128, "byte")), 0x80);
        assert_eq!(must!(super::byte_value(255, "byte")), 0xff);
        assert!(super::byte_value(-129, "byte").is_err());
        assert!(super::byte_value(256, "byte").is_err());

        assert_eq!(must!(super::word_value(-32768, "word")), [0x00, 0x80]);
        assert_eq!(must!(super::word_value(65535, "word")), [0xff, 0xff]);
        assert!(super::word_value(-32769, "word").is_err());
        assert!(super::word_value(65536, "word").is_err());

        assert_eq!(must!(super::long_value(-0x0080_0000)), [0x00, 0x00, 0x80]);
        assert_eq!(must!(super::long_value(0x00ff_ffff)), [0xff, 0xff, 0xff]);
        assert!(super::long_value(-0x0080_0001).is_err());
        assert!(super::long_value(0x0100_0000).is_err());

        assert_eq!(must!(super::relative_byte(-128)), 0x80);
        assert_eq!(must!(super::relative_byte(127)), 0x7f);
        assert!(super::relative_byte(-129).is_err());
        assert!(super::relative_byte(128).is_err());
        assert_eq!(must!(super::relative_word(-32768)), [0x00, 0x80]);
        assert_eq!(must!(super::relative_word(32767)), [0xff, 0x7f]);
        assert!(super::relative_word(-32769).is_err());
        assert!(super::relative_word(32768).is_err());

        let module = module();
        assert_eq!(
            must!(encode_instruction(
                &module,
                "lda",
                &[Operand::Immediate(Expr::Integer(-1))]
            )),
            [0xa9, 0xff]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "lda",
                &[Operand::Expression(Expr::Integer(-1))]
            )),
            [0xa5, 0xff]
        );
        assert_eq!(
            must!(encode_instruction(
                &module,
                "jml",
                &[Operand::Expression(Expr::Integer(-1))]
            )),
            [0x5c, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn raw_bytes_and_encoding_cache_are_honored() {
        let backend = Backend;
        let mut module = module();
        let raw = must!(module.intern(".BYTE"));
        let mut instruction = Instruction::new(0, raw);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0xde)));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0xad)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xde, 0xad]
        );

        instruction.operands = std::vec![
            Operand::Immediate(Expr::Integer(-128)),
            Operand::Expression(Expr::Integer(255)),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x80, 0xff]
        );

        let nop = must!(module.intern("nop"));
        let mut cached = Instruction::new(0, nop);
        cached.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: std::vec![0x42, 0x24],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &cached)),
            [0x42, 0x24]
        );
    }

    #[test]
    fn invalid_operands_are_rejected() {
        let backend = Backend;
        let mut module = module();
        let nop = must!(module.intern("nop"));
        let mut instruction = Instruction::new(0, nop);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let lda = must!(module.intern("lda"));
        instruction = Instruction::new(0, lda);
        instruction.operands.push(Operand::Memory(MemoryOperand {
            base: Some(x_register(&mut module)),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        }));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        instruction.operands = std::vec![Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 2,
            displacement: Some(Expr::Integer(0)),
        })];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        instruction.operands = std::vec![Operand::TargetSpecific {
            kind: must!(module.intern("unknown_65816_operand")),
            fields: std::vec![Operand::Expression(Expr::Integer(0))],
        }];
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn incomplete_decode_and_range_errors_are_reported() {
        let backend = Backend;
        let mut module = module();
        assert_eq!(
            some!(must!(backend.decode_instruction(&mut module, &[0xea]))).1,
            1
        );
        assert!(must!(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must!(backend.decode_instruction(&mut module, &[0x5c, 0x00])).is_none());

        let lda = must!(module.intern("lda"));
        let mut instruction = Instruction::new(0, lda);
        instruction
            .operands
            .push(Operand::Expression(Expr::Integer(0x0100_0000)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let bne = must!(module.intern("bne"));
        instruction = Instruction::new(0, bne);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1_0000)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "targeted coverage test exercises edge branches in the 65816 operand validator"
    )]
    fn edge_paths_cover_private_validation_branches() {
        assert_eq!(super::backend().family(), IsaFamily::Wdc65816);

        let backend = Backend;
        let mut module = module();

        let raw = must!(module.intern(".byte"));
        let empty_raw = Instruction::new(0, raw);
        assert!(backend.encode_instruction(&module, &empty_raw).is_err());

        let mut raw_memory = Instruction::new(0, raw);
        raw_memory
            .operands
            .push(Operand::Memory(MemoryOperand::new()));
        assert!(backend.encode_instruction(&module, &raw_memory).is_err());

        let mut raw_address = Instruction::new(0, raw);
        raw_address.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("address")),
            fields: std::vec![Operand::Expression(Expr::Integer(0x55))],
        });
        assert!(backend.encode_instruction(&module, &raw_address).is_err());

        let mut raw_bad = Instruction::new(0, raw);
        raw_bad.operands.push(Operand::Register(must!(register(
            &mut module,
            CpuRegister::A,
        ))));
        assert!(backend.encode_instruction(&module, &raw_bad).is_err());

        let nop = must!(module.intern("nop"));
        let mut bad_register = Instruction::new(0, nop);
        bad_register.operands.push(Operand::Register(must!(register(
            &mut module,
            CpuRegister::X,
        ))));
        assert!(backend.encode_instruction(&module, &bad_register).is_err());

        let mut too_many = Instruction::new(0, nop);
        too_many.operands = std::vec![
            Operand::Immediate(Expr::Integer(1)),
            Operand::Immediate(Expr::Integer(2)),
            Operand::Immediate(Expr::Integer(3)),
        ];
        assert!(backend.encode_instruction(&module, &too_many).is_err());

        let mut no_block_form = Instruction::new(0, nop);
        no_block_form.operands = std::vec![
            Operand::Immediate(Expr::Integer(1)),
            Operand::Immediate(Expr::Integer(2)),
        ];
        assert!(backend.encode_instruction(&module, &no_block_form).is_err());

        let lda = must!(module.intern("lda"));
        let mut bad_index = Instruction::new(0, lda);
        bad_index.operands.push(Operand::Memory(MemoryOperand {
            base: None,
            index: Some(must!(register(&mut module, CpuRegister::S))),
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        }));
        assert!(backend.encode_instruction(&module, &bad_index).is_err());

        let unknown_name = must!(module.intern("q"));
        let unknown = Register {
            name: unknown_name,
            class: None,
            index: None,
        };
        bad_index.operands = std::vec![Operand::Memory(MemoryOperand {
            base: None,
            index: Some(unknown),
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        })];
        assert!(backend.encode_instruction(&module, &bad_index).is_err());

        let mut long_x = Instruction::new(0, lda);
        long_x.operands.push(Operand::Memory(MemoryOperand {
            base: None,
            index: Some(must!(register(&mut module, CpuRegister::X))),
            scale: 1,
            displacement: Some(Expr::Integer(0x12_3456)),
        }));
        assert_eq!(
            must!(backend.encode_instruction(&module, &long_x)),
            [0xbf, 0x56, 0x34, 0x12]
        );

        let ldy = must!(module.intern("ldy"));
        let mut bad_y_index = Instruction::new(0, ldy);
        bad_y_index.operands.push(Operand::Memory(MemoryOperand {
            base: None,
            index: Some(must!(register(&mut module, CpuRegister::Y))),
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        }));
        assert!(backend.encode_instruction(&module, &bad_y_index).is_err());

        let bne = must!(module.intern("bne"));
        let mut branch_expr = Instruction::new(0, bne);
        branch_expr
            .operands
            .push(Operand::Expression(Expr::Integer(-2)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &branch_expr)),
            [0xd0, 0xfe]
        );

        let brl = must!(module.intern("brl"));
        let mut branch_long = Instruction::new(0, brl);
        branch_long
            .operands
            .push(Operand::Expression(Expr::Integer(0x1234)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &branch_long)),
            [0x82, 0x34, 0x12]
        );

        let pea = must!(module.intern("pea"));
        let mut address16 = Instruction::new(0, pea);
        address16
            .operands
            .push(Operand::Expression(Expr::Integer(0x1234)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &address16)),
            [0xf4, 0x34, 0x12]
        );
        assert!(super::selected_direct("pea", 0x1234).is_ok());

        let mvn = must!(module.intern("mvn"));
        let mut block_move = Instruction::new(0, mvn);
        block_move.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("block_move")),
            fields: std::vec![
                Operand::Immediate(Expr::Integer(0x12)),
                Operand::Immediate(Expr::Integer(0x34)),
            ],
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &block_move)),
            [0x54, 0x34, 0x12]
        );
        block_move.operands = std::vec![Operand::TargetSpecific {
            kind: must!(module.intern("block_move")),
            fields: std::vec![Operand::Immediate(Expr::Integer(0x12))],
        }];
        assert!(backend.encode_instruction(&module, &block_move).is_err());

        let mut missing_target_value = Instruction::new(0, lda);
        missing_target_value.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("direct")),
            fields: std::vec![],
        });
        assert!(
            backend
                .encode_instruction(&module, &missing_target_value)
                .is_err()
        );

        let symbol_expr = Expr::Symbol(must!(module.intern("label")));
        let mut reloc_expr = Instruction::new(0, lda);
        reloc_expr.operands.push(Operand::Immediate(symbol_expr));
        assert!(backend.encode_instruction(&module, &reloc_expr).is_err());

        let mut bad_relative8 = Instruction::new(0, bne);
        bad_relative8
            .operands
            .push(target(&mut module, "relative8", 0x100));
        assert!(backend.encode_instruction(&module, &bad_relative8).is_err());

        let mut bad_relative16 = Instruction::new(0, brl);
        bad_relative16
            .operands
            .push(target(&mut module, "relative16", 0x1_0000));
        assert!(
            backend
                .encode_instruction(&module, &bad_relative16)
                .is_err()
        );

        let sep = must!(module.intern("sep"));
        let mut bad_fixed_imm = Instruction::new(0, sep);
        bad_fixed_imm.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("imm16")),
            fields: std::vec![Operand::Immediate(Expr::Integer(1))],
        });
        assert!(backend.encode_instruction(&module, &bad_fixed_imm).is_err());

        assert!(super::selected_direct("nop", 0).is_err());
        assert!(super::selected_indexed("lda", 0x12_3456, IndexRegister::X).is_ok());
        assert!(super::selected_indexed("lda", 0x12_3456, IndexRegister::Y).is_err());
        assert!(super::selected_indexed("nop", 0, IndexRegister::X).is_err());
        assert!(super::selected_relative("bne", 0x100).is_err());
        assert!(super::selected_exact("nop", Mode::Absolute, Some(1)).is_err());
        assert!(
            super::selected(def_for_opcode(0xea), Some(1), None, ImmediateWidth::Byte).is_err()
        );
        assert!(
            super::selected(def_for_opcode(0xea), None, Some(1), ImmediateWidth::Byte).is_err()
        );
        assert!(super::selected(def_for_opcode(0xa5), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0xa9), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0xad), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0xaf), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0xd0), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0x82), None, None, ImmediateWidth::Byte).is_err());
        assert!(super::selected(def_for_opcode(0x54), None, None, ImmediateWidth::Byte).is_err());
        assert!(
            super::selected(def_for_opcode(0x54), Some(1), None, ImmediateWidth::Byte).is_err()
        );

        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0xa5),
                value: Some(0x100),
                second: None,
                width: ImmediateWidth::Byte,
            })
            .is_err()
        );
        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0xa9),
                value: Some(0x100),
                second: None,
                width: ImmediateWidth::Byte,
            })
            .is_err()
        );
        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0xa9),
                value: Some(0x1_0000),
                second: None,
                width: ImmediateWidth::Word,
            })
            .is_err()
        );
        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0xad),
                value: Some(0x1_0000),
                second: None,
                width: ImmediateWidth::Byte,
            })
            .is_err()
        );
        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0x54),
                value: Some(0x100),
                second: Some(0),
                width: ImmediateWidth::Byte,
            })
            .is_err()
        );
        assert!(
            super::encode_selected(super::Selected {
                def: def_for_opcode(0x54),
                value: Some(0),
                second: Some(0x100),
                width: ImmediateWidth::Byte,
            })
            .is_err()
        );

        assert_eq!(must!(super::long_value(-1)), [0xff, 0xff, 0xff]);
        assert!(super::relative_byte(0x100).is_err());
        assert!(super::relative_word(0x1_0000).is_err());
    }

    #[test]
    fn private_helpers_cover_edge_values() {
        assert_eq!(must!(super::relative_byte(-1)), 0xff);
        assert_eq!(must!(super::relative_word(-2)), [0xfe, 0xff]);
        assert_eq!(super::width_for_immediate(0xff), ImmediateWidth::Byte);
        assert_eq!(super::width_for_immediate(0x100), ImmediateWidth::Word);
        assert_eq!(super::width_for_immediate(-1), ImmediateWidth::Byte);
        assert_eq!(must!(super::long_value(0x12_3456)), [0x56, 0x34, 0x12]);
        assert!(super::long_value(0x0100_0000).is_err());
        assert_eq!(must!(super::byte_value(-1, "byte")), 0xff);
        assert_eq!(must!(super::word_value(-1, "word")), [0xff, 0xff]);
        assert_eq!(super::byte_at(&[], 7), 0);
        assert!(super::fits_long(0x00ff_ffff));
        assert!(super::fits_byte(-128));
        assert!(super::fits_word(-32768));
        assert!(super::operand_value(&Operand::Memory(MemoryOperand::new())).is_err());
        assert_eq!(METADATA.family.name(), "wdc65816");
    }
}

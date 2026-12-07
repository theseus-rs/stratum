#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::{format, vec, vec::Vec};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Hitachi H8/300 Programming Manual, ADE-602-025, official Renesas-hosted PDF (SHA-256 0ff800a836e07d4f329a08ff3592bb1cbf932870988cd47aed698631053d02d8)",
        license: "Hitachi/Renesas copyright; public vendor manual; neutral machine facts independently transcribed",
        baseline: "1st Edition, December 1989; register and coding rules pp. 21-35, instruction formats pp. 37-116, opcode map p. 117, instruction list pp. 118-123",
    },
    TableProvenance {
        source: "Stratum first-party H8/300 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Neutral source facts and validation evidence are maintained separately in docs/provenance",
    },
];

/// Static H8/300 backend metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::H8300,
    aliases: &["h8300", "h8/300", "h8-300"],
    modes: &["h8300"],
    features: &["base"],
    operand_kinds: &[
        "branch",
        "immediate",
        "memory",
        "memory-indirect",
        "post-increment",
        "pre-decrement",
        "register",
    ],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Number of source-backed base H8/300 instruction forms.
pub const INSTRUCTION_FORMS: usize = 156;

/// Clean-room H8/300 assembly backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend {
    _private: (),
}

impl Backend {
    /// Creates a backend instance.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }

    /// Returns the number of instruction forms in the static table.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::H8300
    }
}

impl Default for Backend {
    fn default() -> Self {
        Self::new()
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

/// Creates a backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "mov",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xf0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x0c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x0d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "mov",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x79, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x68, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "mov",
        operands: &[
            OperandKind::Memory,
            OperandKind::Memory,
            OperandKind::Register,
        ],
        little: &[0x6e, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x6c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x20, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x6a, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x68, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "mov",
        operands: &[
            OperandKind::Register,
            OperandKind::Memory,
            OperandKind::Memory,
        ],
        little: &[0x6e, 0x80, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x6c, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x30, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x6a, 0x80, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x69, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "mov",
        operands: &[
            OperandKind::Memory,
            OperandKind::Memory,
            OperandKind::Register,
        ],
        little: &[0x6f, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x6d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "mov",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x6b, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x69, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "mov",
        operands: &[
            OperandKind::Register,
            OperandKind::Memory,
            OperandKind::Memory,
        ],
        little: &[0x6f, 0x80, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x6d, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x6b, 0x80, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "pop",
        operands: &[OperandKind::Register],
        little: &[0x6d, 0x70],
        big: None,
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "push",
        operands: &[OperandKind::Register],
        little: &[0x6d, 0xf0],
        big: None,
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "movfpe",
        operands: &[OperandKind::Memory, OperandKind::Register],
        little: &[0x6a, 0x40, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "movtpe",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x6a, 0xc0, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "add",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x80, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "add",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x08, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "add",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x09, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "adds",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x0b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "adds",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x0b, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "addx",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x90, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "addx",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x0e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "inc",
        operands: &[OperandKind::Register],
        little: &[0x0a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "daa",
        operands: &[OperandKind::Register],
        little: &[0x0f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "sub",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x18, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "sub",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x19, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "subs",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x1b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "subs",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x1b, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "subx",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xb0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "subx",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x1e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "dec",
        operands: &[OperandKind::Register],
        little: &[0x1a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "das",
        operands: &[OperandKind::Register],
        little: &[0x1f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "neg",
        operands: &[OperandKind::Register],
        little: &[0x17, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "cmp",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xa0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "cmp",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x1c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "cmp",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x1d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "mulxu",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x50, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "divxu",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x51, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "and",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xe0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "and",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x16, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "or",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xc0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "or",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x14, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "xor",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0xd0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "xor",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x15, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "not",
        operands: &[OperandKind::Register],
        little: &[0x17, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "shal",
        operands: &[OperandKind::Register],
        little: &[0x10, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "shar",
        operands: &[OperandKind::Register],
        little: &[0x11, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "shll",
        operands: &[OperandKind::Register],
        little: &[0x10, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "shlr",
        operands: &[OperandKind::Register],
        little: &[0x11, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "rotxl",
        operands: &[OperandKind::Register],
        little: &[0x12, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "rotxr",
        operands: &[OperandKind::Register],
        little: &[0x13, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "rotl",
        operands: &[OperandKind::Register],
        little: &[0x12, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "rotr",
        operands: &[OperandKind::Register],
        little: &[0x13, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "ldc",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x07, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "ldc",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "stc",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "andc",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x06, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "orc",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x04, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "xorc",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x05, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "sleep",
        operands: &[],
        little: &[0x01, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "eepmov",
        operands: &[],
        little: &[0x7b, 0x5c, 0x59, 0x8f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "bra",
        operands: &[OperandKind::Expression],
        little: &[0x40, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "brn",
        operands: &[OperandKind::Expression],
        little: &[0x41, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "bhi",
        operands: &[OperandKind::Expression],
        little: &[0x42, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "bls",
        operands: &[OperandKind::Expression],
        little: &[0x43, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "bcc",
        operands: &[OperandKind::Expression],
        little: &[0x44, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "bcs",
        operands: &[OperandKind::Expression],
        little: &[0x45, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "bne",
        operands: &[OperandKind::Expression],
        little: &[0x46, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "beq",
        operands: &[OperandKind::Expression],
        little: &[0x47, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "bvc",
        operands: &[OperandKind::Expression],
        little: &[0x48, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "bvs",
        operands: &[OperandKind::Expression],
        little: &[0x49, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "bpl",
        operands: &[OperandKind::Expression],
        little: &[0x4a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "bmi",
        operands: &[OperandKind::Expression],
        little: &[0x4b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "bge",
        operands: &[OperandKind::Expression],
        little: &[0x4c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "blt",
        operands: &[OperandKind::Expression],
        little: &[0x4d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "bgt",
        operands: &[OperandKind::Expression],
        little: &[0x4e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "ble",
        operands: &[OperandKind::Expression],
        little: &[0x4f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "bt",
        operands: &[OperandKind::Expression],
        little: &[0x40, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "bf",
        operands: &[OperandKind::Expression],
        little: &[0x41, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 92,
        mnemonic: "bhs",
        operands: &[OperandKind::Expression],
        little: &[0x44, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 93,
        mnemonic: "blo",
        operands: &[OperandKind::Expression],
        little: &[0x45, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 94,
        mnemonic: "bsr",
        operands: &[OperandKind::Expression],
        little: &[0x55, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 95,
        mnemonic: "jmp",
        operands: &[OperandKind::Expression],
        little: &[0x59, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 96,
        mnemonic: "jmp",
        operands: &[OperandKind::Expression],
        little: &[0x5a, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 97,
        mnemonic: "jmp",
        operands: &[OperandKind::Expression],
        little: &[0x5b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 98,
        mnemonic: "jsr",
        operands: &[OperandKind::Expression],
        little: &[0x5d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 99,
        mnemonic: "jsr",
        operands: &[OperandKind::Expression],
        little: &[0x5e, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 100,
        mnemonic: "jsr",
        operands: &[OperandKind::Expression],
        little: &[0x5f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 101,
        mnemonic: "rts",
        operands: &[],
        little: &[0x54, 0x70],
        big: None,
    },
    StaticInstructionDef {
        opcode: 102,
        mnemonic: "rte",
        operands: &[],
        little: &[0x56, 0x70],
        big: None,
    },
    StaticInstructionDef {
        opcode: 103,
        mnemonic: "bset",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x70, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 104,
        mnemonic: "bset",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x70, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 105,
        mnemonic: "bset",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x70, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 106,
        mnemonic: "bset",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x60, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 107,
        mnemonic: "bset",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x60, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 108,
        mnemonic: "bset",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x60, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 109,
        mnemonic: "bclr",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x72, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 110,
        mnemonic: "bclr",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x72, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 111,
        mnemonic: "bclr",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x72, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 112,
        mnemonic: "bclr",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x62, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 113,
        mnemonic: "bclr",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x62, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 114,
        mnemonic: "bclr",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x62, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 115,
        mnemonic: "bnot",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x71, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 116,
        mnemonic: "bnot",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x71, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 117,
        mnemonic: "bnot",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x71, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 118,
        mnemonic: "bnot",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x61, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 119,
        mnemonic: "bnot",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x61, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 120,
        mnemonic: "bnot",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x61, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 121,
        mnemonic: "btst",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x73, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 122,
        mnemonic: "btst",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x73, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 123,
        mnemonic: "btst",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x73, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 124,
        mnemonic: "btst",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x63, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 125,
        mnemonic: "btst",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x63, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 126,
        mnemonic: "btst",
        operands: &[OperandKind::Register, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x63, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 127,
        mnemonic: "bst",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x67, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 128,
        mnemonic: "bst",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x67, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 129,
        mnemonic: "bst",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x67, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 130,
        mnemonic: "bist",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x67, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 131,
        mnemonic: "bist",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7d, 0x00, 0x67, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 132,
        mnemonic: "bist",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7f, 0x00, 0x67, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 133,
        mnemonic: "bld",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x77, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 134,
        mnemonic: "bld",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x77, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 135,
        mnemonic: "bld",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x77, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 136,
        mnemonic: "bild",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x77, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 137,
        mnemonic: "bild",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x77, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 138,
        mnemonic: "bild",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x77, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 139,
        mnemonic: "band",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x76, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 140,
        mnemonic: "band",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x76, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 141,
        mnemonic: "band",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x76, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 142,
        mnemonic: "biand",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x76, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 143,
        mnemonic: "biand",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x76, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 144,
        mnemonic: "biand",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x76, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 145,
        mnemonic: "bor",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x74, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 146,
        mnemonic: "bor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x74, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 147,
        mnemonic: "bor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x74, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 148,
        mnemonic: "bior",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x74, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 149,
        mnemonic: "bior",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x74, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 150,
        mnemonic: "bior",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x74, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 151,
        mnemonic: "bxor",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x75, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 152,
        mnemonic: "bxor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x75, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 153,
        mnemonic: "bxor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x75, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 154,
        mnemonic: "bixor",
        operands: &[OperandKind::Immediate, OperandKind::Register],
        little: &[0x75, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 155,
        mnemonic: "bixor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7c, 0x00, 0x75, 0x80],
        big: None,
    },
    StaticInstructionDef {
        opcode: 156,
        mnemonic: "bixor",
        operands: &[OperandKind::Immediate, OperandKind::Memory],
        little: &[0x7e, 0x00, 0x75, 0x80],
        big: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryForm {
    Indirect { base_lsb: u8 },
    Displacement16 { base_lsb: u8 },
    Absolute8 { address_lsb: u8 },
    Absolute16 { address_lsb: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormOperand {
    Register8(u8),
    Register16(u8),
    Immediate { lsb: u8, width: u8 },
    Literal(i128),
    Ccr,
    Memory(MemoryForm),
    PostIncrement(u8),
    PreDecrement(u8),
    Branch8,
    DirectTarget16,
    MemoryIndirect8,
}

const EMPTY: &[FormOperand] = &[];
const IMM8_RD8: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 0, width: 8 },
    FormOperand::Register8(8),
];
const RS8_RD8: &[FormOperand] = &[FormOperand::Register8(4), FormOperand::Register8(0)];
const RS16_RD16: &[FormOperand] = &[FormOperand::Register16(4), FormOperand::Register16(0)];
const IMM16_RD16: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 0, width: 16 },
    FormOperand::Register16(16),
];
const INDIRECT8_RD8: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 4 }),
    FormOperand::Register8(0),
];
const DISPLACEMENT8_RD8: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Displacement16 { base_lsb: 20 }),
    FormOperand::Register8(16),
];
const POST_INCREMENT8_RD8: &[FormOperand] =
    &[FormOperand::PostIncrement(4), FormOperand::Register8(0)];
const ABSOLUTE8_RD8: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Absolute8 { address_lsb: 0 }),
    FormOperand::Register8(8),
];
const ABSOLUTE16_RD8: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
    FormOperand::Register8(16),
];
const RS8_INDIRECT8: &[FormOperand] = &[
    FormOperand::Register8(0),
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 4 }),
];
const RS8_DISPLACEMENT8: &[FormOperand] = &[
    FormOperand::Register8(16),
    FormOperand::Memory(MemoryForm::Displacement16 { base_lsb: 20 }),
];
const RS8_PRE_DECREMENT8: &[FormOperand] =
    &[FormOperand::Register8(0), FormOperand::PreDecrement(4)];
const RS8_ABSOLUTE8: &[FormOperand] = &[
    FormOperand::Register8(8),
    FormOperand::Memory(MemoryForm::Absolute8 { address_lsb: 0 }),
];
const RS8_ABSOLUTE16: &[FormOperand] = &[
    FormOperand::Register8(16),
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
];
const INDIRECT16_RD16: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 4 }),
    FormOperand::Register16(0),
];
const DISPLACEMENT16_RD16: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Displacement16 { base_lsb: 20 }),
    FormOperand::Register16(16),
];
const POST_INCREMENT16_RD16: &[FormOperand] =
    &[FormOperand::PostIncrement(4), FormOperand::Register16(0)];
const ABSOLUTE16_RD16: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
    FormOperand::Register16(16),
];
const RS16_INDIRECT16: &[FormOperand] = &[
    FormOperand::Register16(0),
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 4 }),
];
const RS16_DISPLACEMENT16: &[FormOperand] = &[
    FormOperand::Register16(16),
    FormOperand::Memory(MemoryForm::Displacement16 { base_lsb: 20 }),
];
const RS16_PRE_DECREMENT16: &[FormOperand] =
    &[FormOperand::Register16(0), FormOperand::PreDecrement(4)];
const RS16_ABSOLUTE16: &[FormOperand] = &[
    FormOperand::Register16(16),
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
];
const RD16: &[FormOperand] = &[FormOperand::Register16(0)];
const ABSOLUTE16_RD8_FPE: &[FormOperand] = &[
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
    FormOperand::Register8(16),
];
const RS8_ABSOLUTE16_TPE: &[FormOperand] = &[
    FormOperand::Register8(16),
    FormOperand::Memory(MemoryForm::Absolute16 { address_lsb: 0 }),
];
const ONE_RD16: &[FormOperand] = &[FormOperand::Literal(1), FormOperand::Register16(0)];
const TWO_RD16: &[FormOperand] = &[FormOperand::Literal(2), FormOperand::Register16(0)];
const RD8: &[FormOperand] = &[FormOperand::Register8(0)];
const RS8_RD16: &[FormOperand] = &[FormOperand::Register8(4), FormOperand::Register16(0)];
const IMM8_CCR: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 0, width: 8 },
    FormOperand::Ccr,
];
const RS8_CCR: &[FormOperand] = &[FormOperand::Register8(0), FormOperand::Ccr];
const CCR_RD8: &[FormOperand] = &[FormOperand::Ccr, FormOperand::Register8(0)];
const BRANCH8: &[FormOperand] = &[FormOperand::Branch8];
const REGISTER_TARGET: &[FormOperand] = &[FormOperand::Register16(4)];
const DIRECT_TARGET: &[FormOperand] = &[FormOperand::DirectTarget16];
const MEMORY_INDIRECT_TARGET: &[FormOperand] = &[FormOperand::MemoryIndirect8];
const BIT_IMMEDIATE_RD8: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 4, width: 3 },
    FormOperand::Register8(0),
];
const BIT_IMMEDIATE_INDIRECT: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 4, width: 3 },
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 16 }),
];
const BIT_IMMEDIATE_ABSOLUTE8: &[FormOperand] = &[
    FormOperand::Immediate { lsb: 4, width: 3 },
    FormOperand::Memory(MemoryForm::Absolute8 { address_lsb: 16 }),
];
const BIT_REGISTER_RD8: &[FormOperand] = &[FormOperand::Register8(4), FormOperand::Register8(0)];
const BIT_REGISTER_INDIRECT: &[FormOperand] = &[
    FormOperand::Register8(4),
    FormOperand::Memory(MemoryForm::Indirect { base_lsb: 16 }),
];
const BIT_REGISTER_ABSOLUTE8: &[FormOperand] = &[
    FormOperand::Register8(4),
    FormOperand::Memory(MemoryForm::Absolute8 { address_lsb: 16 }),
];

fn form_operands(opcode: u32) -> Result<&'static [FormOperand]> {
    Ok(match opcode {
        1 | 27 | 32 | 40 | 45 | 50 | 52 | 54 => IMM8_RD8,
        2 | 28 | 33 | 36 | 41 | 46 | 51 | 53 | 55 => RS8_RD8,
        3 | 29 | 37 | 47 => RS16_RD16,
        4 => IMM16_RD16,
        5 => INDIRECT8_RD8,
        6 => DISPLACEMENT8_RD8,
        7 => POST_INCREMENT8_RD8,
        8 => ABSOLUTE8_RD8,
        9 => ABSOLUTE16_RD8,
        10 => RS8_INDIRECT8,
        11 => RS8_DISPLACEMENT8,
        12 => RS8_PRE_DECREMENT8,
        13 => RS8_ABSOLUTE8,
        14 => RS8_ABSOLUTE16,
        15 => INDIRECT16_RD16,
        16 => DISPLACEMENT16_RD16,
        17 => POST_INCREMENT16_RD16,
        18 => ABSOLUTE16_RD16,
        19 => RS16_INDIRECT16,
        20 => RS16_DISPLACEMENT16,
        21 => RS16_PRE_DECREMENT16,
        22 => RS16_ABSOLUTE16,
        23 | 24 => RD16,
        25 => ABSOLUTE16_RD8_FPE,
        26 => RS8_ABSOLUTE16_TPE,
        30 | 38 => ONE_RD16,
        31 | 39 => TWO_RD16,
        34 | 35 | 42..=44 | 56..=64 => RD8,
        48 | 49 => RS8_RD16,
        65 | 68..=70 => IMM8_CCR,
        66 => RS8_CCR,
        67 => CCR_RD8,
        71..=73 | 101..=102 => EMPTY,
        74..=94 => BRANCH8,
        95 | 98 => REGISTER_TARGET,
        96 | 99 => DIRECT_TARGET,
        97 | 100 => MEMORY_INDIRECT_TARGET,
        103 | 109 | 115 | 121 | 127 | 130 | 133 | 136 | 139 | 142 | 145 | 148 | 151 | 154 => {
            BIT_IMMEDIATE_RD8
        }
        104 | 110 | 116 | 122 | 128 | 131 | 134 | 137 | 140 | 143 | 146 | 149 | 152 | 155 => {
            BIT_IMMEDIATE_INDIRECT
        }
        105 | 111 | 117 | 123 | 129 | 132 | 135 | 138 | 141 | 144 | 147 | 150 | 153 | 156 => {
            BIT_IMMEDIATE_ABSOLUTE8
        }
        106 | 112 | 118 | 124 => BIT_REGISTER_RD8,
        107 | 113 | 119 | 125 => BIT_REGISTER_INDIRECT,
        108 | 114 | 120 | 126 => BIT_REGISTER_ABSOLUTE8,
        _ => return Err(Error::Malformed("H8/300 form opcode")),
    })
}

#[expect(
    clippy::unreadable_literal,
    reason = "fixed-width masks mirror the neutral hexadecimal manifest"
)]
const FORM_MASKS: [u32; INSTRUCTION_FORMS] = [
    0x0000f000, 0x0000ff00, 0x0000ff88, 0xfff80000, 0x0000ff80, 0xff800000, 0x0000ff80, 0x0000f000,
    0xfff00000, 0x0000ff80, 0xff800000, 0x0000ff80, 0x0000f000, 0xfff00000, 0x0000ff88, 0xff880000,
    0x0000ff88, 0xfff80000, 0x0000ff88, 0xff880000, 0x0000ff88, 0xfff80000, 0x0000fff8, 0x0000fff8,
    0xfff00000, 0xfff00000, 0x0000f000, 0x0000ff00, 0x0000ff88, 0x0000fff8, 0x0000fff8, 0x0000f000,
    0x0000ff00, 0x0000fff0, 0x0000fff0, 0x0000ff00, 0x0000ff88, 0x0000fff8, 0x0000fff8, 0x0000f000,
    0x0000ff00, 0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000f000, 0x0000ff00, 0x0000ff88, 0x0000ff08,
    0x0000ff08, 0x0000f000, 0x0000ff00, 0x0000f000, 0x0000ff00, 0x0000f000, 0x0000ff00, 0x0000fff0,
    0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000fff0, 0x0000fff0,
    0x0000ff00, 0x0000fff0, 0x0000fff0, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ffff, 0x0000ffff,
    0xffffffff, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00,
    0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00,
    0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff00, 0x0000ff8f, 0xffff0000,
    0x0000ff00, 0x0000ff8f, 0xffff0000, 0x0000ff00, 0x0000ffff, 0x0000ffff, 0x0000ff80, 0xfff8ff8f,
    0xff00ff8f, 0x0000ff00, 0xfff8ff0f, 0xff00ff0f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff00,
    0xfff8ff0f, 0xff00ff0f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff00, 0xfff8ff0f, 0xff00ff0f,
    0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff00, 0xfff8ff0f, 0xff00ff0f, 0x0000ff80, 0xfff8ff8f,
    0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff80,
    0xfff8ff8f, 0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f,
    0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f, 0x0000ff80, 0xfff8ff8f,
    0xff00ff8f, 0x0000ff80, 0xfff8ff8f, 0xff00ff8f,
];

fn form_index(opcode: u32) -> Result<usize> {
    usize::try_from(
        opcode
            .checked_sub(1)
            .ok_or(Error::Malformed("H8/300 form opcode"))?,
    )
    .ok()
    .ok_or(Error::ValueOutOfRange("H8/300 form opcode"))
}

fn form_mask(opcode: u32) -> Result<u32> {
    FORM_MASKS
        .get(form_index(opcode)?)
        .copied()
        .ok_or(Error::Malformed("H8/300 form mask"))
}

fn form_value(def: &StaticInstructionDef) -> Result<u32> {
    match def.little {
        [first, second] => Ok(u32::from(u16::from_be_bytes([*first, *second]))),
        [first, second, third, fourth] => {
            Ok(u32::from_be_bytes([*first, *second, *third, *fourth]))
        }
        _ => Err(Error::Malformed("H8/300 instruction size")),
    }
}

fn word_from_bytes(bytes: &[u8], size: usize) -> Option<u32> {
    match bytes.get(..size)? {
        [first, second] => Some(u32::from(u16::from_be_bytes([*first, *second]))),
        [first, second, third, fourth] => {
            Some(u32::from_be_bytes([*first, *second, *third, *fourth]))
        }
        _ => None,
    }
}

fn bytes_from_word(word: u32, size: usize) -> Result<Vec<u8>> {
    match size {
        2 => {
            let word = u16::try_from(word)
                .ok()
                .ok_or(Error::ValueOutOfRange("H8/300 instruction word"))?;
            Ok(word.to_be_bytes().to_vec())
        }
        4 => Ok(word.to_be_bytes().to_vec()),
        _ => Err(Error::Malformed("H8/300 instruction size")),
    }
}

fn form_enabled(module: &AsmModule) -> Result<bool> {
    let Some(mode) = module.target().mode else {
        return Ok(true);
    };
    Ok(module.resolve(mode)? == "h8300")
}

fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    if !form_enabled(module)? {
        return Err(Error::Unsupported("H8/300 target mode"));
    }
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let mut recognized = false;
    let mut operand_error = None;
    for def in INSTRUCTIONS {
        if def.mnemonic != mnemonic || (instruction.opcode != 0 && instruction.opcode != def.opcode)
        {
            continue;
        }
        recognized = true;
        match encode_form(module, instruction, def) {
            Ok(bytes) => return Ok(bytes),
            Err(error @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                if operand_error.is_none() {
                    operand_error = Some(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    if recognized {
        Err(operand_error.unwrap_or(Error::Unsupported("H8/300 instruction operand form")))
    } else {
        Err(Error::Unsupported("H8/300 instruction encoding"))
    }
}

fn encode_form(
    module: &AsmModule,
    instruction: &Instruction,
    def: &StaticInstructionDef,
) -> Result<Vec<u8>> {
    let operands = form_operands(def.opcode)?;
    if instruction.operands.len() != operands.len() {
        return Err(Error::Unsupported("H8/300 instruction operand form"));
    }
    let mask = form_mask(def.opcode)?;
    let mut word = form_value(def)?;
    if word & !mask != 0 {
        return Err(Error::Malformed("H8/300 fixed instruction bits"));
    }
    let mut written = mask;
    for (operand, spec) in instruction.operands.iter().zip(operands) {
        encode_operand(module, operand, *spec, &mut word, &mut written)?;
    }
    // `form_value` has already rejected every size except two and four bytes.
    let complete_mask = if def.little.len() == 2 {
        u32::from(u16::MAX)
    } else {
        u32::MAX
    };
    if written != complete_mask {
        return Err(Error::Malformed("incomplete H8/300 operand layout"));
    }
    bytes_from_word(word, def.little.len())
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if !form_enabled(module)? {
        return Ok(None);
    }
    for def in INSTRUCTIONS {
        let size = def.little.len();
        let Some(word) = word_from_bytes(bytes, size) else {
            continue;
        };
        let mask = form_mask(def.opcode)?;
        if word & mask != form_value(def)? & mask {
            continue;
        }
        let Some(operands) = decode_operands(module, word, form_operands(def.opcode)?)? else {
            continue;
        };
        let mut instruction = Instruction::new(def.opcode, module.intern(def.mnemonic)?);
        instruction.features.push(module.intern("base")?);
        instruction.operands = operands;
        let encoding = bytes
            .get(..size)
            .ok_or(Error::Malformed("H8/300 instruction size"))?;
        instruction.encoding = Some(InstructionEncoding {
            bytes: encoding.to_vec(),
            canonical: true,
        });
        return Ok(Some((instruction, size)));
    }
    Ok(None)
}

fn decode_operands(
    module: &mut AsmModule,
    word: u32,
    specs: &[FormOperand],
) -> Result<Option<Vec<Operand>>> {
    let mut operands = Vec::with_capacity(specs.len());
    for spec in specs {
        match decode_operand(module, word, *spec) {
            Ok(operand) => operands.push(operand),
            Err(Error::Unsupported(_) | Error::ValueOutOfRange(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(operands))
}

fn low_mask(width: u8) -> Result<u32> {
    match width {
        1..=31 => Ok((1_u32 << width) - 1),
        32 => Ok(u32::MAX),
        _ => Err(Error::Malformed("H8/300 operand width")),
    }
}

fn insert_field(word: &mut u32, written: &mut u32, lsb: u8, width: u8, raw: u32) -> Result<()> {
    let mask = low_mask(width)?;
    if raw > mask || u32::from(lsb) + u32::from(width) > 32 {
        return Err(Error::ValueOutOfRange("H8/300 operand field"));
    }
    let positioned_mask = mask << lsb;
    if *written & positioned_mask != 0 {
        return Err(Error::Malformed("overlapping H8/300 operand field"));
    }
    *word |= raw << lsb;
    *written |= positioned_mask;
    Ok(())
}

fn extract_field(word: u32, lsb: u8, width: u8) -> Result<u32> {
    Ok((word >> lsb) & low_mask(width)?)
}

fn absolute_integer(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("relocatable H8/300 operand")),
    }
}

fn integer_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => absolute_integer(expr),
        _ => Err(Error::Unsupported("H8/300 integer operand")),
    }
}

fn checked_unsigned(value: i128, width: u8) -> Result<u32> {
    let value = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("H8/300 operand"))?;
    if value > low_mask(width)? {
        Err(Error::ValueOutOfRange("H8/300 operand"))
    } else {
        Ok(value)
    }
}

fn parse_register8(name: &str) -> Option<u8> {
    let bytes = name.as_bytes();
    if bytes.len() != 3 || !bytes.first().copied()?.eq_ignore_ascii_case(&b'r') {
        return None;
    }
    let number = bytes.get(1)?.checked_sub(b'0')?;
    if number > 7 {
        return None;
    }
    match bytes.get(2)?.to_ascii_lowercase() {
        b'h' => Some(number),
        b'l' => Some(number + 8),
        _ => None,
    }
}

fn parse_register16(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("sp") {
        return Some(7);
    }
    let bytes = name.as_bytes();
    if bytes.len() != 2 || !bytes.first().copied()?.eq_ignore_ascii_case(&b'r') {
        return None;
    }
    let number = bytes.get(1)?.checked_sub(b'0')?;
    (number <= 7).then_some(number)
}

fn register_selector(module: &AsmModule, register: &Register, byte: bool) -> Result<u8> {
    let name = module.resolve(register.name)?;
    let named = if byte {
        parse_register8(name)
    } else {
        parse_register16(name)
    };
    let indexed = register
        .index
        .map(|index| u8::try_from(index).map_err(|_| Error::ValueOutOfRange("H8/300 register")));
    let index = match (named, indexed.transpose()?) {
        (Some(named), Some(indexed)) if named != indexed => {
            return Err(Error::ValueOutOfRange(
                "H8/300 register name/index mismatch",
            ));
        }
        (Some(named), _) => named,
        (None, Some(indexed)) => indexed,
        (None, None) => return Err(Error::Unsupported("H8/300 register name")),
    };
    let maximum = if byte { 15 } else { 7 };
    if index > maximum {
        return Err(Error::ValueOutOfRange("H8/300 register"));
    }
    if let Some(class) = register.class {
        let expected = if byte { "gpr8" } else { "gpr16" };
        if module.resolve(class)? != expected {
            return Err(Error::Unsupported("H8/300 register class"));
        }
    }
    Ok(index)
}

fn register_operand(module: &AsmModule, operand: &Operand, byte: bool) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("H8/300 register operand"));
    };
    register_selector(module, register, byte)
}

fn control_register(module: &AsmModule, operand: &Operand) -> Result<()> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("H8/300 CCR operand"));
    };
    if !module.resolve(register.name)?.eq_ignore_ascii_case("ccr") {
        return Err(Error::Unsupported("H8/300 CCR operand"));
    }
    if register.index.is_some() {
        return Err(Error::ValueOutOfRange("H8/300 CCR index"));
    }
    if let Some(class) = register.class
        && module.resolve(class)? != "control"
    {
        return Err(Error::Unsupported("H8/300 CCR class"));
    }
    Ok(())
}

fn plain_memory(memory: &MemoryOperand) -> Result<()> {
    if memory.index.is_some() || memory.scale != 1 {
        Err(Error::Unsupported("H8/300 indexed memory operand"))
    } else {
        Ok(())
    }
}

fn memory_displacement(memory: &MemoryOperand) -> Result<i128> {
    memory
        .displacement
        .as_ref()
        .map(absolute_integer)
        .transpose()?
        .ok_or(Error::Unsupported("H8/300 memory displacement"))
}

fn encode_memory(
    module: &AsmModule,
    operand: &Operand,
    form: MemoryForm,
    word: &mut u32,
    written: &mut u32,
) -> Result<()> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("H8/300 memory operand"));
    };
    plain_memory(memory)?;
    match form {
        MemoryForm::Indirect { base_lsb } => {
            if memory.displacement.is_some() {
                return Err(Error::Unsupported("H8/300 indirect displacement"));
            }
            let base = memory
                .base
                .as_ref()
                .ok_or(Error::Unsupported("H8/300 indirect base"))?;
            insert_field(
                word,
                written,
                base_lsb,
                3,
                u32::from(register_selector(module, base, false)?),
            )
        }
        MemoryForm::Displacement16 { base_lsb } => {
            let base = memory
                .base
                .as_ref()
                .ok_or(Error::Unsupported("H8/300 displacement base"))?;
            let displacement = checked_unsigned(memory_displacement(memory)?, 16)?;
            let base = u32::from(register_selector(module, base, false)?);
            insert_field(word, written, base_lsb, 3, base)?;
            insert_field(word, written, 0, 16, displacement)
        }
        MemoryForm::Absolute8 { address_lsb } => {
            if memory.base.is_some() {
                return Err(Error::Unsupported("H8/300 absolute memory base"));
            }
            let address = memory_displacement(memory)?;
            if !(0xff00..=0xffff).contains(&address) {
                return Err(Error::ValueOutOfRange("H8/300 8-bit absolute address"));
            }
            let low = u32::try_from(address & 0xff)
                .ok()
                .ok_or(Error::ValueOutOfRange("H8/300 absolute address"))?;
            insert_field(word, written, address_lsb, 8, low)
        }
        MemoryForm::Absolute16 { address_lsb } => {
            if memory.base.is_some() {
                return Err(Error::Unsupported("H8/300 absolute memory base"));
            }
            let address = checked_unsigned(memory_displacement(memory)?, 16)?;
            insert_field(word, written, address_lsb, 16, address)
        }
    }
}

fn update_register<'a>(
    module: &AsmModule,
    operand: &'a Operand,
    expected: &str,
) -> Result<&'a Register> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("H8/300 update memory operand"));
    };
    if module.resolve(*kind)? != expected {
        return Err(Error::Unsupported("H8/300 update memory operand"));
    }
    let [Operand::Register(register)] = fields.as_slice() else {
        return Err(Error::Unsupported("H8/300 update memory operand"));
    };
    Ok(register)
}

fn memory_indirect_value(module: &AsmModule, operand: &Operand) -> Result<i128> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("H8/300 memory-indirect target"));
    };
    if module.resolve(*kind)? != "memory-indirect" {
        return Err(Error::Unsupported("H8/300 memory-indirect target"));
    }
    let [field] = fields.as_slice() else {
        return Err(Error::Unsupported("H8/300 memory-indirect target"));
    };
    integer_operand(field)
}

fn encode_operand(
    module: &AsmModule,
    operand: &Operand,
    spec: FormOperand,
    word: &mut u32,
    written: &mut u32,
) -> Result<()> {
    match spec {
        FormOperand::Register8(lsb) => insert_field(
            word,
            written,
            lsb,
            4,
            u32::from(register_operand(module, operand, true)?),
        ),
        FormOperand::Register16(lsb) => insert_field(
            word,
            written,
            lsb,
            3,
            u32::from(register_operand(module, operand, false)?),
        ),
        FormOperand::Immediate { lsb, width } => insert_field(
            word,
            written,
            lsb,
            width,
            checked_unsigned(integer_operand(operand)?, width)?,
        ),
        FormOperand::Literal(expected) => {
            if integer_operand(operand)? == expected {
                Ok(())
            } else {
                Err(Error::ValueOutOfRange("H8/300 literal operand"))
            }
        }
        FormOperand::Ccr => control_register(module, operand),
        FormOperand::Memory(form) => encode_memory(module, operand, form, word, written),
        FormOperand::PostIncrement(lsb) => {
            let register = update_register(module, operand, "post-increment")?;
            insert_field(
                word,
                written,
                lsb,
                3,
                u32::from(register_selector(module, register, false)?),
            )
        }
        FormOperand::PreDecrement(lsb) => {
            let register = update_register(module, operand, "pre-decrement")?;
            insert_field(
                word,
                written,
                lsb,
                3,
                u32::from(register_selector(module, register, false)?),
            )
        }
        FormOperand::Branch8 => {
            let displacement = integer_operand(operand)?;
            if !(-128..=126).contains(&displacement) || displacement & 1 != 0 {
                return Err(Error::ValueOutOfRange("H8/300 branch displacement"));
            }
            let signed = i8::try_from(displacement)
                .ok()
                .ok_or(Error::ValueOutOfRange("H8/300 branch displacement"))?;
            insert_field(word, written, 0, 8, u32::from(signed.cast_unsigned()))
        }
        FormOperand::DirectTarget16 => {
            let address = checked_unsigned(integer_operand(operand)?, 16)?;
            insert_field(word, written, 0, 16, address)
        }
        FormOperand::MemoryIndirect8 => insert_field(
            word,
            written,
            0,
            8,
            checked_unsigned(memory_indirect_value(module, operand)?, 8)?,
        ),
    }
}

fn decode_register8(module: &mut AsmModule, selector: u32) -> Result<Register> {
    let selector = u8::try_from(selector)
        .ok()
        .ok_or(Error::ValueOutOfRange("H8/300 byte register"))?;
    if selector > 15 {
        return Err(Error::ValueOutOfRange("H8/300 byte register"));
    }
    let name = if selector < 8 {
        format!("r{selector}h")
    } else {
        format!("r{}l", selector - 8)
    };
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("gpr8")?),
        index: Some(u16::from(selector)),
    })
}

fn decode_register16(module: &mut AsmModule, selector: u32) -> Result<Register> {
    let selector = u8::try_from(selector)
        .ok()
        .ok_or(Error::ValueOutOfRange("H8/300 word register"))?;
    if selector > 7 {
        return Err(Error::ValueOutOfRange("H8/300 word register"));
    }
    Ok(Register {
        name: module.intern(&format!("r{selector}"))?,
        class: Some(module.intern("gpr16")?),
        index: Some(u16::from(selector)),
    })
}

fn decoded_memory(module: &mut AsmModule, word: u32, form: MemoryForm) -> Result<Operand> {
    let memory = match form {
        MemoryForm::Indirect { base_lsb } => {
            let selector = extract_field(word, base_lsb, 3)?;
            let base = decode_register16(module, selector)?;
            MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: None,
            }
        }
        MemoryForm::Displacement16 { base_lsb } => {
            let selector = extract_field(word, base_lsb, 3)?;
            let base = decode_register16(module, selector)?;
            MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(i128::from(extract_field(word, 0, 16)?))),
            }
        }
        MemoryForm::Absolute8 { address_lsb } => MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(
                0xff00 + i128::from(extract_field(word, address_lsb, 8)?),
            )),
        },
        MemoryForm::Absolute16 { address_lsb } => {
            let address = extract_field(word, address_lsb, 16)?;
            MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(i128::from(address))),
            }
        }
    };
    Ok(Operand::Memory(memory))
}

fn decoded_update(module: &mut AsmModule, word: u32, lsb: u8, kind: &str) -> Result<Operand> {
    let selector = extract_field(word, lsb, 3)?;
    let register = decode_register16(module, selector)?;
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: vec![Operand::Register(register)],
    })
}

fn decode_operand(module: &mut AsmModule, word: u32, spec: FormOperand) -> Result<Operand> {
    match spec {
        FormOperand::Register8(lsb) => {
            let selector = extract_field(word, lsb, 4)?;
            decode_register8(module, selector).map(Operand::Register)
        }
        FormOperand::Register16(lsb) => {
            let selector = extract_field(word, lsb, 3)?;
            decode_register16(module, selector).map(Operand::Register)
        }
        FormOperand::Immediate { lsb, width } => Ok(Operand::Immediate(Expr::Integer(i128::from(
            extract_field(word, lsb, width)?,
        )))),
        FormOperand::Literal(value) => Ok(Operand::Immediate(Expr::Integer(value))),
        FormOperand::Ccr => Ok(Operand::Register(Register {
            name: module.intern("ccr")?,
            class: Some(module.intern("control")?),
            index: None,
        })),
        FormOperand::Memory(form) => decoded_memory(module, word, form),
        FormOperand::PostIncrement(lsb) => decoded_update(module, word, lsb, "post-increment"),
        FormOperand::PreDecrement(lsb) => decoded_update(module, word, lsb, "pre-decrement"),
        FormOperand::Branch8 => {
            let raw = u8::try_from(extract_field(word, 0, 8)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("H8/300 branch displacement"))?;
            let displacement = i128::from(raw.cast_signed());
            if displacement & 1 != 0 {
                return Err(Error::ValueOutOfRange("H8/300 branch displacement"));
            }
            Ok(Operand::Expression(Expr::Integer(displacement)))
        }
        FormOperand::DirectTarget16 => {
            let address = extract_field(word, 0, 16)?;
            Ok(Operand::Expression(Expr::Integer(i128::from(address))))
        }
        FormOperand::MemoryIndirect8 => Ok(Operand::TargetSpecific {
            kind: module.intern("memory-indirect")?,
            fields: vec![Operand::Expression(Expr::Integer(i128::from(
                extract_field(word, 0, 8)?,
            )))],
        }),
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "stable source-form indices are asserted by exhaustive table tests"
)]
mod tests {
    use super::*;
    use stratum_asm::{AsmTarget, InstructionEncoding};

    #[expect(
        clippy::expect_used,
        reason = "a failed test precondition should include the source error"
    )]
    fn must<T, E: core::fmt::Debug>(result: core::result::Result<T, E>) -> T {
        result.expect("H8/300 test result")
    }

    #[expect(
        clippy::expect_used,
        reason = "a missing value is an immediate test precondition failure"
    )]
    fn some<T>(value: Option<T>) -> T {
        value.expect("H8/300 test option")
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::H8300))
    }

    fn reg8(module: &mut AsmModule, selector: u8) -> Register {
        let name = if selector < 8 {
            format!("r{selector}h")
        } else {
            format!("r{}l", selector - 8)
        };
        Register {
            name: must(module.intern(&name)),
            class: Some(must(module.intern("gpr8"))),
            index: Some(u16::from(selector)),
        }
    }

    fn reg16(module: &mut AsmModule, selector: u8) -> Register {
        Register {
            name: must(module.intern(&format!("r{selector}"))),
            class: Some(must(module.intern("gpr16"))),
            index: Some(u16::from(selector)),
        }
    }

    fn ccr(module: &mut AsmModule) -> Operand {
        Operand::Register(Register {
            name: must(module.intern("ccr")),
            class: Some(must(module.intern("control"))),
            index: None,
        })
    }

    fn memory(base: Option<Register>, displacement: Option<i128>) -> Operand {
        Operand::Memory(MemoryOperand {
            base,
            index: None,
            scale: 1,
            displacement: displacement.map(Expr::Integer),
        })
    }

    fn update(module: &mut AsmModule, kind: &str, selector: u8) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: vec![Operand::Register(reg16(module, selector))],
        }
    }

    fn memory_indirect(module: &mut AsmModule, address: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern("memory-indirect")),
            fields: vec![Operand::Expression(Expr::Integer(address))],
        }
    }

    fn operand(module: &mut AsmModule, spec: FormOperand, maximum: bool) -> Operand {
        match spec {
            FormOperand::Register8(_) => {
                Operand::Register(reg8(module, if maximum { 15 } else { 0 }))
            }
            FormOperand::Register16(_) => {
                Operand::Register(reg16(module, if maximum { 7 } else { 0 }))
            }
            FormOperand::Immediate { width, .. } => Operand::Immediate(Expr::Integer(if maximum {
                i128::from(must(low_mask(width)))
            } else {
                0
            })),
            FormOperand::Literal(value) => Operand::Immediate(Expr::Integer(value)),
            FormOperand::Ccr => ccr(module),
            FormOperand::Memory(MemoryForm::Indirect { .. }) => {
                memory(Some(reg16(module, if maximum { 7 } else { 0 })), None)
            }
            FormOperand::Memory(MemoryForm::Displacement16 { .. }) => memory(
                Some(reg16(module, if maximum { 7 } else { 0 })),
                Some(if maximum { 0xffff } else { 0 }),
            ),
            FormOperand::Memory(MemoryForm::Absolute8 { .. }) => {
                memory(None, Some(if maximum { 0xffff } else { 0xff00 }))
            }
            FormOperand::Memory(MemoryForm::Absolute16 { .. }) => {
                memory(None, Some(if maximum { 0xffff } else { 0 }))
            }
            FormOperand::PostIncrement(_) => {
                update(module, "post-increment", if maximum { 7 } else { 0 })
            }
            FormOperand::PreDecrement(_) => {
                update(module, "pre-decrement", if maximum { 7 } else { 0 })
            }
            FormOperand::Branch8 => {
                Operand::Expression(Expr::Integer(if maximum { 126 } else { -128 }))
            }
            FormOperand::DirectTarget16 => {
                Operand::Expression(Expr::Integer(if maximum { 0xffff } else { 0 }))
            }
            FormOperand::MemoryIndirect8 => memory_indirect(module, if maximum { 0xff } else { 0 }),
        }
    }

    fn invalid_operand(module: &mut AsmModule, spec: FormOperand) -> Operand {
        match spec {
            FormOperand::Register8(_) => Operand::Register(Register {
                name: must(module.intern("bad8")),
                class: Some(must(module.intern("gpr8"))),
                index: Some(16),
            }),
            FormOperand::Register16(_) => Operand::Register(Register {
                name: must(module.intern("bad16")),
                class: Some(must(module.intern("gpr16"))),
                index: Some(8),
            }),
            FormOperand::Immediate { width, .. } => {
                Operand::Immediate(Expr::Integer(i128::from(must(low_mask(width))) + 1))
            }
            FormOperand::Literal(value) => Operand::Immediate(Expr::Integer(value + 1)),
            FormOperand::Ccr => Operand::Register(reg8(module, 0)),
            FormOperand::Memory(MemoryForm::Indirect { .. }) => {
                memory(Some(reg16(module, 0)), Some(1))
            }
            FormOperand::Memory(MemoryForm::Displacement16 { .. }) => {
                memory(Some(reg16(module, 0)), Some(0x1_0000))
            }
            FormOperand::Memory(MemoryForm::Absolute8 { .. }) => memory(None, Some(0xfeff)),
            FormOperand::Memory(MemoryForm::Absolute16 { .. }) => memory(None, Some(0x1_0000)),
            FormOperand::PostIncrement(_) => update(module, "post-increment", 8),
            FormOperand::PreDecrement(_) => update(module, "pre-decrement", 8),
            FormOperand::Branch8 => Operand::Expression(Expr::Integer(1)),
            FormOperand::DirectTarget16 => Operand::Expression(Expr::Integer(0x1_0000)),
            FormOperand::MemoryIndirect8 => memory_indirect(module, 0x100),
        }
    }

    fn zero_operand(module: &mut AsmModule, spec: FormOperand) -> Operand {
        if spec == FormOperand::Branch8 {
            Operand::Expression(Expr::Integer(0))
        } else {
            operand(module, spec, false)
        }
    }

    fn instruction(
        module: &mut AsmModule,
        def: &StaticInstructionDef,
        operands: Vec<Operand>,
    ) -> Instruction {
        let mut instruction = Instruction::new(def.opcode, must(module.intern(def.mnemonic)));
        instruction.operands = operands;
        instruction
    }

    #[test]
    fn all_156_forms_encode_and_round_trip_at_both_boundaries() {
        assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
        assert_eq!(FORM_MASKS.len(), INSTRUCTION_FORMS);
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend().metadata(), METADATA);

        for def in INSTRUCTIONS {
            for maximum in [false, true] {
                let mut module = module();
                let operands = must(form_operands(def.opcode))
                    .iter()
                    .map(|spec| operand(&mut module, *spec, maximum))
                    .collect();
                let instruction = instruction(&mut module, def, operands);
                let bytes = must(backend().encode_instruction(&module, &instruction));
                assert_eq!(bytes.len(), def.little.len(), "{}", def.opcode);

                let (decoded, used) = some(must(backend().decode_instruction(&mut module, &bytes)));
                assert_eq!(used, bytes.len(), "{}", def.opcode);
                assert_eq!(
                    must(backend().encode_instruction(&module, &decoded)),
                    bytes,
                    "{}",
                    def.opcode
                );
                assert_eq!(
                    decoded.encoding,
                    Some(InstructionEncoding {
                        bytes: bytes.clone(),
                        canonical: true,
                    })
                );
            }
        }
    }

    #[test]
    fn every_operand_rule_rejects_one_out_of_domain_value() {
        for def in INSTRUCTIONS {
            let specs = must(form_operands(def.opcode));
            for invalid_index in 0..specs.len() {
                let mut module = module();
                let mut operands = specs
                    .iter()
                    .map(|spec| operand(&mut module, *spec, false))
                    .collect::<Vec<_>>();
                operands[invalid_index] = invalid_operand(&mut module, specs[invalid_index]);
                let instruction = instruction(&mut module, def, operands);
                assert!(
                    backend().encode_instruction(&module, &instruction).is_err(),
                    "{} operand {invalid_index}",
                    def.opcode
                );
            }
        }
    }

    #[test]
    fn zero_values_match_every_manual_fixed_pattern() {
        for def in INSTRUCTIONS {
            let mut module = module();
            let operands = must(form_operands(def.opcode))
                .iter()
                .map(|spec| zero_operand(&mut module, *spec))
                .collect();
            let instruction = instruction(&mut module, def, operands);
            assert_eq!(
                must(backend().encode_instruction(&module, &instruction)),
                def.little,
                "{}",
                def.opcode
            );
            assert_eq!(must(form_value(def)) & !must(form_mask(def.opcode)), 0);
        }
    }

    #[test]
    fn manual_field_examples_cover_register_memory_bit_and_branch_layouts() {
        let mut module = module();

        let mov_imm_operands = vec![
            Operand::Immediate(Expr::Integer(0x5a)),
            Operand::Register(reg8(&mut module, 11)),
        ];
        let mov_imm = instruction(&mut module, &INSTRUCTIONS[0], mov_imm_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &mov_imm)),
            [0xfb, 0x5a]
        );

        let mov_word_operands = vec![
            Operand::Register(reg16(&mut module, 2)),
            Operand::Register(reg16(&mut module, 5)),
        ];
        let mov_word = instruction(&mut module, &INSTRUCTIONS[2], mov_word_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &mov_word)),
            [0x0d, 0x25]
        );

        let mov_displacement_operands = vec![
            memory(Some(reg16(&mut module, 2)), Some(0x1234)),
            Operand::Register(reg8(&mut module, 11)),
        ];
        let mov_displacement =
            instruction(&mut module, &INSTRUCTIONS[5], mov_displacement_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &mov_displacement)),
            [0x6e, 0x2b, 0x12, 0x34]
        );

        let absolute_short_operands = vec![
            memory(None, Some(0xff80)),
            Operand::Register(reg8(&mut module, 1)),
        ];
        let absolute_short = instruction(&mut module, &INSTRUCTIONS[7], absolute_short_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &absolute_short)),
            [0x21, 0x80]
        );

        let beq = instruction(
            &mut module,
            &INSTRUCTIONS[80],
            vec![Operand::Expression(Expr::Integer(-2))],
        );
        assert_eq!(
            must(backend().encode_instruction(&module, &beq)),
            [0x47, 0xfe]
        );

        let jump_operands = vec![Operand::Register(reg16(&mut module, 6))];
        let jump = instruction(&mut module, &INSTRUCTIONS[94], jump_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &jump)),
            [0x59, 0x60]
        );

        let bset_operands = vec![
            Operand::Immediate(Expr::Integer(3)),
            Operand::Register(reg8(&mut module, 10)),
        ];
        let bset = instruction(&mut module, &INSTRUCTIONS[102], bset_operands);
        assert_eq!(
            must(backend().encode_instruction(&module, &bset)),
            [0x70, 0x3a]
        );
    }

    #[test]
    fn aliases_decode_to_the_manual_primary_spelling() {
        let mut module = module();
        for (bytes, mnemonic) in [
            (&[0x6d, 0x70][..], "mov"),
            (&[0x6d, 0xf0], "mov"),
            (&[0x40, 0x00], "bra"),
            (&[0x41, 0x00], "brn"),
            (&[0x44, 0x00], "bcc"),
            (&[0x45, 0x00], "bcs"),
        ] {
            let (decoded, _) = some(must(backend().decode_instruction(&mut module, bytes)));
            assert_eq!(must(module.resolve(decoded.mnemonic)), mnemonic);
            assert_eq!(must(backend().encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn branch_alignment_address_low_bit_and_non_base_mode_follow_the_manual() {
        let mut module = module();
        assert!(must(backend().decode_instruction(&mut module, &[0x47, 0x01])).is_none());
        let odd_direct = [0x5a, 0x00, 0x00, 0x01];
        let (decoded, used) = some(must(backend().decode_instruction(&mut module, &odd_direct)));
        assert_eq!(used, odd_direct.len());
        assert_eq!(
            must(backend().encode_instruction(&module, &decoded)),
            odd_direct
        );

        let wrong_mode = must(module.intern("h8300h"));
        module.target_mut().mode = Some(wrong_mode);
        let nop = Instruction::new(71, must(module.intern("nop")));
        assert!(backend().encode_instruction(&module, &nop).is_err());
        assert!(must(backend().decode_instruction(&mut module, &[0x00, 0x00])).is_none());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "H8/300 defensive coverage spans the complete operand vocabulary"
    )]
    fn defensive_helpers_reject_malformed_and_inconsistent_operands() {
        let default_backend = core::hint::black_box(Backend::default());
        assert_eq!(default_backend.family(), IsaFamily::H8300);
        assert_eq!(default_backend.instruction_count(), INSTRUCTIONS.len());
        assert_eq!(default_backend.metadata().family, IsaFamily::H8300);
        assert!(form_operands(u32::MAX).is_err());
        let malformed_size = StaticInstructionDef {
            opcode: 1,
            mnemonic: "mov",
            operands: &[],
            little: &[0],
            big: None,
        };
        assert!(form_value(&malformed_size).is_err());
        assert_eq!(word_from_bytes(&[0; 3], 3), None);
        assert!(bytes_from_word(0, 3).is_err());
        assert_eq!(must(low_mask(32)), u32::MAX);
        assert!(low_mask(0).is_err());

        let mut word = 0_u32;
        let mut written = 0_u32;
        assert!(insert_field(&mut word, &mut written, 0, 4, 16).is_err());
        assert!(insert_field(&mut word, &mut written, 31, 2, 0).is_err());
        must(insert_field(&mut word, &mut written, 0, 4, 1));
        assert!(insert_field(&mut word, &mut written, 0, 4, 1).is_err());

        let mut module = module();
        let valid_operands = vec![
            Operand::Immediate(Expr::Integer(0)),
            Operand::Register(reg8(&mut module, 0)),
        ];
        let missing_operands = Instruction::new(1, must(module.intern("mov")));
        assert!(encode_form(&module, &missing_operands, &INSTRUCTIONS[0]).is_err());

        let fixed_bits = StaticInstructionDef {
            opcode: 1,
            mnemonic: "mov",
            operands: INSTRUCTIONS[0].operands,
            little: &[0xf0, 0x01],
            big: None,
        };
        let mut malformed = Instruction::new(1, must(module.intern("mov")));
        malformed.operands = valid_operands;
        assert!(encode_form(&module, &malformed, &fixed_bits).is_err());

        let incomplete = StaticInstructionDef {
            opcode: 1,
            mnemonic: "mov",
            operands: INSTRUCTIONS[0].operands,
            little: &[0x00, 0x00, 0xf0, 0x00],
            big: None,
        };
        assert!(encode_form(&module, &malformed, &incomplete).is_err());

        let mut sparse = AsmModule::new(AsmTarget::new(IsaFamily::H8300));
        let sparse_mnemonic = must(sparse.intern("mov"));
        let mut donor = AsmModule::new(AsmTarget::new(IsaFamily::H8300));
        let mut unresolved = stratum_asm::Symbol::default();
        for index in 0..16 {
            unresolved = must(donor.intern(&format!("donor-{index}")));
        }
        let mut propagated = Instruction::new(1, sparse_mnemonic);
        propagated.operands = vec![
            Operand::Immediate(Expr::Integer(0)),
            Operand::Register(Register {
                name: unresolved,
                class: None,
                index: None,
            }),
        ];
        assert!(encode_instruction(&sparse, &propagated).is_err());
        let unknown_instruction = Instruction::new(0, must(module.intern("unknown")));
        assert!(encode_instruction(&module, &unknown_instruction).is_err());

        assert!(absolute_integer(&Expr::Symbol(stratum_asm::Symbol::default())).is_err());
        assert!(integer_operand(&Operand::VectorLane(0)).is_err());
        assert_eq!(parse_register8("r8h"), None);
        assert_eq!(parse_register8("r0x"), None);
        assert_eq!(parse_register8("x0h"), None);
        assert_eq!(parse_register16("sp"), Some(7));
        assert_eq!(parse_register16("x0"), None);

        let gpr8 = must(module.intern("gpr8"));
        let wrong_class = must(module.intern("gpr16"));
        let r0h = must(module.intern("r0h"));
        let unknown = must(module.intern("unknown"));
        assert!(
            register_selector(
                &module,
                &Register {
                    name: r0h,
                    class: Some(gpr8),
                    index: Some(1),
                },
                true,
            )
            .is_err()
        );
        assert!(
            register_selector(
                &module,
                &Register {
                    name: unknown,
                    class: None,
                    index: Some(256),
                },
                true,
            )
            .is_err()
        );
        assert!(
            register_selector(
                &module,
                &Register {
                    name: unknown,
                    class: Some(gpr8),
                    index: None,
                },
                true,
            )
            .is_err()
        );
        assert!(
            register_selector(
                &module,
                &Register {
                    name: r0h,
                    class: Some(wrong_class),
                    index: Some(0),
                },
                true,
            )
            .is_err()
        );
        assert_eq!(
            must(register_selector(
                &module,
                &Register {
                    name: r0h,
                    class: None,
                    index: Some(0),
                },
                true,
            )),
            0
        );
        assert!(register_operand(&module, &Operand::VectorLane(0), true).is_err());

        assert!(control_register(&module, &Operand::VectorLane(0)).is_err());
        let ccr_name = must(module.intern("ccr"));
        let control = must(module.intern("control"));
        assert!(
            control_register(
                &module,
                &Operand::Register(Register {
                    name: ccr_name,
                    class: Some(control),
                    index: Some(0),
                }),
            )
            .is_err()
        );
        assert!(
            control_register(
                &module,
                &Operand::Register(Register {
                    name: ccr_name,
                    class: Some(wrong_class),
                    index: None,
                }),
            )
            .is_err()
        );
        must(control_register(
            &module,
            &Operand::Register(Register {
                name: ccr_name,
                class: None,
                index: None,
            }),
        ));

        let base = reg16(&mut module, 0);
        let indexed = MemoryOperand {
            base: Some(base),
            index: Some(base),
            scale: 2,
            displacement: None,
        };
        assert!(plain_memory(&indexed).is_err());
        let scaled = MemoryOperand {
            base: Some(base),
            index: None,
            scale: 2,
            displacement: None,
        };
        assert!(plain_memory(&scaled).is_err());
        assert!(
            memory_displacement(&MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: None,
            })
            .is_err()
        );
        assert!(
            memory_displacement(&MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: Some(Expr::Symbol(stratum_asm::Symbol::default())),
            })
            .is_err()
        );

        let mut word = 0_u32;
        let mut written = 0_u32;
        assert!(
            encode_memory(
                &module,
                &Operand::VectorLane(0),
                MemoryForm::Indirect { base_lsb: 0 },
                &mut word,
                &mut written,
            )
            .is_err()
        );
        let displacement = memory(Some(base), Some(0));
        must(encode_memory(
            &module,
            &displacement,
            MemoryForm::Displacement16 { base_lsb: 16 },
            &mut word,
            &mut written,
        ));
        for form in [
            MemoryForm::Absolute8 { address_lsb: 0 },
            MemoryForm::Absolute16 { address_lsb: 0 },
        ] {
            let with_base = memory(Some(base), Some(0xff00));
            assert!(encode_memory(&module, &with_base, form, &mut 0, &mut 0).is_err());
        }

        assert!(update_register(&module, &Operand::VectorLane(0), "post-increment").is_err());
        let wrong_kind = Operand::TargetSpecific {
            kind: must(module.intern("wrong-update")),
            fields: vec![Operand::Register(base)],
        };
        assert!(update_register(&module, &wrong_kind, "post-increment").is_err());
        let empty_update = Operand::TargetSpecific {
            kind: must(module.intern("post-increment")),
            fields: Vec::new(),
        };
        assert!(update_register(&module, &empty_update, "post-increment").is_err());

        assert!(memory_indirect_value(&module, &Operand::VectorLane(0)).is_err());
        let wrong_target = Operand::TargetSpecific {
            kind: must(module.intern("wrong-target")),
            fields: vec![Operand::Immediate(Expr::Integer(0))],
        };
        assert!(memory_indirect_value(&module, &wrong_target).is_err());
        let empty_target = Operand::TargetSpecific {
            kind: must(module.intern("memory-indirect")),
            fields: Vec::new(),
        };
        assert!(memory_indirect_value(&module, &empty_target).is_err());

        assert!(decode_register8(&mut module, 16).is_err());
        assert!(decode_register8(&mut module, 256).is_err());
        assert!(decode_register16(&mut module, 8).is_err());
        assert!(decode_register16(&mut module, 256).is_err());
        assert!(bytes_from_word(0x1_0000, 2).is_err());
        assert!(checked_unsigned(-1, 8).is_err());
        assert!(
            encode_operand(
                &module,
                &Operand::Expression(Expr::Integer(128)),
                FormOperand::Branch8,
                &mut 0,
                &mut 0,
            )
            .is_err()
        );
        assert!(
            encode_operand(
                &module,
                &Operand::Expression(Expr::Integer(-130)),
                FormOperand::Branch8,
                &mut 0,
                &mut 0,
            )
            .is_err()
        );
        let bad_mov = Instruction::new(0, must(module.intern("mov")));
        assert!(encode_instruction(&module, &bad_mov).is_err());
        assert!(matches!(
            must(decoded_memory(
                &mut module,
                0,
                MemoryForm::Indirect { base_lsb: 0 }
            )),
            Operand::Memory(_)
        ));
        assert!(matches!(
            must(decoded_memory(
                &mut module,
                0,
                MemoryForm::Displacement16 { base_lsb: 16 }
            )),
            Operand::Memory(_)
        ));
        assert!(matches!(
            must(decoded_update(&mut module, 0, 0, "post-increment")),
            Operand::TargetSpecific { .. }
        ));
        assert!(matches!(
            must(decode_operand(&mut module, 0, FormOperand::Register8(0))),
            Operand::Register(_)
        ));
        assert!(matches!(
            must(decode_operand(&mut module, 0, FormOperand::Register16(0))),
            Operand::Register(_)
        ));
        assert!(must(decode_operands(&mut module, 1, &[FormOperand::Branch8])).is_none());
        assert!(
            decode_operands(
                &mut module,
                0,
                &[FormOperand::Immediate { lsb: 0, width: 0 }],
            )
            .is_err()
        );
    }
}

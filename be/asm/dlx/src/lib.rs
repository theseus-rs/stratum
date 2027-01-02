#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};

const ALIASES: &[&str] = &["dlx"];
const MODES: &[&str] = &[];
const FEATURES: &[&str] = &["base", "fpu"];
const OPERAND_KINDS: &[&str] = &["branch", "immediate", "register", "memory"];

/// Number of instruction forms transcribed from the clean-room DLX specification.
pub const INSTRUCTION_FORMS: usize = 91;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (DLX neutral architecture facts; see docs/provenance/cleanroom/dlx.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 32-bit big-endian DLX ISA specification covering 91 structured I/R/J instruction forms",
    },
    TableProvenance {
        source: "Stratum first-party DLX backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained separately in docs/provenance/cleanroom/dlx.toml and docs/provenance/backends/families.json",
    },
];

/// Static dlx backend metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Dlx,
    aliases: ALIASES,
    modes: MODES,
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

const OPS_0: &[OperandKind] = &[OperandKind::Expression];

const OPS_NONE: &[OperandKind] = &[];

const OPS_2: &[OperandKind] = &[OperandKind::Immediate];

const OPS_3: &[OperandKind] = &[OperandKind::Register, OperandKind::Expression];

const OPS_4: &[OperandKind] = &[OperandKind::Register];

const OPS_5: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Immediate,
];

const OPS_6: &[OperandKind] = &[OperandKind::Register, OperandKind::Immediate];

const OPS_7: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Memory,
];

const OPS_8: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Register,
];

const OPS_9: &[OperandKind] = &[OperandKind::Register, OperandKind::Register];

const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "j",
        operands: OPS_0,
        little: &[0x08, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "jal",
        operands: OPS_0,
        little: &[0x0c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "rfe",
        operands: OPS_NONE,
        little: &[0x40, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "trap",
        operands: OPS_2,
        little: &[0x44, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "beqz",
        operands: OPS_3,
        little: &[0x10, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "bnez",
        operands: OPS_3,
        little: &[0x14, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "bfpt",
        operands: OPS_0,
        little: &[0x18, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "bfpf",
        operands: OPS_0,
        little: &[0x1c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "jr",
        operands: OPS_4,
        little: &[0x48, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "jalr",
        operands: OPS_4,
        little: &[0x4c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "addi",
        operands: OPS_5,
        little: &[0x20, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "addui",
        operands: OPS_5,
        little: &[0x24, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "subi",
        operands: OPS_5,
        little: &[0x28, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "subui",
        operands: OPS_5,
        little: &[0x2c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "andi",
        operands: OPS_5,
        little: &[0x30, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "ori",
        operands: OPS_5,
        little: &[0x34, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "xori",
        operands: OPS_5,
        little: &[0x38, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "seqi",
        operands: OPS_5,
        little: &[0x60, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "snei",
        operands: OPS_5,
        little: &[0x64, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "slti",
        operands: OPS_5,
        little: &[0x68, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "sgti",
        operands: OPS_5,
        little: &[0x6c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "slei",
        operands: OPS_5,
        little: &[0x70, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "sgei",
        operands: OPS_5,
        little: &[0x74, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "lhi",
        operands: OPS_6,
        little: &[0x3c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "slli",
        operands: OPS_5,
        little: &[0x50, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "srli",
        operands: OPS_5,
        little: &[0x58, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "srai",
        operands: OPS_5,
        little: &[0x5c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "lb",
        operands: OPS_7,
        little: &[0x80, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "lh",
        operands: OPS_7,
        little: &[0x84, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "lw",
        operands: OPS_7,
        little: &[0x8c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "lbu",
        operands: OPS_7,
        little: &[0x90, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "lhu",
        operands: OPS_7,
        little: &[0x94, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "lf",
        operands: OPS_7,
        little: &[0x98, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "ld",
        operands: OPS_7,
        little: &[0x9c, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "sb",
        operands: OPS_7,
        little: &[0xa0, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "sh",
        operands: OPS_7,
        little: &[0xa4, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "sw",
        operands: OPS_7,
        little: &[0xac, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "sf",
        operands: OPS_7,
        little: &[0xb8, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "sd",
        operands: OPS_7,
        little: &[0xbc, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "sll",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x04],
        big: None,
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "srl",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x06],
        big: None,
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "sra",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x07],
        big: None,
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "add",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x20],
        big: None,
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "addu",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x21],
        big: None,
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "sub",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x22],
        big: None,
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "subu",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x23],
        big: None,
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "and",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x24],
        big: None,
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "or",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x25],
        big: None,
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "xor",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x26],
        big: None,
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "seq",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x28],
        big: None,
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "sne",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x29],
        big: None,
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "slt",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x2a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "sgt",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x2b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "sle",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x2c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "sge",
        operands: OPS_8,
        little: &[0x00, 0x00, 0x00, 0x2d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "movi2s",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "movs2i",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x31],
        big: None,
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "movf",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x32],
        big: None,
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "movd",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x33],
        big: None,
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "movfp2i",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x34],
        big: None,
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "movi2fp",
        operands: OPS_9,
        little: &[0x00, 0x00, 0x00, 0x35],
        big: None,
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "addf",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "subf",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "multf",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x02],
        big: None,
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "divf",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x03],
        big: None,
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "addd",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x04],
        big: None,
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "subd",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "multd",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x06],
        big: None,
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "divd",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x07],
        big: None,
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "cvtf2d",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x08],
        big: None,
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "cvtf2i",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x09],
        big: None,
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "cvtd2f",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x0a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "cvtd2i",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x0b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "cvti2f",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x0c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "cvti2d",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x0d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "mult",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x0e],
        big: None,
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "div",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x0f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "multu",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x16],
        big: None,
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "divu",
        operands: OPS_8,
        little: &[0x04, 0x00, 0x00, 0x17],
        big: None,
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "eqf",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x10],
        big: None,
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "nef",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x11],
        big: None,
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "ltf",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x12],
        big: None,
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "gtf",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x13],
        big: None,
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "lef",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x14],
        big: None,
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "gef",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x15],
        big: None,
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "eqd",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x18],
        big: None,
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "ned",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x19],
        big: None,
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "ltd",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x1a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "gtd",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x1b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "led",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x1c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "ged",
        operands: OPS_9,
        little: &[0x04, 0x00, 0x00, 0x1d],
        big: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Feature {
    Base,
    Fpu,
}

impl Feature {
    const fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Fpu => "fpu",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterBank {
    Gpr,
    Fpr,
    Iar,
}

impl RegisterBank {
    const fn class_name(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::Fpr => "fpr",
            Self::Iar => "spr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegisterSpec {
    bank: RegisterBank,
    even: bool,
}

const GPR: RegisterSpec = RegisterSpec {
    bank: RegisterBank::Gpr,
    even: false,
};
const FPR: RegisterSpec = RegisterSpec {
    bank: RegisterBank::Fpr,
    even: false,
};
const FPR_PAIR: RegisterSpec = RegisterSpec {
    bank: RegisterBank::Fpr,
    even: true,
};
const IAR: RegisterSpec = RegisterSpec {
    bank: RegisterBank::Iar,
    even: false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmediateEncoding {
    Signed16,
    Unsigned16,
    Shift5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    None,
    Branch26,
    Unsigned26,
    BranchRegister16,
    Branch16,
    Register(RegisterSpec),
    RegisterRegisterImmediate(ImmediateEncoding),
    RegisterImmediate(ImmediateEncoding),
    Memory {
        data: RegisterSpec,
        store: bool,
    },
    ThreeRegisters {
        destination: RegisterSpec,
        source1: RegisterSpec,
        source2: RegisterSpec,
    },
    Move {
        destination: RegisterSpec,
        source: RegisterSpec,
    },
    Compare {
        source1: RegisterSpec,
        source2: RegisterSpec,
    },
}

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive opcode-to-form map is clearest as one match"
)]
const fn form_for(opcode: u32) -> Option<Form> {
    let form = match opcode {
        1 | 2 => Form::Branch26,
        3 => Form::None,
        4 => Form::Unsigned26,
        5 | 6 => Form::BranchRegister16,
        7 | 8 => Form::Branch16,
        9 | 10 => Form::Register(GPR),
        11 | 13 | 18..=23 => Form::RegisterRegisterImmediate(ImmediateEncoding::Signed16),
        12 | 14..=17 => Form::RegisterRegisterImmediate(ImmediateEncoding::Unsigned16),
        24 => Form::RegisterImmediate(ImmediateEncoding::Unsigned16),
        25..=27 => Form::RegisterRegisterImmediate(ImmediateEncoding::Shift5),
        28..=32 => Form::Memory {
            data: GPR,
            store: false,
        },
        33 => Form::Memory {
            data: FPR,
            store: false,
        },
        34 => Form::Memory {
            data: FPR_PAIR,
            store: false,
        },
        35..=37 => Form::Memory {
            data: GPR,
            store: true,
        },
        38 => Form::Memory {
            data: FPR,
            store: true,
        },
        39 => Form::Memory {
            data: FPR_PAIR,
            store: true,
        },
        40..=55 => Form::ThreeRegisters {
            destination: GPR,
            source1: GPR,
            source2: GPR,
        },
        56 => Form::Move {
            destination: IAR,
            source: GPR,
        },
        57 => Form::Move {
            destination: GPR,
            source: IAR,
        },
        58 => Form::Move {
            destination: FPR,
            source: FPR,
        },
        59 => Form::Move {
            destination: FPR_PAIR,
            source: FPR_PAIR,
        },
        60 | 71 => Form::Move {
            destination: GPR,
            source: FPR,
        },
        61 | 74 => Form::Move {
            destination: FPR,
            source: GPR,
        },
        62..=65 | 76..=79 => Form::ThreeRegisters {
            destination: FPR,
            source1: FPR,
            source2: FPR,
        },
        66..=69 => Form::ThreeRegisters {
            destination: FPR_PAIR,
            source1: FPR_PAIR,
            source2: FPR_PAIR,
        },
        70 => Form::Move {
            destination: FPR_PAIR,
            source: FPR,
        },
        72 => Form::Move {
            destination: FPR,
            source: FPR_PAIR,
        },
        73 => Form::Move {
            destination: GPR,
            source: FPR_PAIR,
        },
        75 => Form::Move {
            destination: FPR_PAIR,
            source: GPR,
        },
        80..=85 => Form::Compare {
            source1: FPR,
            source2: FPR,
        },
        86..=91 => Form::Compare {
            source1: FPR_PAIR,
            source2: FPR_PAIR,
        },
        _ => return None,
    };
    Some(form)
}

const fn required_feature(opcode: u32) -> Feature {
    match opcode {
        7 | 8 | 33 | 34 | 38 | 39 | 58..=91 => Feature::Fpu,
        _ => Feature::Base,
    }
}

const fn instruction_mask(opcode: u32) -> u32 {
    if opcode >= 40 {
        0xfc00_003f
    } else {
        0xfc00_0000
    }
}

fn base_word(definition: &StaticInstructionDef) -> Result<u32> {
    let bytes = definition
        .little
        .try_into()
        .or(Err(Error::Malformed("DLX instruction definition width")))?;
    Ok(u32::from_be_bytes(bytes))
}

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::Dlx {
        return Err(Error::Unsupported(
            "DLX backend used with another ISA family",
        ));
    }
    Ok(())
}

fn feature_enabled(module: &AsmModule, feature: Feature) -> Result<bool> {
    if feature == Feature::Base {
        return Ok(true);
    }
    for enabled in &module.target().features {
        if module.resolve(*enabled)? == feature.name() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn one_operand(operands: &[Operand]) -> Result<&Operand> {
    let [operand] = operands else {
        return Err(Error::Unsupported("DLX instruction operand form"));
    };
    Ok(operand)
}

fn two_operands(operands: &[Operand]) -> Result<(&Operand, &Operand)> {
    let [first, second] = operands else {
        return Err(Error::Unsupported("DLX instruction operand form"));
    };
    Ok((first, second))
}

fn three_operands(operands: &[Operand]) -> Result<(&Operand, &Operand, &Operand)> {
    let [first, second, third] = operands else {
        return Err(Error::Unsupported("DLX instruction operand form"));
    };
    Ok((first, second, third))
}

fn numbered_register(name: &str, prefix: u8) -> Option<u32> {
    let bytes = name.as_bytes();
    let (&first, digits) = bytes.split_first()?;
    if first.to_ascii_lowercase() != prefix || digits.is_empty() {
        return None;
    }
    if digits.len() > 1 && digits.first() == Some(&b'0') {
        return None;
    }
    let mut value = 0_u32;
    for digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(*digit - b'0'))?;
    }
    (value <= 31).then_some(value)
}

fn register_name_index(name: &str, bank: RegisterBank) -> Option<u32> {
    match bank {
        RegisterBank::Gpr => numbered_register(name, b'r'),
        RegisterBank::Fpr => numbered_register(name, b'f'),
        RegisterBank::Iar if name.eq_ignore_ascii_case("iar") => Some(1),
        RegisterBank::Iar => None,
    }
}

fn register_value(module: &AsmModule, operand: &Operand, spec: RegisterSpec) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("DLX register operand"));
    };
    if let Some(class) = register.class
        && !module
            .resolve(class)?
            .eq_ignore_ascii_case(spec.bank.class_name())
    {
        return Err(Error::Unsupported("DLX register class"));
    }
    let name_index = register_name_index(module.resolve(register.name)?, spec.bank)
        .ok_or(Error::ValueOutOfRange("DLX register"))?;
    if register
        .index
        .is_some_and(|index| u32::from(index) != name_index)
    {
        return Err(Error::Malformed("DLX register name/index mismatch"));
    }
    if spec.even && !name_index.is_multiple_of(2) {
        return Err(Error::ValueOutOfRange(
            "DLX double-precision FPR must be even",
        ));
    }
    Ok(name_index)
}

fn integer_expression(operand: &Operand, branch: bool) -> Result<&Expr> {
    match (branch, operand) {
        (true, Operand::Expression(expression)) | (false, Operand::Immediate(expression)) => {
            Ok(expression)
        }
        (true, _) => Err(Error::Unsupported("DLX branch operand")),
        (false, _) => Err(Error::Unsupported("DLX immediate operand")),
    }
}

fn concrete_integer(expression: &Expr, what: &'static str) -> Result<i128> {
    match expression {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn signed_field(value: i128, bits: u32, what: &'static str) -> Result<u32> {
    let minimum = -(1_i128 << (bits - 1));
    let maximum = (1_i128 << (bits - 1)) - 1;
    if !(minimum..=maximum).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let encoded = if value < 0 {
        value + (1_i128 << bits)
    } else {
        value
    };
    u32::try_from(encoded).or(Err(Error::ValueOutOfRange(what)))
}

fn unsigned_field(value: i128, bits: u32, what: &'static str) -> Result<u32> {
    let maximum = (1_i128 << bits) - 1;
    if !(0..=maximum).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    u32::try_from(value).or(Err(Error::ValueOutOfRange(what)))
}

fn immediate_value(operand: &Operand, encoding: ImmediateEncoding) -> Result<u32> {
    let value = concrete_integer(
        integer_expression(operand, false)?,
        "symbolic DLX immediate requires a fixup",
    )?;
    match encoding {
        ImmediateEncoding::Signed16 => signed_field(value, 16, "DLX signed 16-bit immediate"),
        ImmediateEncoding::Unsigned16 => unsigned_field(value, 16, "DLX unsigned 16-bit immediate"),
        ImmediateEncoding::Shift5 => unsigned_field(value, 5, "DLX shift amount"),
    }
}

fn branch_value(operand: &Operand, bits: u32) -> Result<u32> {
    let value = concrete_integer(
        integer_expression(operand, true)?,
        "symbolic DLX branch requires a fixup",
    )?;
    signed_field(value, bits, "DLX branch displacement")
}

fn memory_value(module: &AsmModule, operand: &Operand) -> Result<(u32, u32)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("DLX memory operand"));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported(
            "DLX base-plus-displacement memory operand",
        ));
    }
    let base = memory
        .base
        .as_ref()
        .ok_or(Error::Malformed("DLX memory operand has no base register"))?;
    let base_operand = Operand::Register(*base);
    let base = register_value(module, &base_operand, GPR)?;
    let displacement = memory
        .displacement
        .as_ref()
        .ok_or(Error::Malformed("DLX memory operand has no displacement"))?;
    let displacement = concrete_integer(
        displacement,
        "symbolic DLX memory displacement requires a fixup",
    )?;
    let displacement = signed_field(displacement, 16, "DLX memory displacement")?;
    Ok((base, displacement))
}

const fn insert(word: u32, value: u32, shift: u32) -> u32 {
    word | (value << shift)
}

fn encode_form(
    module: &AsmModule,
    definition: &StaticInstructionDef,
    operands: &[Operand],
) -> Result<u32> {
    let form = form_for(definition.opcode).ok_or(Error::Unsupported("DLX instruction form"))?;
    let mut word = base_word(definition)?;
    match form {
        Form::None => {
            if !operands.is_empty() {
                return Err(Error::Unsupported("DLX instruction operand form"));
            }
        }
        Form::Branch26 => {
            word = insert(word, branch_value(one_operand(operands)?, 26)?, 0);
        }
        Form::Unsigned26 => {
            let operand = one_operand(operands)?;
            let value = concrete_integer(
                integer_expression(operand, false)?,
                "symbolic DLX trap vector requires a fixup",
            )?;
            word = insert(word, unsigned_field(value, 26, "DLX trap vector")?, 0);
        }
        Form::BranchRegister16 => {
            let (register, branch) = two_operands(operands)?;
            word = insert(word, register_value(module, register, GPR)?, 21);
            word = insert(word, branch_value(branch, 16)?, 0);
        }
        Form::Branch16 => {
            word = insert(word, branch_value(one_operand(operands)?, 16)?, 0);
        }
        Form::Register(spec) => {
            word = insert(
                word,
                register_value(module, one_operand(operands)?, spec)?,
                21,
            );
        }
        Form::RegisterRegisterImmediate(encoding) => {
            let (destination, source, immediate) = three_operands(operands)?;
            word = insert(word, register_value(module, destination, GPR)?, 16);
            word = insert(word, register_value(module, source, GPR)?, 21);
            word = insert(word, immediate_value(immediate, encoding)?, 0);
        }
        Form::RegisterImmediate(encoding) => {
            let (destination, immediate) = two_operands(operands)?;
            word = insert(word, register_value(module, destination, GPR)?, 16);
            word = insert(word, immediate_value(immediate, encoding)?, 0);
        }
        Form::Memory { data, store } => {
            let (first, second) = two_operands(operands)?;
            let (data_operand, memory_operand) = if store {
                (second, first)
            } else {
                (first, second)
            };
            let (base, displacement) = memory_value(module, memory_operand)?;
            word = insert(word, register_value(module, data_operand, data)?, 16);
            word = insert(word, base, 21);
            word = insert(word, displacement, 0);
        }
        Form::ThreeRegisters {
            destination,
            source1,
            source2,
        } => {
            let (destination_operand, source1_operand, source2_operand) = three_operands(operands)?;
            word = insert(
                word,
                register_value(module, destination_operand, destination)?,
                11,
            );
            word = insert(word, register_value(module, source1_operand, source1)?, 21);
            word = insert(word, register_value(module, source2_operand, source2)?, 16);
        }
        Form::Move {
            destination,
            source,
        } => {
            let (destination_operand, source_operand) = two_operands(operands)?;
            word = insert(
                word,
                register_value(module, destination_operand, destination)?,
                11,
            );
            word = insert(word, register_value(module, source_operand, source)?, 21);
        }
        Form::Compare { source1, source2 } => {
            let (source1_operand, source2_operand) = two_operands(operands)?;
            word = insert(word, register_value(module, source1_operand, source1)?, 21);
            word = insert(word, register_value(module, source2_operand, source2)?, 16);
        }
    }
    Ok(word)
}

const fn field(word: u32, shift: u32, bits: u32) -> u32 {
    (word >> shift) & ((1_u32 << bits) - 1)
}

const fn sign_extend(value: u32, bits: u32) -> i128 {
    let shift = 128 - bits;
    ((value as i128) << shift) >> shift
}

fn register_encoding_valid(spec: RegisterSpec, index: u32) -> bool {
    (!spec.even || index.is_multiple_of(2)) && (spec.bank != RegisterBank::Iar || index == 1)
}

fn decoded_register_record(
    module: &mut AsmModule,
    spec: RegisterSpec,
    index: u32,
) -> Result<Register> {
    let name = match spec.bank {
        RegisterBank::Gpr => module.intern(&format!("r{index}"))?,
        RegisterBank::Fpr => module.intern(&format!("f{index}"))?,
        RegisterBank::Iar => module.intern("iar")?,
    };
    let class = module.intern(spec.bank.class_name())?;
    let index = u16::try_from(index).or(Err(Error::ValueOutOfRange("DLX register")))?;
    Ok(Register {
        name,
        class: Some(class),
        index: Some(index),
    })
}

fn decoded_register(module: &mut AsmModule, spec: RegisterSpec, index: u32) -> Result<Operand> {
    let register = decoded_register_record(module, spec, index)?;
    Ok(Operand::Register(register))
}

fn decoded_immediate(word: u32, encoding: ImmediateEncoding) -> Operand {
    let value = match encoding {
        ImmediateEncoding::Signed16 => sign_extend(field(word, 0, 16), 16),
        ImmediateEncoding::Unsigned16 => i128::from(field(word, 0, 16)),
        ImmediateEncoding::Shift5 => i128::from(field(word, 0, 5)),
    };
    Operand::Immediate(Expr::Integer(value))
}

fn decoded_branch(word: u32, bits: u32) -> Operand {
    Operand::Expression(Expr::Integer(sign_extend(field(word, 0, bits), bits)))
}

fn decoded_memory(module: &mut AsmModule, word: u32) -> Result<Operand> {
    let base = decoded_register_record(module, GPR, field(word, 21, 5))?;
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(sign_extend(field(word, 0, 16), 16))),
    }))
}

fn decode_form(
    module: &mut AsmModule,
    definition: &StaticInstructionDef,
    word: u32,
) -> Result<Option<Vec<Operand>>> {
    let form = form_for(definition.opcode).ok_or(Error::Unsupported("DLX instruction form"))?;
    let mut operands = Vec::new();
    match form {
        Form::None => {}
        Form::Branch26 => operands.push(decoded_branch(word, 26)),
        Form::Unsigned26 => operands.push(Operand::Immediate(Expr::Integer(i128::from(field(
            word, 0, 26,
        ))))),
        Form::BranchRegister16 => {
            let register = decoded_register(module, GPR, field(word, 21, 5))?;
            operands.push(register);
            operands.push(decoded_branch(word, 16));
        }
        Form::Branch16 => operands.push(decoded_branch(word, 16)),
        Form::Register(spec) => {
            let register = decoded_register(module, spec, field(word, 21, 5))?;
            operands.push(register);
        }
        Form::RegisterRegisterImmediate(encoding) => {
            let destination = decoded_register(module, GPR, field(word, 16, 5))?;
            let source = decoded_register(module, GPR, field(word, 21, 5))?;
            operands.push(destination);
            operands.push(source);
            operands.push(decoded_immediate(word, encoding));
        }
        Form::RegisterImmediate(encoding) => {
            let destination = decoded_register(module, GPR, field(word, 16, 5))?;
            operands.push(destination);
            operands.push(decoded_immediate(word, encoding));
        }
        Form::Memory { data, store } => {
            let data_index = field(word, 16, 5);
            if !register_encoding_valid(data, data_index) {
                return Ok(None);
            }
            let data = decoded_register(module, data, data_index)?;
            let memory = decoded_memory(module, word)?;
            if store {
                operands.push(memory);
                operands.push(data);
            } else {
                operands.push(data);
                operands.push(memory);
            }
        }
        Form::ThreeRegisters {
            destination,
            source1,
            source2,
        } => {
            let destination_index = field(word, 11, 5);
            let source1_index = field(word, 21, 5);
            let source2_index = field(word, 16, 5);
            if !register_encoding_valid(destination, destination_index)
                || !register_encoding_valid(source1, source1_index)
                || !register_encoding_valid(source2, source2_index)
            {
                return Ok(None);
            }
            let destination = decoded_register(module, destination, destination_index)?;
            let source1 = decoded_register(module, source1, source1_index)?;
            let source2 = decoded_register(module, source2, source2_index)?;
            operands.push(destination);
            operands.push(source1);
            operands.push(source2);
        }
        Form::Move {
            destination,
            source,
        } => {
            let destination_index = field(word, 11, 5);
            let source_index = field(word, 21, 5);
            if !register_encoding_valid(destination, destination_index)
                || !register_encoding_valid(source, source_index)
            {
                return Ok(None);
            }
            let destination = decoded_register(module, destination, destination_index)?;
            let source = decoded_register(module, source, source_index)?;
            operands.push(destination);
            operands.push(source);
        }
        Form::Compare { source1, source2 } => {
            let source1_index = field(word, 21, 5);
            let source2_index = field(word, 16, 5);
            if !register_encoding_valid(source1, source1_index)
                || !register_encoding_valid(source2, source2_index)
            {
                return Ok(None);
            }
            let source1 = decoded_register(module, source1, source1_index)?;
            let source2 = decoded_register(module, source2, source2_index)?;
            operands.push(source1);
            operands.push(source2);
        }
    }
    Ok(Some(operands))
}

/// Clean-room assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates a backend instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Dlx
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
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_target(module)?;
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let definition = INSTRUCTIONS
            .iter()
            .find(|definition| {
                definition.mnemonic == mnemonic
                    && (instruction.opcode == 0 || instruction.opcode == definition.opcode)
            })
            .ok_or(Error::Unsupported("DLX instruction encoding"))?;
        let feature = required_feature(definition.opcode);
        if !feature_enabled(module, feature)? {
            return Err(Error::Unsupported("DLX instruction requires fpu"));
        }
        Ok(encode_form(module, definition, &instruction.operands)?
            .to_be_bytes()
            .to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        ensure_target(module)?;
        let Some(bytes) = bytes.get(..4) else {
            return Ok(None);
        };
        let bytes_array = bytes
            .try_into()
            .or(Err(Error::Malformed("DLX instruction width")))?;
        let word = u32::from_be_bytes(bytes_array);
        for definition in INSTRUCTIONS {
            let mask = instruction_mask(definition.opcode);
            if word & mask != base_word(definition)? & mask {
                continue;
            }
            let feature = required_feature(definition.opcode);
            if !feature_enabled(module, feature)? {
                return Ok(None);
            }
            let Some(operands) = decode_form(module, definition, word)? else {
                return Ok(None);
            };
            let canonical = encode_form(module, definition, &operands)? == word;
            let mnemonic = module.intern(definition.mnemonic)?;
            let feature = module.intern(feature.name())?;
            let mut instruction = Instruction::new(definition.opcode, mnemonic);
            instruction.features.push(feature);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.to_vec(),
                canonical,
            });
            return Ok(Some((instruction, 4)));
        }
        Ok(None)
    }
}

/// Creates a backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use stratum_asm::AsmTarget;

    fn module(with_fpu: bool) -> AsmModule {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Dlx));
        if with_fpu {
            let feature = module.intern("fpu").unwrap();
            module.target_mut().add_feature(feature);
        }
        module
    }

    fn register_record(module: &mut AsmModule, spec: RegisterSpec, index: u32) -> Register {
        let name = match spec.bank {
            RegisterBank::Gpr => module.intern(&format!("r{index}")).unwrap(),
            RegisterBank::Fpr => module.intern(&format!("f{index}")).unwrap(),
            RegisterBank::Iar => module.intern("iar").unwrap(),
        };
        let class = module.intern(spec.bank.class_name()).unwrap();
        Register {
            name,
            class: Some(class),
            index: Some(u16::try_from(index).unwrap()),
        }
    }

    fn register(module: &mut AsmModule, spec: RegisterSpec, index: u32) -> Operand {
        Operand::Register(register_record(module, spec, index))
    }

    fn named_register(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        let name = module.intern(name).unwrap();
        let class = module.intern("gpr").unwrap();
        Operand::Register(Register {
            name,
            class: Some(class),
            index: Some(index),
        })
    }

    fn memory(module: &mut AsmModule, base: u32, displacement: i128) -> Operand {
        let base = register_record(module, GPR, base);
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(displacement)),
        })
    }

    fn instruction(
        module: &mut AsmModule,
        opcode: u32,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> Instruction {
        let mnemonic = module.intern(mnemonic).unwrap();
        let mut instruction = Instruction::new(opcode, mnemonic);
        instruction.operands = operands;
        instruction
    }

    fn sample_register(module: &mut AsmModule, spec: RegisterSpec, candidate: u32) -> Operand {
        let index = match spec.bank {
            RegisterBank::Iar => 1,
            _ if spec.even => candidate & !1,
            _ => candidate,
        };
        register(module, spec, index)
    }

    fn sample_operands(module: &mut AsmModule, form: Form) -> Vec<Operand> {
        match form {
            Form::None => Vec::new(),
            Form::Branch26 => vec![Operand::Expression(Expr::Integer(-17))],
            Form::Unsigned26 => vec![Operand::Immediate(Expr::Integer(23))],
            Form::BranchRegister16 => vec![
                register(module, GPR, 3),
                Operand::Expression(Expr::Integer(-9)),
            ],
            Form::Branch16 => vec![Operand::Expression(Expr::Integer(12))],
            Form::Register(spec) => vec![sample_register(module, spec, 5)],
            Form::RegisterRegisterImmediate(encoding) => {
                let immediate = match encoding {
                    ImmediateEncoding::Signed16 => -13,
                    ImmediateEncoding::Unsigned16 => 0xabcd,
                    ImmediateEncoding::Shift5 => 29,
                };
                vec![
                    register(module, GPR, 5),
                    register(module, GPR, 7),
                    Operand::Immediate(Expr::Integer(immediate)),
                ]
            }
            Form::RegisterImmediate(_) => {
                vec![
                    register(module, GPR, 5),
                    Operand::Immediate(Expr::Integer(0xabcd)),
                ]
            }
            Form::Memory { data, store } => {
                let data = sample_register(module, data, 6);
                let memory = memory(module, 9, -20);
                if store {
                    vec![memory, data]
                } else {
                    vec![data, memory]
                }
            }
            Form::ThreeRegisters {
                destination,
                source1,
                source2,
            } => vec![
                sample_register(module, destination, 4),
                sample_register(module, source1, 6),
                sample_register(module, source2, 8),
            ],
            Form::Move {
                destination,
                source,
            } => vec![
                sample_register(module, destination, 4),
                sample_register(module, source, 6),
            ],
            Form::Compare { source1, source2 } => vec![
                sample_register(module, source1, 6),
                sample_register(module, source2, 8),
            ],
        }
    }

    fn encode_named(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> Result<Vec<u8>> {
        let instruction = instruction(module, 0, mnemonic, operands);
        backend().encode_instruction(module, &instruction)
    }

    #[test]
    fn metadata_reports_the_clean_room_inventory() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Dlx);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.features, &["base", "fpu"]);
        for (index, definition) in INSTRUCTIONS.iter().enumerate() {
            assert_eq!(definition.opcode as usize, index + 1);
            assert!(form_for(definition.opcode).is_some());
        }
    }

    #[test]
    fn every_transcribed_form_round_trips_with_typed_operands() {
        let backend = backend();
        let mut module = module(true);
        for definition in INSTRUCTIONS {
            let form = form_for(definition.opcode).unwrap();
            let operands = sample_operands(&mut module, form);
            let instruction = instruction(
                &mut module,
                definition.opcode,
                definition.mnemonic,
                operands.clone(),
            );
            let bytes = backend.encode_instruction(&module, &instruction).unwrap();
            assert_eq!(bytes.len(), 4, "{}", definition.mnemonic);
            let (decoded, consumed) = backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 4);
            assert_eq!(decoded.opcode, definition.opcode);
            assert_eq!(
                module.resolve(decoded.mnemonic).unwrap(),
                definition.mnemonic
            );
            assert_eq!(decoded.operands, operands, "{}", definition.mnemonic);
            assert_eq!(
                module.resolve(*decoded.features.first().unwrap()).unwrap(),
                required_feature(definition.opcode).name()
            );
            assert!(decoded.encoding.as_ref().unwrap().canonical);
            assert_eq!(
                backend.encode_instruction(&module, &decoded).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn representative_words_place_every_operand_field() {
        let mut module = module(true);

        let operands = vec![
            register(&mut module, GPR, 5),
            register(&mut module, GPR, 6),
            Operand::Immediate(Expr::Integer(-7)),
        ];
        assert_eq!(
            encode_named(&mut module, "addi", operands).unwrap(),
            [0x20, 0xc5, 0xff, 0xf9]
        );

        let data = register(&mut module, GPR, 9);
        let address = memory(&mut module, 10, -12);
        assert_eq!(
            encode_named(&mut module, "lw", vec![data, address]).unwrap(),
            [0x8d, 0x49, 0xff, 0xf4]
        );

        let operands = vec![
            register(&mut module, FPR_PAIR, 4),
            register(&mut module, FPR_PAIR, 6),
            register(&mut module, FPR_PAIR, 8),
        ];
        assert_eq!(
            encode_named(&mut module, "addd", operands).unwrap(),
            [0x04, 0xc8, 0x20, 0x04]
        );

        let operands = vec![register(&mut module, IAR, 1), register(&mut module, GPR, 7)];
        assert_eq!(
            encode_named(&mut module, "movi2s", operands).unwrap(),
            [0x00, 0xe0, 0x08, 0x30]
        );

        let operands = vec![
            register(&mut module, GPR, 3),
            Operand::Expression(Expr::Integer(-4)),
        ];
        assert_eq!(
            encode_named(&mut module, "beqz", operands).unwrap(),
            [0x10, 0x60, 0xff, 0xfc]
        );
    }

    #[test]
    fn immediate_and_branch_boundaries_are_enforced() {
        let mut module = module(false);
        for value in [i128::from(i16::MIN), i128::from(i16::MAX)] {
            let operands = vec![
                register(&mut module, GPR, 1),
                register(&mut module, GPR, 2),
                Operand::Immediate(Expr::Integer(value)),
            ];
            assert!(encode_named(&mut module, "addi", operands).is_ok());
        }
        for value in [-32_769, 32_768] {
            let operands = vec![
                register(&mut module, GPR, 1),
                register(&mut module, GPR, 2),
                Operand::Immediate(Expr::Integer(value)),
            ];
            assert!(matches!(
                encode_named(&mut module, "addi", operands),
                Err(Error::ValueOutOfRange(_))
            ));
        }
        for value in [0, 65_535] {
            let operands = vec![
                register(&mut module, GPR, 1),
                register(&mut module, GPR, 2),
                Operand::Immediate(Expr::Integer(value)),
            ];
            assert!(encode_named(&mut module, "ori", operands).is_ok());
        }
        for value in [-1, 65_536] {
            let operands = vec![
                register(&mut module, GPR, 1),
                register(&mut module, GPR, 2),
                Operand::Immediate(Expr::Integer(value)),
            ];
            assert!(matches!(
                encode_named(&mut module, "ori", operands),
                Err(Error::ValueOutOfRange(_))
            ));
        }
        for value in [0, 31] {
            let operands = vec![
                register(&mut module, GPR, 1),
                register(&mut module, GPR, 2),
                Operand::Immediate(Expr::Integer(value)),
            ];
            assert!(encode_named(&mut module, "slli", operands).is_ok());
        }
        let operands = vec![
            register(&mut module, GPR, 1),
            register(&mut module, GPR, 2),
            Operand::Immediate(Expr::Integer(32)),
        ];
        assert!(matches!(
            encode_named(&mut module, "slli", operands),
            Err(Error::ValueOutOfRange(_))
        ));

        for value in [-(1_i128 << 25), (1_i128 << 25) - 1] {
            assert!(
                encode_named(
                    &mut module,
                    "j",
                    vec![Operand::Expression(Expr::Integer(value))]
                )
                .is_ok()
            );
        }
        for value in [-(1_i128 << 25) - 1, 1_i128 << 25] {
            assert!(matches!(
                encode_named(
                    &mut module,
                    "j",
                    vec![Operand::Expression(Expr::Integer(value))]
                ),
                Err(Error::ValueOutOfRange(_))
            ));
        }
        for value in [0, (1_i128 << 26) - 1] {
            assert!(
                encode_named(
                    &mut module,
                    "trap",
                    vec![Operand::Immediate(Expr::Integer(value))]
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn register_classes_indices_and_pairs_are_validated() {
        let mut module = module(true);
        let gpr_name = module.intern("r1").unwrap();
        let fpr_class = module.intern("fpr").unwrap();
        let wrong_class = Operand::Register(Register {
            name: gpr_name,
            class: Some(fpr_class),
            index: Some(1),
        });
        let operands = vec![
            wrong_class,
            register(&mut module, GPR, 2),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(matches!(
            encode_named(&mut module, "addi", operands),
            Err(Error::Unsupported(_))
        ));

        let gpr_class = module.intern("gpr").unwrap();
        let mismatch = Operand::Register(Register {
            name: gpr_name,
            class: Some(gpr_class),
            index: Some(2),
        });
        let operands = vec![
            mismatch,
            register(&mut module, GPR, 2),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(matches!(
            encode_named(&mut module, "addi", operands),
            Err(Error::Malformed(_))
        ));

        let r32 = module.intern("r32").unwrap();
        let outside_bank = Operand::Register(Register {
            name: r32,
            class: Some(gpr_class),
            index: Some(32),
        });
        let operands = vec![
            outside_bank,
            register(&mut module, GPR, 2),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(matches!(
            encode_named(&mut module, "addi", operands),
            Err(Error::ValueOutOfRange(_))
        ));

        let operands = vec![
            register(&mut module, FPR, 5),
            register(&mut module, FPR_PAIR, 6),
            register(&mut module, FPR_PAIR, 8),
        ];
        assert!(matches!(
            encode_named(&mut module, "addd", operands),
            Err(Error::ValueOutOfRange(_))
        ));

        let spr_class = module.intern("spr").unwrap();
        let psr_name = module.intern("psr").unwrap();
        let psr = Operand::Register(Register {
            name: psr_name,
            class: Some(spr_class),
            index: Some(0),
        });
        let source = register(&mut module, GPR, 2);
        assert!(matches!(
            encode_named(&mut module, "movi2s", vec![psr, source]),
            Err(Error::ValueOutOfRange(_))
        ));
    }

    #[test]
    fn memory_shape_and_displacement_are_validated() {
        let mut module = module(false);
        let data = register(&mut module, GPR, 3);
        let base = register_record(&mut module, GPR, 4);
        let index = register_record(&mut module, GPR, 5);

        let bad_index = Operand::Memory(MemoryOperand {
            base: Some(base),
            index: Some(index),
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data.clone(), bad_index]),
            Err(Error::Unsupported(_))
        ));

        let bad_scale = Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 2,
            displacement: Some(Expr::Integer(0)),
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data.clone(), bad_scale]),
            Err(Error::Unsupported(_))
        ));

        let no_base = Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data.clone(), no_base]),
            Err(Error::Malformed(_))
        ));

        let no_displacement = Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: None,
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data.clone(), no_displacement]),
            Err(Error::Malformed(_))
        ));

        let too_large = Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(32_768)),
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data.clone(), too_large]),
            Err(Error::ValueOutOfRange(_))
        ));

        let symbol = module.intern("address").unwrap();
        let symbolic = Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(symbol)),
        });
        assert!(matches!(
            encode_named(&mut module, "lw", vec![data, symbolic]),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn branches_require_concrete_expression_operands() {
        let mut module = module(false);
        let register = register(&mut module, GPR, 1);
        assert!(matches!(
            encode_named(
                &mut module,
                "beqz",
                vec![register.clone(), Operand::Immediate(Expr::Integer(4))]
            ),
            Err(Error::Unsupported(_))
        ));
        let symbol = module.intern("target").unwrap();
        assert!(matches!(
            encode_named(
                &mut module,
                "beqz",
                vec![register, Operand::Expression(Expr::Symbol(symbol))]
            ),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn malformed_operand_forms_are_rejected_without_partial_encoding() {
        let mut module = module(false);
        assert!(form_for(0).is_none());

        let unrelated = module.intern("unrelated").unwrap();
        module.target_mut().add_feature(unrelated);
        let fpu = module.intern("fpu").unwrap();
        module.target_mut().add_feature(fpu);
        assert!(feature_enabled(&module, Feature::Fpu).unwrap());

        assert!(matches!(
            encode_named(&mut module, "j", Vec::new()),
            Err(Error::Unsupported(_))
        ));
        let gpr = register(&mut module, GPR, 1);
        assert!(matches!(
            encode_named(&mut module, "beqz", vec![gpr.clone()]),
            Err(Error::Unsupported(_))
        ));
        let source = register(&mut module, GPR, 2);
        assert!(matches!(
            encode_named(&mut module, "addi", vec![gpr, source]),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            encode_named(
                &mut module,
                "rfe",
                vec![Operand::Immediate(Expr::Integer(0))]
            ),
            Err(Error::Unsupported(_))
        ));

        for (name, index) in [("q1", 1), ("r", 1), ("r01", 1), ("rX", 1)] {
            let invalid = named_register(&mut module, name, index);
            assert!(matches!(
                encode_named(&mut module, "jr", vec![invalid]),
                Err(Error::ValueOutOfRange(_))
            ));
        }
        assert!(matches!(
            encode_named(
                &mut module,
                "jr",
                vec![Operand::Immediate(Expr::Integer(1))]
            ),
            Err(Error::Unsupported(_))
        ));

        assert!(matches!(
            encode_named(
                &mut module,
                "trap",
                vec![Operand::Expression(Expr::Integer(1))]
            ),
            Err(Error::Unsupported(_))
        ));
        let symbol = module.intern("constant").unwrap();
        let destination = register(&mut module, GPR, 3);
        let source = register(&mut module, GPR, 4);
        assert!(matches!(
            encode_named(
                &mut module,
                "addi",
                vec![
                    destination,
                    source,
                    Operand::Immediate(Expr::Symbol(symbol))
                ]
            ),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            encode_named(
                &mut module,
                "trap",
                vec![Operand::Immediate(Expr::Symbol(symbol))]
            ),
            Err(Error::Unsupported(_))
        ));

        let data = register(&mut module, GPR, 5);
        assert!(matches!(
            encode_named(
                &mut module,
                "lw",
                vec![data, Operand::Immediate(Expr::Integer(0))]
            ),
            Err(Error::Unsupported(_))
        ));

        let odd_double_load: u32 = 0x9c00_0000 | (5 << 16);
        assert!(
            backend()
                .decode_instruction(&mut module, &odd_double_load.to_be_bytes())
                .unwrap()
                .is_none()
        );
        let odd_double_compare: u32 = 0x0400_0018 | (5 << 21) | (6 << 16);
        assert!(
            backend()
                .decode_instruction(&mut module, &odd_double_compare.to_be_bytes())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn fpu_forms_are_feature_gated() {
        let mut with_fpu = module(true);
        let operands = vec![
            register(&mut with_fpu, FPR, 2),
            register(&mut with_fpu, FPR, 4),
            register(&mut with_fpu, FPR, 6),
        ];
        let bytes = encode_named(&mut with_fpu, "addf", operands).unwrap();

        let mut without_fpu = module(false);
        let operands = vec![
            register(&mut without_fpu, FPR, 2),
            register(&mut without_fpu, FPR, 4),
            register(&mut without_fpu, FPR, 6),
        ];
        assert!(matches!(
            encode_named(&mut without_fpu, "addf", operands),
            Err(Error::Unsupported(_))
        ));
        assert!(
            backend()
                .decode_instruction(&mut without_fpu, &bytes)
                .unwrap()
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut with_fpu, &bytes)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn decoder_rejects_unknown_and_constraint_violating_words() {
        let mut module = module(true);
        assert!(
            backend()
                .decode_instruction(&mut module, &[0xfc, 0x00, 0x00, 0x00])
                .unwrap()
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut module, &[0x00, 0x00, 0x00])
                .unwrap()
                .is_none()
        );

        let odd_double_destination: u32 = 0x0400_0004 | (5 << 11) | (6 << 21) | (8 << 16);
        let odd_double_source1: u32 = 0x0400_0004 | (4 << 11) | (5 << 21) | (8 << 16);
        let odd_double_source2: u32 = 0x0400_0004 | (4 << 11) | (6 << 21) | (7 << 16);
        let odd_double_move_source: u32 = 0x0400_000a | (2 << 11) | (5 << 21);
        let odd_double_compare_rhs: u32 = 0x0400_0018 | (4 << 21) | (7 << 16);
        let psr_selector: u32 = 0x0000_0030 | (2 << 21);
        for invalid_word in [
            odd_double_destination,
            odd_double_source1,
            odd_double_source2,
            odd_double_move_source,
            odd_double_compare_rhs,
            psr_selector,
        ] {
            assert!(
                backend()
                    .decode_instruction(&mut module, &invalid_word.to_be_bytes())
                    .unwrap()
                    .is_none()
            );
        }

        let unclassified_r1 = Operand::Register(Register {
            name: module.intern("r1").unwrap(),
            class: None,
            index: Some(1),
        });
        assert_eq!(
            encode_named(&mut module, "jr", vec![unclassified_r1]).unwrap(),
            (0x4800_0000_u32 | (1 << 21)).to_be_bytes()
        );
    }

    #[test]
    fn decoder_marks_ignored_noncanonical_bits() {
        let mut module = module(false);
        let (rfe, _) = backend()
            .decode_instruction(&mut module, &[0x40, 0x00, 0x00, 0x01])
            .unwrap()
            .unwrap();
        assert!(!rfe.encoding.as_ref().unwrap().canonical);
        assert_eq!(
            backend().encode_instruction(&module, &rfe).unwrap(),
            [0x40, 0x00, 0x00, 0x00]
        );

        let (shift, _) = backend()
            .decode_instruction(&mut module, &[0x50, 0x00, 0x00, 0x21])
            .unwrap()
            .unwrap();
        assert_eq!(
            shift.operands.get(2),
            Some(&Operand::Immediate(Expr::Integer(1)))
        );
        assert!(!shift.encoding.as_ref().unwrap().canonical);
        assert_eq!(
            backend().encode_instruction(&module, &shift).unwrap(),
            [0x50, 0x00, 0x00, 0x01]
        );
    }

    #[test]
    fn shift_immediates_normalize_on_decode_and_check_range_on_encode() {
        let mut module = module(false);
        for (mnemonic, base) in [
            ("slli", 0x5165_0000_u32),
            ("srli", 0x5965_0000),
            ("srai", 0x5d65_0000),
        ] {
            for amount in 0..=31 {
                let canonical = base | amount;
                for upper in [0, 0x0020, 0x8000, 0xffe0] {
                    let word = canonical | upper;
                    let (mut shift, _) = backend()
                        .decode_instruction(&mut module, &word.to_be_bytes())
                        .unwrap()
                        .unwrap();
                    assert_eq!(module.resolve(shift.mnemonic).unwrap(), mnemonic);
                    assert_eq!(
                        shift.encoding.take().unwrap().canonical,
                        upper == 0,
                        "{word:#010x}"
                    );
                    assert_eq!(
                        shift.operands.get(2),
                        Some(&Operand::Immediate(Expr::Integer(i128::from(amount)))),
                        "{word:#010x}"
                    );
                    assert_eq!(
                        backend().encode_instruction(&module, &shift).unwrap(),
                        canonical.to_be_bytes(),
                        "{word:#010x}"
                    );
                }
            }

            let (mut shift, _) = backend()
                .decode_instruction(&mut module, &base.to_be_bytes())
                .unwrap()
                .unwrap();
            shift.encoding = None;
            for amount in [-1, 32, 33, 0x8000, 0xffff, 0x1_0000] {
                *shift.operands.get_mut(2).unwrap() = Operand::Immediate(Expr::Integer(amount));
                assert!(
                    backend().encode_instruction(&module, &shift).is_err(),
                    "{mnemonic} accepted {amount}"
                );
            }
        }
    }

    #[test]
    fn backend_rejects_a_module_for_another_family() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mips));
        let instruction = instruction(&mut module, 3, "rfe", Vec::new());
        assert!(matches!(
            backend().encode_instruction(&module, &instruction),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            backend().decode_instruction(&mut module, &[0x40, 0, 0, 0]),
            Err(Error::Unsupported(_))
        ));
    }
}

#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::{format, vec, vec::Vec};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const ALIASES: &[&str] = &["microblaze"];
const MODES: &[&str] = &[];
const FEATURES: &[&str] = &[
    "base",
    "hw-mul",
    "divider",
    "barrel-shift",
    "pattern-compare",
    "branch",
    "return",
    "interrupt",
    "break",
    "exception",
    "memory-barrier",
    "special-register",
    "special-register-64",
    "icache",
    "dcache",
    "dcache-writeback",
    "extended-address",
    "stream",
    "fpu-single",
    "fpu-double-64",
    "shift-immediate",
    "bit-field",
    "byte-swap",
    "reverse-load-store",
    "atomic",
    "atomic-64",
    "integer-64",
    "branch-64",
];
const OPERAND_KINDS: &[&str] = &["register", "immediate", "modifier"];

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "MicroBlaze Processor Reference Guide (UG984): Instruction Summary",
        license: "Public AMD technical documentation; copyright retained by AMD/Xilinx. Record metadata and derived facts only.",
        baseline: "2026.1 English, release date 2026-06-23",
    },
    TableProvenance {
        source: "MicroBlaze Processor Reference Guide (UG984): MicroBlaze 32-bit Instructions",
        license: "Public AMD technical documentation; copyright retained by AMD/Xilinx. Record metadata and derived facts only.",
        baseline: "2026.1 English, release date 2026-06-23",
    },
    TableProvenance {
        source: "MicroBlaze Processor Reference Guide (UG984): MicroBlaze 64-bit Instructions",
        license: "Public AMD technical documentation; copyright retained by AMD/Xilinx. Record metadata and derived facts only.",
        baseline: "2026.1 English, release date 2026-06-23",
    },
    TableProvenance {
        source: "Stratum first-party MicroBlaze backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Neutral source facts and validation evidence are maintained separately in docs/provenance",
    },
];

/// Static microblaze backend metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Microblaze,
    aliases: ALIASES,
    modes: MODES,
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: 270,
};

const OPS_0: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Register,
];

const OPS_1: &[OperandKind] = &[OperandKind::Register, OperandKind::Register];

const OPS_2: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Immediate,
];

const OPS_3: &[OperandKind] = &[OperandKind::Immediate];

const OPS_4: &[OperandKind] = &[OperandKind::Register];

const OPS_5: &[OperandKind] = &[OperandKind::Register, OperandKind::Immediate];

const OPS_6: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::TargetSpecific("modifier"),
];

const OPS_7: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Immediate,
    OperandKind::TargetSpecific("modifier"),
];

const OPS_8: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Immediate,
    OperandKind::Immediate,
];

const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "add",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "rsub",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x04],
        big: Some(&[0x04, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "addc",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x08],
        big: Some(&[0x08, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "rsubc",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x0c],
        big: Some(&[0x0c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "addk",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x10],
        big: Some(&[0x10, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "rsubk",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "addkc",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x18],
        big: Some(&[0x18, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "rsubkc",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x1c],
        big: Some(&[0x1c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "cmp",
        operands: OPS_0,
        little: &[0x01, 0x00, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x00, 0x01]),
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "cmpu",
        operands: OPS_0,
        little: &[0x03, 0x00, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x00, 0x03]),
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "mul",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x40],
        big: Some(&[0x40, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "mulh",
        operands: OPS_0,
        little: &[0x01, 0x00, 0x00, 0x40],
        big: Some(&[0x40, 0x00, 0x00, 0x01]),
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "mulhu",
        operands: OPS_0,
        little: &[0x03, 0x00, 0x00, 0x40],
        big: Some(&[0x40, 0x00, 0x00, 0x03]),
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "mulhsu",
        operands: OPS_0,
        little: &[0x02, 0x00, 0x00, 0x40],
        big: Some(&[0x40, 0x00, 0x00, 0x02]),
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "idiv",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x48],
        big: Some(&[0x48, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "idivu",
        operands: OPS_0,
        little: &[0x02, 0x00, 0x00, 0x48],
        big: Some(&[0x48, 0x00, 0x00, 0x02]),
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "bsrl",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "bsra",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "bsll",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "or",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x80],
        big: Some(&[0x80, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "and",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x84],
        big: Some(&[0x84, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "xor",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x88],
        big: Some(&[0x88, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "andn",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x8c],
        big: Some(&[0x8c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "pcmpbf",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0x80],
        big: Some(&[0x80, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "pcmpeq",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0x88],
        big: Some(&[0x88, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "pcmpne",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0x8c],
        big: Some(&[0x8c, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "sra",
        operands: OPS_1,
        little: &[0x01, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x01]),
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "src",
        operands: OPS_1,
        little: &[0x21, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x21]),
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "srl",
        operands: OPS_1,
        little: &[0x41, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x41]),
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "sext8",
        operands: OPS_1,
        little: &[0x60, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x60]),
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "sext16",
        operands: OPS_1,
        little: &[0x61, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x61]),
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "clz",
        operands: OPS_1,
        little: &[0xe0, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "addi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x20],
        big: Some(&[0x20, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "rsubi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x24],
        big: Some(&[0x24, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "addic",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x28],
        big: Some(&[0x28, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "rsubic",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x2c],
        big: Some(&[0x2c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "addik",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x30],
        big: Some(&[0x30, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "rsubik",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x34],
        big: Some(&[0x34, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "addikc",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x38],
        big: Some(&[0x38, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "rsubikc",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x3c],
        big: Some(&[0x3c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "muli",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x60],
        big: Some(&[0x60, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "ori",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xa0],
        big: Some(&[0xa0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "andi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xa4],
        big: Some(&[0xa4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "xori",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xa8],
        big: Some(&[0xa8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "andni",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xac],
        big: Some(&[0xac, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "imm",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x00, 0xb0],
        big: Some(&[0xb0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "lbu",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xc0],
        big: Some(&[0xc0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "lhu",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xc4],
        big: Some(&[0xc4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "lw",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "sb",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xd0],
        big: Some(&[0xd0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "sh",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xd4],
        big: Some(&[0xd4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "sw",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "lbui",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xe0],
        big: Some(&[0xe0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "lhui",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xe4],
        big: Some(&[0xe4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "lwi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xe8],
        big: Some(&[0xe8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "sbi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xf0],
        big: Some(&[0xf0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "shi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xf4],
        big: Some(&[0xf4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "swi",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xf8],
        big: Some(&[0xf8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "br",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x00, 0x98],
        big: Some(&[0x98, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "brd",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x10, 0x98],
        big: Some(&[0x98, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "brld",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x14, 0x98],
        big: Some(&[0x98, 0x14, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "bra",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x08, 0x98],
        big: Some(&[0x98, 0x08, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "brad",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x18, 0x98],
        big: Some(&[0x98, 0x18, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "brald",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x1c, 0x98],
        big: Some(&[0x98, 0x1c, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "brk",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x0c, 0x98],
        big: Some(&[0x98, 0x0c, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "beq",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9c],
        big: Some(&[0x9c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "bne",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9c],
        big: Some(&[0x9c, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "blt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9c],
        big: Some(&[0x9c, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "ble",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9c],
        big: Some(&[0x9c, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "bgt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9c],
        big: Some(&[0x9c, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "bge",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9c],
        big: Some(&[0x9c, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "beqd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9e],
        big: Some(&[0x9e, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "bned",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9e],
        big: Some(&[0x9e, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "bltd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9e],
        big: Some(&[0x9e, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "bled",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9e],
        big: Some(&[0x9e, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "bgtd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9e],
        big: Some(&[0x9e, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "bged",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9e],
        big: Some(&[0x9e, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "rtsd",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xb6],
        big: Some(&[0xb6, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "rtid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xb6],
        big: Some(&[0xb6, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "rtbd",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xb6],
        big: Some(&[0xb6, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "rted",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xb6],
        big: Some(&[0xb6, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "bri",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x00, 0xb8],
        big: Some(&[0xb8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "brid",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x10, 0xb8],
        big: Some(&[0xb8, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "brlid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x14, 0xb8],
        big: Some(&[0xb8, 0x14, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "brai",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x08, 0xb8],
        big: Some(&[0xb8, 0x08, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "braid",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x18, 0xb8],
        big: Some(&[0xb8, 0x18, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "bralid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x1c, 0xb8],
        big: Some(&[0xb8, 0x1c, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "brki",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x0c, 0xb8],
        big: Some(&[0xb8, 0x0c, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "beqi",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbc],
        big: Some(&[0xbc, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "bnei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbc],
        big: Some(&[0xbc, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "blti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbc],
        big: Some(&[0xbc, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 92,
        mnemonic: "blei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbc],
        big: Some(&[0xbc, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 93,
        mnemonic: "bgti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbc],
        big: Some(&[0xbc, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 94,
        mnemonic: "bgei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbc],
        big: Some(&[0xbc, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 95,
        mnemonic: "beqid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbe],
        big: Some(&[0xbe, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 96,
        mnemonic: "bneid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbe],
        big: Some(&[0xbe, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 97,
        mnemonic: "bltid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbe],
        big: Some(&[0xbe, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 98,
        mnemonic: "bleid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbe],
        big: Some(&[0xbe, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 99,
        mnemonic: "bgtid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbe],
        big: Some(&[0xbe, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 100,
        mnemonic: "bgeid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbe],
        big: Some(&[0xbe, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 101,
        mnemonic: "mbar",
        operands: OPS_3,
        little: &[0x04, 0x00, 0x02, 0xb8],
        big: Some(&[0xb8, 0x02, 0x00, 0x04]),
    },
    StaticInstructionDef {
        opcode: 102,
        mnemonic: "mts",
        operands: OPS_1,
        little: &[0x00, 0xc0, 0x00, 0x94],
        big: Some(&[0x94, 0x00, 0xc0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 103,
        mnemonic: "mtse",
        operands: OPS_1,
        little: &[0x00, 0xc0, 0x00, 0x95],
        big: Some(&[0x95, 0x00, 0xc0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 104,
        mnemonic: "mfs",
        operands: OPS_1,
        little: &[0x00, 0x80, 0x00, 0x94],
        big: Some(&[0x94, 0x00, 0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 105,
        mnemonic: "mfse",
        operands: OPS_1,
        little: &[0x00, 0x80, 0x08, 0x94],
        big: Some(&[0x94, 0x08, 0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 106,
        mnemonic: "msrclr",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x11, 0x94],
        big: Some(&[0x94, 0x11, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 107,
        mnemonic: "msrset",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x10, 0x94],
        big: Some(&[0x94, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 108,
        mnemonic: "wic",
        operands: OPS_1,
        little: &[0x68, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x68]),
    },
    StaticInstructionDef {
        opcode: 109,
        mnemonic: "wdc",
        operands: OPS_1,
        little: &[0x64, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x64]),
    },
    StaticInstructionDef {
        opcode: 110,
        mnemonic: "wdc.flush",
        operands: OPS_1,
        little: &[0x74, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x74]),
    },
    StaticInstructionDef {
        opcode: 111,
        mnemonic: "wdc.clear",
        operands: OPS_1,
        little: &[0x66, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x66]),
    },
    StaticInstructionDef {
        opcode: 112,
        mnemonic: "wdc.clear.ea",
        operands: OPS_1,
        little: &[0xe6, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0xe6]),
    },
    StaticInstructionDef {
        opcode: 113,
        mnemonic: "getd",
        operands: OPS_6,
        little: &[0x00, 0x00, 0x00, 0x4c],
        big: Some(&[0x4c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 114,
        mnemonic: "putd",
        operands: OPS_6,
        little: &[0x00, 0x04, 0x00, 0x4c],
        big: Some(&[0x4c, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 115,
        mnemonic: "cgetd",
        operands: OPS_6,
        little: &[0x00, 0x01, 0x00, 0x4c],
        big: Some(&[0x4c, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 116,
        mnemonic: "cputd",
        operands: OPS_6,
        little: &[0x00, 0x05, 0x00, 0x4c],
        big: Some(&[0x4c, 0x00, 0x05, 0x00]),
    },
    StaticInstructionDef {
        opcode: 117,
        mnemonic: "get",
        operands: OPS_7,
        little: &[0x00, 0x00, 0x00, 0x6c],
        big: Some(&[0x6c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 118,
        mnemonic: "put",
        operands: OPS_7,
        little: &[0x00, 0x80, 0x00, 0x6c],
        big: Some(&[0x6c, 0x00, 0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 119,
        mnemonic: "cget",
        operands: OPS_7,
        little: &[0x00, 0x20, 0x00, 0x6c],
        big: Some(&[0x6c, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 120,
        mnemonic: "cput",
        operands: OPS_7,
        little: &[0x00, 0xa0, 0x00, 0x6c],
        big: Some(&[0x6c, 0x00, 0xa0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 121,
        mnemonic: "fadd",
        operands: OPS_0,
        little: &[0x00, 0x00, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 122,
        mnemonic: "frsub",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 123,
        mnemonic: "fmul",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 124,
        mnemonic: "fdiv",
        operands: OPS_0,
        little: &[0x80, 0x01, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x01, 0x80]),
    },
    StaticInstructionDef {
        opcode: 125,
        mnemonic: "fcmp.un",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 126,
        mnemonic: "fcmp.lt",
        operands: OPS_0,
        little: &[0x10, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x10]),
    },
    StaticInstructionDef {
        opcode: 127,
        mnemonic: "fcmp.eq",
        operands: OPS_0,
        little: &[0x20, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x20]),
    },
    StaticInstructionDef {
        opcode: 128,
        mnemonic: "fcmp.le",
        operands: OPS_0,
        little: &[0x30, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x30]),
    },
    StaticInstructionDef {
        opcode: 129,
        mnemonic: "fcmp.gt",
        operands: OPS_0,
        little: &[0x40, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x40]),
    },
    StaticInstructionDef {
        opcode: 130,
        mnemonic: "fcmp.ne",
        operands: OPS_0,
        little: &[0x50, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x50]),
    },
    StaticInstructionDef {
        opcode: 131,
        mnemonic: "fcmp.ge",
        operands: OPS_0,
        little: &[0x60, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x60]),
    },
    StaticInstructionDef {
        opcode: 132,
        mnemonic: "flt",
        operands: OPS_1,
        little: &[0x80, 0x02, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x02, 0x80]),
    },
    StaticInstructionDef {
        opcode: 133,
        mnemonic: "fint",
        operands: OPS_1,
        little: &[0x00, 0x03, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 134,
        mnemonic: "fsqrt",
        operands: OPS_1,
        little: &[0x80, 0x03, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x03, 0x80]),
    },
    StaticInstructionDef {
        opcode: 135,
        mnemonic: "dadd",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 136,
        mnemonic: "drsub",
        operands: OPS_0,
        little: &[0x80, 0x04, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x04, 0x80]),
    },
    StaticInstructionDef {
        opcode: 137,
        mnemonic: "dmul",
        operands: OPS_0,
        little: &[0x00, 0x05, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x05, 0x00]),
    },
    StaticInstructionDef {
        opcode: 138,
        mnemonic: "ddiv",
        operands: OPS_0,
        little: &[0x80, 0x05, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x05, 0x80]),
    },
    StaticInstructionDef {
        opcode: 139,
        mnemonic: "dcmp.un",
        operands: OPS_0,
        little: &[0x00, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x00]),
    },
    StaticInstructionDef {
        opcode: 140,
        mnemonic: "dcmp.lt",
        operands: OPS_0,
        little: &[0x10, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x10]),
    },
    StaticInstructionDef {
        opcode: 141,
        mnemonic: "dcmp.eq",
        operands: OPS_0,
        little: &[0x20, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x20]),
    },
    StaticInstructionDef {
        opcode: 142,
        mnemonic: "dcmp.le",
        operands: OPS_0,
        little: &[0x30, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x30]),
    },
    StaticInstructionDef {
        opcode: 143,
        mnemonic: "dcmp.gt",
        operands: OPS_0,
        little: &[0x40, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x40]),
    },
    StaticInstructionDef {
        opcode: 144,
        mnemonic: "dcmp.ne",
        operands: OPS_0,
        little: &[0x50, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x50]),
    },
    StaticInstructionDef {
        opcode: 145,
        mnemonic: "dcmp.ge",
        operands: OPS_0,
        little: &[0x60, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x60]),
    },
    StaticInstructionDef {
        opcode: 146,
        mnemonic: "dbl",
        operands: OPS_1,
        little: &[0x80, 0x06, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x06, 0x80]),
    },
    StaticInstructionDef {
        opcode: 147,
        mnemonic: "dlong",
        operands: OPS_1,
        little: &[0x00, 0x07, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x07, 0x00]),
    },
    StaticInstructionDef {
        opcode: 148,
        mnemonic: "dsqrt",
        operands: OPS_1,
        little: &[0x80, 0x07, 0x00, 0x58],
        big: Some(&[0x58, 0x00, 0x07, 0x80]),
    },
    StaticInstructionDef {
        opcode: 149,
        mnemonic: "bsrli",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 150,
        mnemonic: "bsrai",
        operands: OPS_2,
        little: &[0x00, 0x02, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 151,
        mnemonic: "bslli",
        operands: OPS_2,
        little: &[0x00, 0x04, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 152,
        mnemonic: "bsefi",
        operands: OPS_8,
        little: &[0x00, 0x40, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x40, 0x00]),
    },
    StaticInstructionDef {
        opcode: 153,
        mnemonic: "bsifi",
        operands: OPS_8,
        little: &[0x00, 0x80, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 154,
        mnemonic: "swapb",
        operands: OPS_1,
        little: &[0xe0, 0x01, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x01, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 155,
        mnemonic: "swaph",
        operands: OPS_1,
        little: &[0xe2, 0x01, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x01, 0xe2]),
    },
    StaticInstructionDef {
        opcode: 156,
        mnemonic: "lbur",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xc0],
        big: Some(&[0xc0, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 157,
        mnemonic: "lbuea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xc0],
        big: Some(&[0xc0, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 158,
        mnemonic: "lhur",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xc4],
        big: Some(&[0xc4, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 159,
        mnemonic: "lhuea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xc4],
        big: Some(&[0xc4, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 160,
        mnemonic: "lwr",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 161,
        mnemonic: "lwx",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 162,
        mnemonic: "lwea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 163,
        mnemonic: "sbr",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xd0],
        big: Some(&[0xd0, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 164,
        mnemonic: "sbea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xd0],
        big: Some(&[0xd0, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 165,
        mnemonic: "shr",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xd4],
        big: Some(&[0xd4, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 166,
        mnemonic: "shea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xd4],
        big: Some(&[0xd4, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 167,
        mnemonic: "swr",
        operands: OPS_0,
        little: &[0x00, 0x02, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 168,
        mnemonic: "swx",
        operands: OPS_0,
        little: &[0x00, 0x04, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 169,
        mnemonic: "swea",
        operands: OPS_0,
        little: &[0x80, 0x00, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 170,
        mnemonic: "ll",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 171,
        mnemonic: "llr",
        operands: OPS_0,
        little: &[0x00, 0x03, 0x00, 0xc8],
        big: Some(&[0xc8, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 172,
        mnemonic: "sl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 173,
        mnemonic: "slr",
        operands: OPS_0,
        little: &[0x00, 0x03, 0x00, 0xd8],
        big: Some(&[0xd8, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 174,
        mnemonic: "addl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 175,
        mnemonic: "rsubl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x04],
        big: Some(&[0x04, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 176,
        mnemonic: "orl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x80],
        big: Some(&[0x80, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 177,
        mnemonic: "andl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x84],
        big: Some(&[0x84, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 178,
        mnemonic: "xorl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x88],
        big: Some(&[0x88, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 179,
        mnemonic: "andnl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x8c],
        big: Some(&[0x8c, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 180,
        mnemonic: "addlc",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x08],
        big: Some(&[0x08, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 181,
        mnemonic: "rsublc",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x0c],
        big: Some(&[0x0c, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 182,
        mnemonic: "addlk",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x10],
        big: Some(&[0x10, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 183,
        mnemonic: "rsublk",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 184,
        mnemonic: "addlkc",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x18],
        big: Some(&[0x18, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 185,
        mnemonic: "rsublkc",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x1c],
        big: Some(&[0x1c, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 186,
        mnemonic: "cmpl",
        operands: OPS_0,
        little: &[0x01, 0x01, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x01, 0x01]),
    },
    StaticInstructionDef {
        opcode: 187,
        mnemonic: "cmplu",
        operands: OPS_0,
        little: &[0x03, 0x01, 0x00, 0x14],
        big: Some(&[0x14, 0x00, 0x01, 0x03]),
    },
    StaticInstructionDef {
        opcode: 188,
        mnemonic: "bslrl",
        operands: OPS_0,
        little: &[0x00, 0x01, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 189,
        mnemonic: "bslra",
        operands: OPS_0,
        little: &[0x00, 0x03, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 190,
        mnemonic: "bslll",
        operands: OPS_0,
        little: &[0x00, 0x05, 0x00, 0x44],
        big: Some(&[0x44, 0x00, 0x05, 0x00]),
    },
    StaticInstructionDef {
        opcode: 191,
        mnemonic: "bslrli",
        operands: OPS_2,
        little: &[0x00, 0x20, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 192,
        mnemonic: "bslrai",
        operands: OPS_2,
        little: &[0x00, 0x22, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x22, 0x00]),
    },
    StaticInstructionDef {
        opcode: 193,
        mnemonic: "bsllli",
        operands: OPS_2,
        little: &[0x00, 0x24, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x24, 0x00]),
    },
    StaticInstructionDef {
        opcode: 194,
        mnemonic: "bslefi",
        operands: OPS_8,
        little: &[0x00, 0x60, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x60, 0x00]),
    },
    StaticInstructionDef {
        opcode: 195,
        mnemonic: "bslifi",
        operands: OPS_8,
        little: &[0x00, 0xa0, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0xa0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 196,
        mnemonic: "addli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0x68],
        big: Some(&[0x68, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 197,
        mnemonic: "rsubli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x01, 0x68],
        big: Some(&[0x68, 0x01, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 198,
        mnemonic: "addlic",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x02, 0x68],
        big: Some(&[0x68, 0x02, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 199,
        mnemonic: "rsublic",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x03, 0x68],
        big: Some(&[0x68, 0x03, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 200,
        mnemonic: "addlik",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x04, 0x68],
        big: Some(&[0x68, 0x04, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 201,
        mnemonic: "rsublik",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x05, 0x68],
        big: Some(&[0x68, 0x05, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 202,
        mnemonic: "addlikc",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x06, 0x68],
        big: Some(&[0x68, 0x06, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 203,
        mnemonic: "rsublikc",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x07, 0x68],
        big: Some(&[0x68, 0x07, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 204,
        mnemonic: "orli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x10, 0x68],
        big: Some(&[0x68, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 205,
        mnemonic: "andli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x11, 0x68],
        big: Some(&[0x68, 0x11, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 206,
        mnemonic: "xorli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x12, 0x68],
        big: Some(&[0x68, 0x12, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 207,
        mnemonic: "andnli",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x13, 0x68],
        big: Some(&[0x68, 0x13, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 208,
        mnemonic: "imml",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x00, 0xb2],
        big: Some(&[0xb2, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 209,
        mnemonic: "lli",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xec],
        big: Some(&[0xec, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 210,
        mnemonic: "sli",
        operands: OPS_2,
        little: &[0x00, 0x00, 0x00, 0xfc],
        big: Some(&[0xfc, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 211,
        mnemonic: "sextl8",
        operands: OPS_1,
        little: &[0x60, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x60]),
    },
    StaticInstructionDef {
        opcode: 212,
        mnemonic: "sextl16",
        operands: OPS_1,
        little: &[0x61, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x61]),
    },
    StaticInstructionDef {
        opcode: 213,
        mnemonic: "sextl32",
        operands: OPS_1,
        little: &[0x62, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x62]),
    },
    StaticInstructionDef {
        opcode: 214,
        mnemonic: "srla",
        operands: OPS_1,
        little: &[0x01, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x01]),
    },
    StaticInstructionDef {
        opcode: 215,
        mnemonic: "srlc",
        operands: OPS_1,
        little: &[0x21, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x21]),
    },
    StaticInstructionDef {
        opcode: 216,
        mnemonic: "srll",
        operands: OPS_1,
        little: &[0x41, 0x00, 0x00, 0x90],
        big: Some(&[0x90, 0x00, 0x00, 0x41]),
    },
    StaticInstructionDef {
        opcode: 217,
        mnemonic: "brea",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x00, 0x98],
        big: Some(&[0x98, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 218,
        mnemonic: "bread",
        operands: OPS_4,
        little: &[0x00, 0x00, 0x10, 0x98],
        big: Some(&[0x98, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 219,
        mnemonic: "breald",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x14, 0x98],
        big: Some(&[0x98, 0x14, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 220,
        mnemonic: "breai",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x00, 0xb8],
        big: Some(&[0xb8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 221,
        mnemonic: "breaid",
        operands: OPS_3,
        little: &[0x00, 0x00, 0x10, 0xb8],
        big: Some(&[0xb8, 0x10, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 222,
        mnemonic: "brealid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x14, 0xb8],
        big: Some(&[0xb8, 0x14, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 223,
        mnemonic: "beaeq",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9c],
        big: Some(&[0x9c, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 224,
        mnemonic: "beane",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9c],
        big: Some(&[0x9c, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 225,
        mnemonic: "bealt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9c],
        big: Some(&[0x9c, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 226,
        mnemonic: "beale",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9c],
        big: Some(&[0x9c, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 227,
        mnemonic: "beagt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9c],
        big: Some(&[0x9c, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 228,
        mnemonic: "beage",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9c],
        big: Some(&[0x9c, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 229,
        mnemonic: "beaeqd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9e],
        big: Some(&[0x9e, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 230,
        mnemonic: "beaned",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9e],
        big: Some(&[0x9e, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 231,
        mnemonic: "bealtd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9e],
        big: Some(&[0x9e, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 232,
        mnemonic: "bealed",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9e],
        big: Some(&[0x9e, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 233,
        mnemonic: "beagtd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9e],
        big: Some(&[0x9e, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 234,
        mnemonic: "beaged",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9e],
        big: Some(&[0x9e, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 235,
        mnemonic: "beaeqi",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbc],
        big: Some(&[0xbc, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 236,
        mnemonic: "beanei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbc],
        big: Some(&[0xbc, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 237,
        mnemonic: "bealti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbc],
        big: Some(&[0xbc, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 238,
        mnemonic: "bealei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbc],
        big: Some(&[0xbc, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 239,
        mnemonic: "beagti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbc],
        big: Some(&[0xbc, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 240,
        mnemonic: "beagei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbc],
        big: Some(&[0xbc, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 241,
        mnemonic: "beaeqid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbe],
        big: Some(&[0xbe, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 242,
        mnemonic: "beaneid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbe],
        big: Some(&[0xbe, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 243,
        mnemonic: "bealtid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbe],
        big: Some(&[0xbe, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 244,
        mnemonic: "bealeid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbe],
        big: Some(&[0xbe, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 245,
        mnemonic: "beagtid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbe],
        big: Some(&[0xbe, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 246,
        mnemonic: "beageid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbe],
        big: Some(&[0xbe, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 247,
        mnemonic: "bealeq",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9d],
        big: Some(&[0x9d, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 248,
        mnemonic: "bealne",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9d],
        big: Some(&[0x9d, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 249,
        mnemonic: "beallt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9d],
        big: Some(&[0x9d, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 250,
        mnemonic: "bealle",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9d],
        big: Some(&[0x9d, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 251,
        mnemonic: "bealgt",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9d],
        big: Some(&[0x9d, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 252,
        mnemonic: "bealge",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9d],
        big: Some(&[0x9d, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 253,
        mnemonic: "bealeqd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x00, 0x9f],
        big: Some(&[0x9f, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 254,
        mnemonic: "bealned",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x20, 0x9f],
        big: Some(&[0x9f, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 255,
        mnemonic: "bealltd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x40, 0x9f],
        big: Some(&[0x9f, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 256,
        mnemonic: "bealled",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x60, 0x9f],
        big: Some(&[0x9f, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 257,
        mnemonic: "bealgtd",
        operands: OPS_1,
        little: &[0x00, 0x00, 0x80, 0x9f],
        big: Some(&[0x9f, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 258,
        mnemonic: "bealged",
        operands: OPS_1,
        little: &[0x00, 0x00, 0xa0, 0x9f],
        big: Some(&[0x9f, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 259,
        mnemonic: "bealeqi",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbd],
        big: Some(&[0xbd, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 260,
        mnemonic: "bealnei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbd],
        big: Some(&[0xbd, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 261,
        mnemonic: "beallti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbd],
        big: Some(&[0xbd, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 262,
        mnemonic: "beallei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbd],
        big: Some(&[0xbd, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 263,
        mnemonic: "bealgti",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbd],
        big: Some(&[0xbd, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 264,
        mnemonic: "bealgei",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbd],
        big: Some(&[0xbd, 0xa0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 265,
        mnemonic: "bealeqid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x00, 0xbf],
        big: Some(&[0xbf, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 266,
        mnemonic: "bealneid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x20, 0xbf],
        big: Some(&[0xbf, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 267,
        mnemonic: "bealltid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x40, 0xbf],
        big: Some(&[0xbf, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 268,
        mnemonic: "bealleid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x60, 0xbf],
        big: Some(&[0xbf, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 269,
        mnemonic: "bealgtid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0x80, 0xbf],
        big: Some(&[0xbf, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 270,
        mnemonic: "bealgeid",
        operands: OPS_5,
        little: &[0x00, 0x00, 0xa0, 0xbf],
        big: Some(&[0xbf, 0xa0, 0x00, 0x00]),
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarKind {
    GeneralRegister,
    LongRegister,
    SpecialRegister,
    SignedImmediate,
    UnsignedImmediate,
    Modifier,
}

#[derive(Debug, Clone, Copy)]
struct Field {
    kind: ScalarKind,
    slices: &'static [FieldSlice],
}

#[derive(Debug, Clone, Copy)]
struct FieldSlice {
    instruction_lsb: u8,
    value_lsb: u8,
    width: u8,
}

const RD_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 21,
    value_lsb: 0,
    width: 5,
}];
const RA_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 16,
    value_lsb: 0,
    width: 5,
}];
const RB_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 11,
    value_lsb: 0,
    width: 5,
}];
const SPECIAL_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 14,
}];
const IMM16_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 16,
}];
const MBAR_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 21,
    value_lsb: 0,
    width: 5,
}];
const IMM15_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 15,
}];
const FSL_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 4,
}];
const IMM5_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 5,
}];
const WIDTH32_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 6,
    value_lsb: 0,
    width: 5,
}];
const WIDTH64_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 6,
    value_lsb: 0,
    width: 6,
}];
const SHIFT64_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 6,
}];
const IMML_BITS: &[FieldSlice] = &[FieldSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 24,
}];
const GET_MODIFIER_BITS: &[FieldSlice] = &[
    FieldSlice {
        instruction_lsb: 14,
        value_lsb: 3,
        width: 1,
    },
    FieldSlice {
        instruction_lsb: 10,
        value_lsb: 0,
        width: 3,
    },
];
const PUT_MODIFIER_BITS: &[FieldSlice] = &[
    FieldSlice {
        instruction_lsb: 14,
        value_lsb: 2,
        width: 1,
    },
    FieldSlice {
        instruction_lsb: 11,
        value_lsb: 0,
        width: 2,
    },
];
const GETD_MODIFIER_BITS: &[FieldSlice] = &[
    FieldSlice {
        instruction_lsb: 9,
        value_lsb: 3,
        width: 1,
    },
    FieldSlice {
        instruction_lsb: 5,
        value_lsb: 0,
        width: 3,
    },
];
const PUTD_MODIFIER_BITS: &[FieldSlice] = &[
    FieldSlice {
        instruction_lsb: 9,
        value_lsb: 2,
        width: 1,
    },
    FieldSlice {
        instruction_lsb: 6,
        value_lsb: 0,
        width: 2,
    },
];

const fn field(kind: ScalarKind, slices: &'static [FieldSlice]) -> Field {
    Field { kind, slices }
}

const RD: Field = field(ScalarKind::GeneralRegister, RD_BITS);
const LONG_RD: Field = field(ScalarKind::LongRegister, RD_BITS);
const RA: Field = field(ScalarKind::GeneralRegister, RA_BITS);
const LONG_RA: Field = field(ScalarKind::LongRegister, RA_BITS);
const RB: Field = field(ScalarKind::GeneralRegister, RB_BITS);
const SPECIAL: Field = field(ScalarKind::SpecialRegister, SPECIAL_BITS);
const SIGNED_IMM16: Field = field(ScalarKind::SignedImmediate, IMM16_BITS);
const UNSIGNED_IMM16: Field = field(ScalarKind::UnsignedImmediate, IMM16_BITS);
const MBAR_IMM: Field = field(ScalarKind::UnsignedImmediate, MBAR_BITS);
const IMM15: Field = field(ScalarKind::UnsignedImmediate, IMM15_BITS);
const FSL: Field = field(ScalarKind::UnsignedImmediate, FSL_BITS);
const IMM5: Field = field(ScalarKind::UnsignedImmediate, IMM5_BITS);
const WIDTH32: Field = field(ScalarKind::UnsignedImmediate, WIDTH32_BITS);
const WIDTH64: Field = field(ScalarKind::UnsignedImmediate, WIDTH64_BITS);
const SHIFT64: Field = field(ScalarKind::UnsignedImmediate, SHIFT64_BITS);
const IMML: Field = field(ScalarKind::UnsignedImmediate, IMML_BITS);
const GET_MODIFIER: Field = field(ScalarKind::Modifier, GET_MODIFIER_BITS);
const PUT_MODIFIER: Field = field(ScalarKind::Modifier, PUT_MODIFIER_BITS);
const GETD_MODIFIER: Field = field(ScalarKind::Modifier, GETD_MODIFIER_BITS);
const PUTD_MODIFIER: Field = field(ScalarKind::Modifier, PUTD_MODIFIER_BITS);

const F_RRR: &[Field] = &[RD, RA, RB];
const F_RR: &[Field] = &[RD, RA];
const F_RRI16: &[Field] = &[RD, RA, SIGNED_IMM16];
const F_I16: &[Field] = &[SIGNED_IMM16];
const F_U16: &[Field] = &[UNSIGNED_IMM16];
const F_RB: &[Field] = &[RB];
const F_RDRB: &[Field] = &[RD, RB];
const F_RARB: &[Field] = &[RA, RB];
const F_RAI16: &[Field] = &[RA, SIGNED_IMM16];
const F_RDI16: &[Field] = &[RD, SIGNED_IMM16];
const F_MBAR: &[Field] = &[MBAR_IMM];
const F_SPECIAL_RA: &[Field] = &[SPECIAL, RA];
const F_RD_SPECIAL: &[Field] = &[RD, SPECIAL];
const F_RD_I15: &[Field] = &[RD, IMM15];
const F_GETD: &[Field] = &[RD, RB, GETD_MODIFIER];
const F_PUTD: &[Field] = &[RA, RB, PUTD_MODIFIER];
const F_GET: &[Field] = &[RD, FSL, GET_MODIFIER];
const F_PUT: &[Field] = &[RA, FSL, PUT_MODIFIER];
const F_RR_I5: &[Field] = &[RD, RA, IMM5];
const F_LONG_RR_I5: &[Field] = &[LONG_RD, LONG_RA, IMM5];
const F_RR_WIDTH32_I5: &[Field] = &[RD, RA, WIDTH32, IMM5];
const F_LONG_RR_WIDTH64_SHIFT64: &[Field] = &[LONG_RD, LONG_RA, WIDTH64, SHIFT64];
const F_IMML: &[Field] = &[IMML];

fn form_fields(opcode: u32) -> Option<&'static [Field]> {
    Some(match opcode {
        1..=26 | 47..=52 | 121..=131 | 135..=145 | 156..=190 => F_RRR,
        27..=32 | 132..=134 | 146..=148 | 154..=155 | 211..=216 => F_RR,
        33..=45 | 53..=58 | 209..=210 => F_RRI16,
        46 => F_U16,
        59..=60 | 62..=63 | 217..=218 => F_RB,
        61 | 64..=65 | 219 => F_RDRB,
        66..=77 | 108..=112 | 223..=234 | 247..=258 => F_RARB,
        78..=81 | 89..=100 | 235..=246 | 259..=270 => F_RAI16,
        82..=83 | 85..=86 | 220..=221 => F_I16,
        84 | 87..=88 | 196..=207 | 222 => F_RDI16,
        101 => F_MBAR,
        102..=103 => F_SPECIAL_RA,
        104..=105 => F_RD_SPECIAL,
        106..=107 => F_RD_I15,
        113 | 115 => F_GETD,
        114 | 116 => F_PUTD,
        117 | 119 => F_GET,
        118 | 120 => F_PUT,
        149..=151 => F_RR_I5,
        152..=153 => F_RR_WIDTH32_I5,
        191..=193 => F_LONG_RR_I5,
        194..=195 => F_LONG_RR_WIDTH64_SHIFT64,
        208 => F_IMML,
        _ => return None,
    })
}

fn form_mask(opcode: u32) -> Option<u32> {
    Some(match opcode {
        1..=26 | 47..=52 | 121..=131 | 135..=145 | 156..=190 => 0xfc00_07ff,
        27..=32 | 132..=134 | 146..=148 | 154..=155 | 211..=216 => 0xfc00_ffff,
        33..=45 | 53..=58 | 209..=210 => 0xfc00_0000,
        46 | 82..=83 | 85..=86 | 220..=221 => 0xffff_0000,
        59..=60 | 62..=63 | 217..=218 => 0xffff_07ff,
        61 | 64..=65 | 219 => 0xfc1f_07ff,
        66..=77 | 108..=112 | 223..=234 | 247..=258 => 0xffe0_07ff,
        78..=81 | 89..=100 | 235..=246 | 259..=270 => 0xffe0_0000,
        84 | 87..=88 | 196..=207 | 222 => 0xfc1f_0000,
        101 => 0xfc1f_ffff,
        102..=103 => 0xffe0_c000,
        104..=105 => 0xfc1f_c000,
        106..=107 => 0xfc1f_8000,
        113 | 115 => 0xfc1f_051f,
        114 | 116 => 0xffe0_053f,
        117 | 119 => 0xfc1f_a3f0,
        118 | 120 => 0xffe0_a7f0,
        149..=151 | 191..=193 => 0xfc00_ffe0,
        152..=153 => 0xfc00_f820,
        194..=195 => 0xfc00_f000,
        208 => 0xff00_0000,
        _ => return None,
    })
}

fn form_feature(opcode: u32) -> Option<&'static str> {
    Some(match opcode {
        1..=10 | 20..=23 | 27..=40 | 42..=58 => "base",
        11..=14 | 41 => "hw-mul",
        15..=16 => "divider",
        17..=19 => "barrel-shift",
        24..=26 => "pattern-compare",
        59..=77 | 82..=100 => "branch",
        78 => "return",
        79 => "interrupt",
        80 => "break",
        81 => "exception",
        101 => "memory-barrier",
        102 | 104 | 106..=107 => "special-register",
        103 | 105 => "special-register-64",
        108 => "icache",
        109 => "dcache",
        110..=111 => "dcache-writeback",
        112 | 157 | 159 | 162 | 164 | 166 | 169 => "extended-address",
        113..=120 => "stream",
        121..=134 => "fpu-single",
        135..=148 => "fpu-double-64",
        149..=151 => "shift-immediate",
        152..=153 => "bit-field",
        154..=155 => "byte-swap",
        156 | 158 | 160 | 163 | 165 | 167 => "reverse-load-store",
        161 | 168 => "atomic",
        170..=173 => "atomic-64",
        174..=216 => "integer-64",
        217..=270 => "branch-64",
        _ => return None,
    })
}

fn form_value(def: &StaticInstructionDef) -> Result<u32> {
    let bytes: [u8; 4] = def
        .little
        .try_into()
        .map_err(|_| Error::Malformed("MicroBlaze instruction size"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn form_enabled(module: &AsmModule, opcode: u32) -> Result<bool> {
    let feature = form_feature(opcode).ok_or(Error::Malformed("MicroBlaze form feature"))?;
    if feature == "base" {
        return Ok(true);
    }
    for actual in &module.target().features {
        if module.resolve(*actual)? == feature {
            return Ok(true);
        }
    }
    Ok(false)
}

fn selected_endianness(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn bytes_from_word(word: u32, endian: Endianness) -> Vec<u8> {
    match endian {
        Endianness::Little => word.to_le_bytes().to_vec(),
        Endianness::Big => word.to_be_bytes().to_vec(),
    }
}

fn word_from_bytes(bytes: &[u8], endian: Endianness) -> Option<u32> {
    let bytes: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    })
}

fn field_width(field: Field) -> u8 {
    field
        .slices
        .iter()
        .map(|slice| slice.value_lsb + slice.width)
        .max()
        .unwrap_or(0)
}

fn low_mask(width: u8) -> u32 {
    if width == 32 {
        u32::MAX
    } else {
        (1_u32 << width) - 1
    }
}

fn raw_value(value: i128, field: Field) -> Result<u32> {
    let width = field_width(field);
    if width == 0 || width > 32 {
        return Err(Error::Malformed("MicroBlaze operand field"));
    }
    let mask = low_mask(width);
    if field.kind == ScalarKind::SignedImmediate {
        let limit = 1_i128 << (width - 1);
        if value < -limit || value >= limit {
            return Err(Error::ValueOutOfRange("MicroBlaze signed immediate"));
        }
        let narrowed = i32::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("MicroBlaze signed immediate"))?;
        Ok(narrowed.cast_unsigned() & mask)
    } else {
        let value =
            u32::try_from(value).map_err(|_| Error::ValueOutOfRange("MicroBlaze operand"))?;
        if value > mask {
            return Err(Error::ValueOutOfRange("MicroBlaze operand"));
        }
        Ok(value)
    }
}

fn positioned_value(raw: u32, field: Field) -> u32 {
    let mut positioned = 0_u32;
    for slice in field.slices {
        let part = (raw >> slice.value_lsb) & low_mask(slice.width);
        positioned |= part << slice.instruction_lsb;
    }
    positioned
}

fn field_instruction_mask(field: Field) -> u32 {
    field.slices.iter().fold(0_u32, |mask, slice| {
        mask | (low_mask(slice.width) << slice.instruction_lsb)
    })
}

fn extracted_raw(word: u32, field: Field) -> u32 {
    let mut raw = 0_u32;
    for slice in field.slices {
        let part = (word >> slice.instruction_lsb) & low_mask(slice.width);
        raw |= part << slice.value_lsb;
    }
    raw
}

fn decoded_value(word: u32, field: Field) -> i128 {
    let raw = extracted_raw(word, field);
    let width = field_width(field);
    if field.kind == ScalarKind::SignedImmediate && raw & (1_u32 << (width - 1)) != 0 {
        i128::from(raw) - (1_i128 << width)
    } else {
        i128::from(raw)
    }
}

fn register_value(module: &AsmModule, register: &Register, kind: ScalarKind) -> Result<i128> {
    let expected_class = match kind {
        ScalarKind::GeneralRegister => "general",
        ScalarKind::LongRegister => "general-long",
        ScalarKind::SpecialRegister => "special",
        _ => return Err(Error::Malformed("MicroBlaze register field")),
    };
    if let Some(class) = register.class
        && module.resolve(class)? != expected_class
    {
        return Err(Error::Unsupported("MicroBlaze register class"));
    }
    let name = module.resolve(register.name)?;
    let named = match kind {
        ScalarKind::GeneralRegister | ScalarKind::LongRegister => numbered_register(name, "r"),
        _ => {
            debug_assert_eq!(kind, ScalarKind::SpecialRegister);
            special_register(name)
        }
    };
    let named = named.ok_or(Error::Unsupported("MicroBlaze register name"))?;
    if register
        .index
        .is_some_and(|index| i128::from(index) != named)
    {
        return Err(Error::Unsupported(
            "MicroBlaze register name/index mismatch",
        ));
    }
    Ok(named)
}

fn numbered_register(name: &str, prefix: &str) -> Option<i128> {
    name.strip_prefix(prefix)?.parse::<i128>().ok()
}

const SPECIAL_REGISTER_ALIASES: &[(&str, i128)] = &[
    ("rpc", 0x0000),
    ("rmsr", 0x0001),
    ("rear", 0x0003),
    ("resr", 0x0005),
    ("rfsr", 0x0007),
    ("rbtr", 0x000b),
    ("redr", 0x000d),
    ("rslr", 0x0800),
    ("rshr", 0x0802),
    ("rpid", 0x1000),
    ("rzpr", 0x1001),
    ("rtlbx", 0x1002),
    ("rtlblo", 0x1003),
    ("rtlbhi", 0x1004),
    ("rtlbsx", 0x1005),
    ("rpvr", 0x2000),
    ("rpvr0", 0x2000),
];

fn special_register(name: &str) -> Option<i128> {
    numbered_register(name, "spr")
        .or_else(|| {
            SPECIAL_REGISTER_ALIASES
                .iter()
                .find_map(|(alias, index)| (*alias == name).then_some(*index))
        })
        .or_else(|| {
            let index = name.strip_prefix("rpvr")?.parse::<i128>().ok()?;
            (1..=12).contains(&index).then_some(0x2000 + index)
        })
}

fn modifier_value(module: &AsmModule, operand: &Operand) -> Result<i128> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("MicroBlaze modifier operand"));
    };
    if module.resolve(*kind)? != "modifier" || fields.len() != 1 {
        return Err(Error::Unsupported("MicroBlaze modifier operand"));
    }
    let Some(Operand::Immediate(Expr::Integer(value))) = fields.first() else {
        return Err(Error::Unsupported("MicroBlaze modifier operand"));
    };
    Ok(*value)
}

fn operand_value(module: &AsmModule, operand: &Operand, field: Field) -> Result<i128> {
    match (field.kind, operand) {
        (
            ScalarKind::GeneralRegister | ScalarKind::LongRegister | ScalarKind::SpecialRegister,
            Operand::Register(register),
        ) => register_value(module, register, field.kind),
        (
            ScalarKind::SignedImmediate | ScalarKind::UnsignedImmediate,
            Operand::Immediate(Expr::Integer(value)),
        ) => Ok(*value),
        (ScalarKind::Modifier, _) => modifier_value(module, operand),
        _ => Err(Error::Unsupported("MicroBlaze instruction operand form")),
    }
}

fn validate_and_normalize_values(opcode: u32, values: &mut [i128], encoding: bool) -> Result<()> {
    match opcode {
        152 => {
            let [_, _, width, shift] = *values else {
                return Err(Error::Malformed("MicroBlaze bsefi operand layout"));
            };
            if !(1..=31).contains(&width) || shift < 0 || width + shift > 32 {
                return Err(Error::ValueOutOfRange("MicroBlaze bsefi field"));
            }
        }
        153 if encoding => {
            let [_, _, width, shift] = values else {
                return Err(Error::Malformed("MicroBlaze bsifi operand layout"));
            };
            if *width < 1 || *shift < 0 || *width + *shift > 32 {
                return Err(Error::ValueOutOfRange("MicroBlaze bsifi field"));
            }
            *width = *shift + *width - 1;
        }
        153 => {
            let [_, _, encoded_width, shift] = values else {
                return Err(Error::Malformed("MicroBlaze bsifi operand layout"));
            };
            if *encoded_width < *shift {
                return Err(Error::ValueOutOfRange("MicroBlaze bsifi field"));
            }
            *encoded_width = *encoded_width - *shift + 1;
        }
        194 => {
            let [_, _, width, shift] = *values else {
                return Err(Error::Malformed("MicroBlaze bslefi operand layout"));
            };
            if !(1..=63).contains(&width) || shift < 0 || width + shift > 64 {
                return Err(Error::ValueOutOfRange("MicroBlaze bslefi field"));
            }
        }
        195 if encoding => {
            let [_, _, width, shift] = values else {
                return Err(Error::Malformed("MicroBlaze bslifi operand layout"));
            };
            if *width < 1 || *shift < 0 || *shift + *width > 64 {
                return Err(Error::ValueOutOfRange("MicroBlaze bslifi field"));
            }
            *width = *shift + *width - 1;
        }
        195 => {
            let [_, _, encoded_width, shift] = values else {
                return Err(Error::Malformed("MicroBlaze bslifi operand layout"));
            };
            if *encoded_width < *shift {
                return Err(Error::ValueOutOfRange("MicroBlaze bslifi field"));
            }
            *encoded_width = *encoded_width - *shift + 1;
        }
        _ => {}
    }
    Ok(())
}

fn encode_form(
    module: &AsmModule,
    instruction: &Instruction,
    def: &StaticInstructionDef,
) -> Result<Vec<u8>> {
    let fields = form_fields(def.opcode).ok_or(Error::Malformed("MicroBlaze operand layout"))?;
    if instruction.operands.len() != fields.len() {
        return Err(Error::Unsupported("MicroBlaze instruction operand form"));
    }
    let mut values = instruction
        .operands
        .iter()
        .zip(fields)
        .map(|(operand, field)| operand_value(module, operand, *field))
        .collect::<Result<Vec<_>>>()?;
    validate_and_normalize_values(def.opcode, &mut values, true)?;

    let mut word = form_value(def)?;
    for (value, field) in values.into_iter().zip(fields) {
        let raw = raw_value(value, *field)?;
        let positioned = positioned_value(raw, *field);
        let field_mask = field_instruction_mask(*field);
        word = (word & !field_mask) | positioned;
    }
    Ok(bytes_from_word(word, selected_endianness(module)))
}

fn decode_register(module: &mut AsmModule, value: i128, kind: ScalarKind) -> Result<Operand> {
    let index =
        u16::try_from(value).map_err(|_| Error::ValueOutOfRange("MicroBlaze register index"))?;
    let (prefix, class) = match kind {
        ScalarKind::GeneralRegister => ("r", "general"),
        ScalarKind::LongRegister => ("r", "general-long"),
        ScalarKind::SpecialRegister => ("spr", "special"),
        _ => return Err(Error::Malformed("MicroBlaze register field")),
    };
    Ok(Operand::Register(Register {
        name: module.intern(&format!("{prefix}{index}"))?,
        class: Some(module.intern(class)?),
        index: Some(index),
    }))
}

fn decode_operand(module: &mut AsmModule, value: i128, field: Field) -> Result<Operand> {
    match field.kind {
        ScalarKind::GeneralRegister | ScalarKind::LongRegister | ScalarKind::SpecialRegister => {
            decode_register(module, value, field.kind)
        }
        ScalarKind::SignedImmediate | ScalarKind::UnsignedImmediate => {
            Ok(Operand::Immediate(Expr::Integer(value)))
        }
        ScalarKind::Modifier => Ok(Operand::TargetSpecific {
            kind: module.intern("modifier")?,
            fields: vec![Operand::Immediate(Expr::Integer(value))],
        }),
    }
}

/// Clean-room assembly backend.
#[derive(Debug, Clone, Copy)]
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
        IsaFamily::Microblaze
    }

    /// Returns the number of instruction forms in the clean-room table.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTIONS.len()
    }

    /// Returns static metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl Default for Backend {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let Some(def) = INSTRUCTIONS.iter().find(|def| {
            def.mnemonic == mnemonic
                && (instruction.opcode == 0 || instruction.opcode == def.opcode)
        }) else {
            return Err(Error::Unsupported("MicroBlaze instruction encoding"));
        };
        if !form_enabled(module, def.opcode)? {
            return Err(Error::Unsupported("MicroBlaze instruction feature"));
        }
        encode_form(module, instruction, def)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let endian = selected_endianness(module);
        let Some(word) = word_from_bytes(bytes, endian) else {
            return Ok(None);
        };

        // Later 64-bit aliases deliberately win only when their feature is enabled.
        for def in INSTRUCTIONS.iter().rev() {
            if !form_enabled(module, def.opcode)? {
                continue;
            }
            let mask =
                form_mask(def.opcode).ok_or(Error::Malformed("MicroBlaze instruction mask"))?;
            if word & mask != form_value(def)? & mask {
                continue;
            }
            let fields =
                form_fields(def.opcode).ok_or(Error::Malformed("MicroBlaze operand layout"))?;
            let mut values = fields
                .iter()
                .map(|field| decoded_value(word, *field))
                .collect::<Vec<_>>();
            if validate_and_normalize_values(def.opcode, &mut values, false).is_err() {
                continue;
            }
            let mut operands = Vec::with_capacity(fields.len());
            for (value, field) in values.into_iter().zip(fields) {
                operands.push(decode_operand(module, value, *field)?);
            }
            let mut instruction = Instruction::new(def.opcode, module.intern(def.mnemonic)?);
            let feature =
                form_feature(def.opcode).ok_or(Error::Malformed("MicroBlaze form feature"))?;
            let feature = module.intern(feature)?;
            instruction.features.push(feature);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes_from_word(word, endian),
                canonical: true,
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
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests assert exact operand positions and error paths"
)]
mod tests {
    use alloc::{format, vec};

    use super::*;
    use stratum_asm::{AsmTarget, InstructionEncoding};
    use stratum_oir::TargetSpec;

    fn module(spec: TargetSpec) -> AsmModule {
        AsmModule::from_target_spec(spec)
    }

    fn family_module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Microblaze))
    }

    fn enable_form(module: &mut AsmModule, def: &StaticInstructionDef) {
        let feature = form_feature(def.opcode).unwrap();
        if feature != "base" {
            let feature = module.intern(feature).unwrap();
            module.target_mut().features.push(feature);
        }
    }

    fn instruction_with_values(
        module: &mut AsmModule,
        def: &StaticInstructionDef,
        maximal: bool,
    ) -> Instruction {
        let fields = form_fields(def.opcode).unwrap();
        let mut values = fields
            .iter()
            .map(|field| match field.kind {
                ScalarKind::GeneralRegister | ScalarKind::LongRegister => {
                    if maximal {
                        31
                    } else {
                        0
                    }
                }
                ScalarKind::SpecialRegister => {
                    if maximal {
                        0x3fff
                    } else {
                        0
                    }
                }
                ScalarKind::SignedImmediate => {
                    if maximal {
                        -1
                    } else {
                        0
                    }
                }
                ScalarKind::UnsignedImmediate | ScalarKind::Modifier => {
                    if maximal {
                        i128::from(low_mask(field_width(*field)))
                    } else {
                        0
                    }
                }
            })
            .collect::<Vec<_>>();

        match def.opcode {
            152 if maximal => {
                values[2] = 31;
                values[3] = 1;
            }
            153 if maximal => {
                values[2] = 28;
                values[3] = 4;
            }
            194 if maximal => {
                values[2] = 63;
                values[3] = 1;
            }
            195 if maximal => {
                values[2] = 61;
                values[3] = 3;
            }
            152 | 153 | 194 | 195 => values[2] = 1,
            _ => {}
        }

        let mut instruction = Instruction::new(def.opcode, module.intern(def.mnemonic).unwrap());
        instruction.operands = values
            .into_iter()
            .zip(fields)
            .map(|(value, field)| decode_operand(module, value, *field).unwrap())
            .collect();
        instruction
    }

    fn register(module: &mut AsmModule, index: u16) -> Operand {
        Operand::Register(Register {
            name: module.intern(&format!("r{index}")).unwrap(),
            class: Some(module.intern("general").unwrap()),
            index: Some(index),
        })
    }

    fn typed_register(
        module: &mut AsmModule,
        name: &str,
        class: Option<&str>,
        index: Option<u16>,
    ) -> Operand {
        Operand::Register(Register {
            name: module.intern(name).unwrap(),
            class: class.map(|class| module.intern(class).unwrap()),
            index,
        })
    }

    fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn modifier(module: &mut AsmModule, value: i128) -> Operand {
        Operand::TargetSpecific {
            kind: module.intern("modifier").unwrap(),
            fields: vec![immediate(value)],
        }
    }

    fn make_instruction(
        module: &mut AsmModule,
        opcode: u32,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> Instruction {
        let mut instruction = Instruction::new(opcode, module.intern(mnemonic).unwrap());
        instruction.operands = operands;
        instruction
    }

    #[test]
    #[expect(
        clippy::default_constructed_unit_structs,
        reason = "exercise the Default implementation on Backend"
    )]
    fn metadata_and_backend_surface_are_complete() {
        let backend = core::hint::black_box(backend());
        assert_eq!(backend.family(), IsaFamily::Microblaze);
        assert_eq!(backend.instruction_count(), 270);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, INSTRUCTIONS.len());
        assert_eq!(Backend::default().instruction_count(), 270);
        assert_eq!(INSTRUCTIONS.first().unwrap().opcode, 1);
        assert_eq!(INSTRUCTIONS.last().unwrap().opcode, 270);
    }

    #[test]
    fn every_approved_form_encodes_decodes_and_round_trips() {
        for def in INSTRUCTIONS {
            for maximal in [false, true] {
                let mut module = module(TargetSpec::microblaze());
                enable_form(&mut module, def);
                let instruction = instruction_with_values(&mut module, def, maximal);
                let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                assert_eq!(bytes.len(), 4, "{}", def.mnemonic);
                let (decoded, used) = backend()
                    .decode_instruction(&mut module, &bytes)
                    .unwrap()
                    .unwrap();
                assert_eq!(decoded.opcode, def.opcode, "{}", def.mnemonic);
                assert_eq!(used, 4, "{}", def.mnemonic);
                assert_eq!(decoded.operands, instruction.operands, "{}", def.mnemonic);
                assert_eq!(
                    decoded.encoding,
                    Some(InstructionEncoding {
                        bytes: bytes.clone(),
                        canonical: true,
                    }),
                    "{}",
                    def.mnemonic
                );
                assert_eq!(
                    backend().encode_instruction(&module, &decoded).unwrap(),
                    bytes,
                    "{}",
                    def.mnemonic
                );
            }
        }
    }

    #[test]
    fn every_operand_field_rejects_values_beyond_its_recorded_width() {
        for def in INSTRUCTIONS {
            let mut module = module(TargetSpec::microblaze());
            enable_form(&mut module, def);
            let fields = form_fields(def.opcode).unwrap();
            for (index, field) in fields.iter().enumerate() {
                let mut instruction = instruction_with_values(&mut module, def, false);
                let invalid = if matches!(def.opcode, 153 | 195) && index == 2 {
                    if def.opcode == 153 { 33 } else { 65 }
                } else if field.kind == ScalarKind::SignedImmediate {
                    1_i128 << (field_width(*field) - 1)
                } else {
                    1_i128 << field_width(*field)
                };
                instruction.operands[index] = decode_operand(&mut module, invalid, *field).unwrap();
                assert!(
                    backend().encode_instruction(&module, &instruction).is_err(),
                    "{} operand {index}",
                    def.mnemonic
                );

                if matches!(
                    field.kind,
                    ScalarKind::UnsignedImmediate | ScalarKind::Modifier
                ) {
                    instruction.operands[index] = decode_operand(&mut module, -1, *field).unwrap();
                    assert!(
                        backend().encode_instruction(&module, &instruction).is_err(),
                        "{} negative operand {index}",
                        def.mnemonic
                    );
                }
            }
        }
    }

    #[test]
    fn fixed_values_and_layouts_match_every_form() {
        for (index, def) in INSTRUCTIONS.iter().enumerate() {
            assert_eq!(def.opcode, u32::try_from(index + 1).unwrap());
            assert!(form_mask(def.opcode).is_some(), "{}", def.mnemonic);
            assert!(form_feature(def.opcode).is_some(), "{}", def.mnemonic);
            let fields = form_fields(def.opcode).unwrap();
            assert_eq!(fields.len(), def.operands.len(), "{}", def.mnemonic);
            assert_eq!(
                form_value(def).unwrap() & !form_mask(def.opcode).unwrap(),
                0
            );
            assert_eq!(def.big.unwrap(), &form_value(def).unwrap().to_be_bytes());
            assert_eq!(def.little, &form_value(def).unwrap().to_le_bytes());
        }
    }

    #[test]
    fn register_and_signed_immediate_boundaries_are_inserted() {
        let mut module = module(TargetSpec::microblaze());
        let rd = register(&mut module, 31);
        let ra = register(&mut module, 17);
        let rb = register(&mut module, 3);
        let add = make_instruction(&mut module, 1, "add", vec![rd, ra, rb]);
        assert_eq!(
            backend().encode_instruction(&module, &add).unwrap(),
            [0x03, 0xf1, 0x18, 0x00]
        );

        let rd = register(&mut module, 31);
        let ra = register(&mut module, 31);
        let mut addi = make_instruction(&mut module, 33, "addi", vec![rd, ra, immediate(-32_768)]);
        assert_eq!(
            backend().encode_instruction(&module, &addi).unwrap(),
            [0x23, 0xff, 0x80, 0x00]
        );
        *addi.operands.last_mut().unwrap() = immediate(32_767);
        assert_eq!(
            backend().encode_instruction(&module, &addi).unwrap(),
            [0x23, 0xff, 0x7f, 0xff]
        );
        *addi.operands.last_mut().unwrap() = immediate(-32_769);
        assert!(backend().encode_instruction(&module, &addi).is_err());
        *addi.operands.last_mut().unwrap() = immediate(32_768);
        assert!(backend().encode_instruction(&module, &addi).is_err());

        let invalid = register(&mut module, 32);
        let zero_a = register(&mut module, 0);
        let zero_b = register(&mut module, 0);
        let add = make_instruction(&mut module, 1, "add", vec![invalid, zero_a, zero_b]);
        assert!(backend().encode_instruction(&module, &add).is_err());
    }

    #[test]
    fn unsigned_and_special_fields_cover_their_boundaries() {
        let mut module = module(TargetSpec::microblaze());
        let mut imm = make_instruction(&mut module, 46, "imm", vec![immediate(0xffff)]);
        assert_eq!(
            backend().encode_instruction(&module, &imm).unwrap(),
            [0xb0, 0x00, 0xff, 0xff]
        );
        imm.operands[0] = immediate(-1);
        assert!(backend().encode_instruction(&module, &imm).is_err());
        imm.operands[0] = immediate(0x1_0000);
        assert!(backend().encode_instruction(&module, &imm).is_err());

        let feature = module.intern("special-register").unwrap();
        module.target_mut().features.push(feature);
        let special = Operand::Register(Register {
            name: module.intern("spr16383").unwrap(),
            class: Some(module.intern("special").unwrap()),
            index: Some(0x3fff),
        });
        let ra = register(&mut module, 31);
        let mts = make_instruction(&mut module, 102, "mts", vec![special, ra]);
        assert_eq!(
            backend().encode_instruction(&module, &mts).unwrap(),
            [0x94, 0x1f, 0xff, 0xff]
        );
        let bad_special = Operand::Register(Register {
            name: module.intern("spr16383").unwrap(),
            class: Some(module.intern("special").unwrap()),
            index: Some(0x4000),
        });
        let bad_ra = register(&mut module, 31);
        let bad_mts = make_instruction(&mut module, 102, "mts", vec![bad_special, bad_ra]);
        assert!(backend().encode_instruction(&module, &bad_mts).is_err());
        let named_special = Operand::Register(Register {
            name: module.intern("spr7").unwrap(),
            class: None,
            index: None,
        });
        let ra = register(&mut module, 0);
        let mts = make_instruction(&mut module, 102, "mts", vec![named_special, ra]);
        assert_eq!(
            backend().encode_instruction(&module, &mts).unwrap(),
            [0x94, 0x00, 0xc0, 0x07]
        );

        let mut imml_module = AsmModule::from_target_spec(TargetSpec::microblaze());
        let feature = imml_module.intern("integer-64").unwrap();
        imml_module.target_mut().features.push(feature);
        let mut imml = make_instruction(&mut imml_module, 208, "imml", vec![immediate(0xff_ffff)]);
        assert_eq!(
            backend().encode_instruction(&imml_module, &imml).unwrap(),
            [0xb2, 0xff, 0xff, 0xff]
        );
        imml.operands[0] = immediate(0x100_0000);
        assert!(backend().encode_instruction(&imml_module, &imml).is_err());
    }

    #[test]
    fn register_metadata_enforces_scalar_kind_and_name_index_consistency() {
        let mut module = module(TargetSpec::microblaze());
        for feature in ["special-register", "integer-64"] {
            let feature = module.intern(feature).unwrap();
            module.target_mut().features.push(feature);
        }

        let rmsr = typed_register(&mut module, "rmsr", Some("special"), Some(1));
        let source = register(&mut module, 6);
        let mts = make_instruction(&mut module, 102, "mts", vec![rmsr, source]);
        assert_eq!(
            backend().encode_instruction(&module, &mts).unwrap(),
            [0x94, 0x06, 0xc0, 0x01]
        );
        let rslr = typed_register(&mut module, "rslr", None, None);
        let source = register(&mut module, 11);
        let mts = make_instruction(&mut module, 102, "mts", vec![rslr, source]);
        assert_eq!(
            backend().encode_instruction(&module, &mts).unwrap(),
            [0x94, 0x0b, 0xc8, 0x00]
        );

        let wrong_special_class = register(&mut module, 3);
        let source = register(&mut module, 0);
        let mts = make_instruction(&mut module, 102, "mts", vec![wrong_special_class, source]);
        assert!(backend().encode_instruction(&module, &mts).is_err());
        let mismatched_special = typed_register(&mut module, "spr4", Some("special"), Some(3));
        let source = register(&mut module, 0);
        let mts = make_instruction(&mut module, 102, "mts", vec![mismatched_special, source]);
        assert!(backend().encode_instruction(&module, &mts).is_err());
        let mismatched_alias = typed_register(&mut module, "rmsr", Some("special"), Some(3));
        let source = register(&mut module, 0);
        let mts = make_instruction(&mut module, 102, "mts", vec![mismatched_alias, source]);
        assert!(backend().encode_instruction(&module, &mts).is_err());

        let mismatched_general = typed_register(&mut module, "r4", Some("general"), Some(3));
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let add = make_instruction(&mut module, 1, "add", vec![mismatched_general, ra, rb]);
        assert!(backend().encode_instruction(&module, &add).is_err());
        let long_as_general = typed_register(&mut module, "r3", Some("general-long"), Some(3));
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let add = make_instruction(&mut module, 1, "add", vec![long_as_general, ra, rb]);
        assert!(backend().encode_instruction(&module, &add).is_err());

        let long_dest = typed_register(&mut module, "r1", Some("general-long"), Some(1));
        let long_src = typed_register(&mut module, "r2", Some("general-long"), Some(2));
        let bslrli = make_instruction(
            &mut module,
            191,
            "bslrli",
            vec![long_dest, long_src, immediate(1)],
        );
        assert!(backend().encode_instruction(&module, &bslrli).is_ok());
        let general_as_long = register(&mut module, 1);
        let long_src = typed_register(&mut module, "r2", Some("general-long"), Some(2));
        let bslrli = make_instruction(
            &mut module,
            191,
            "bslrli",
            vec![general_as_long, long_src, immediate(1)],
        );
        assert!(backend().encode_instruction(&module, &bslrli).is_err());
        let mismatched_long = typed_register(&mut module, "r4", Some("general-long"), Some(3));
        let long_src = typed_register(&mut module, "r2", Some("general-long"), Some(2));
        let bslrli = make_instruction(
            &mut module,
            191,
            "bslrli",
            vec![mismatched_long, long_src, immediate(1)],
        );
        assert!(backend().encode_instruction(&module, &bslrli).is_err());
    }

    #[test]
    fn stream_modifiers_are_typed_and_use_their_documented_d_form_bits() {
        let mut module = module(TargetSpec::microblaze());
        let stream = module.intern("stream").unwrap();
        module.target_mut().features.push(stream);

        let rd = register(&mut module, 31);
        let mods = modifier(&mut module, 15);
        let get = make_instruction(&mut module, 117, "get", vec![rd, immediate(15), mods]);
        let bytes = backend().encode_instruction(&module, &get).unwrap();
        assert_eq!(bytes, [0x6f, 0xe0, 0x5c, 0x0f]);
        let (decoded, _) = backend()
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands.last(), get.operands.last());

        let rd = register(&mut module, 31);
        let rb = register(&mut module, 11);
        let mods = modifier(&mut module, 14);
        let getd = make_instruction(&mut module, 113, "getd", vec![rd, rb, mods]);
        assert_eq!(
            backend().encode_instruction(&module, &getd).unwrap(),
            [0x4f, 0xe0, 0x5a, 0xc0]
        );

        for (opcode, mnemonic) in [(113, "getd"), (115, "cgetd")] {
            for modifier_value in 0..=15 {
                let rd = register(&mut module, 0);
                let rb = register(&mut module, 31);
                let mods = modifier(&mut module, modifier_value);
                let instruction =
                    make_instruction(&mut module, opcode, mnemonic, vec![rd, rb, mods]);
                let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                let (decoded, length) = backend()
                    .decode_instruction(&mut module, &bytes)
                    .unwrap()
                    .unwrap();
                assert_eq!(length, 4);
                assert_eq!(decoded.operands, instruction.operands);
            }
        }
        for (opcode, mnemonic) in [(114, "putd"), (116, "cputd")] {
            for modifier_value in 0..=7 {
                let ra = register(&mut module, 31);
                let rb = register(&mut module, 0);
                let mods = modifier(&mut module, modifier_value);
                let instruction =
                    make_instruction(&mut module, opcode, mnemonic, vec![ra, rb, mods]);
                let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                let (decoded, length) = backend()
                    .decode_instruction(&mut module, &bytes)
                    .unwrap()
                    .unwrap();
                assert_eq!(length, 4);
                assert_eq!(decoded.operands, instruction.operands);
            }
        }

        let rd = register(&mut module, 0);
        let mods = modifier(&mut module, 0);
        let mut malformed = make_instruction(&mut module, 117, "get", vec![rd, immediate(0), mods]);
        malformed.operands[2] = Operand::TargetSpecific {
            kind: module.intern("other").unwrap(),
            fields: vec![immediate(0)],
        };
        assert!(backend().encode_instruction(&module, &malformed).is_err());
        malformed.operands[2] = modifier(&mut module, 16);
        assert!(backend().encode_instruction(&module, &malformed).is_err());
        malformed.operands[2] = immediate(0);
        assert!(backend().encode_instruction(&module, &malformed).is_err());
        malformed.operands[2] = Operand::TargetSpecific {
            kind: module.intern("modifier").unwrap(),
            fields: vec![register(&mut module, 0)],
        };
        assert!(backend().encode_instruction(&module, &malformed).is_err());
        malformed.operands[2] = Operand::TargetSpecific {
            kind: module.intern("modifier").unwrap(),
            fields: vec![],
        };
        assert!(backend().encode_instruction(&module, &malformed).is_err());
    }

    #[test]
    fn bit_field_relations_are_enforced_and_canonicalized() {
        let mut module = module(TargetSpec::microblaze());
        let integer64 = module.intern("integer-64").unwrap();
        module.target_mut().features.push(integer64);
        let bit_field = module.intern("bit-field").unwrap();
        module.target_mut().features.push(bit_field);

        let rd = register(&mut module, 1);
        let ra = register(&mut module, 2);
        let mut extract32 = make_instruction(
            &mut module,
            152,
            "bsefi",
            vec![rd, ra, immediate(31), immediate(1)],
        );
        let bytes = backend().encode_instruction(&module, &extract32).unwrap();
        let (decoded, _) = backend()
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands, extract32.operands);
        extract32.operands[2] = immediate(0);
        assert!(backend().encode_instruction(&module, &extract32).is_err());
        extract32.operands[2] = immediate(31);
        extract32.operands[3] = immediate(2);
        assert!(backend().encode_instruction(&module, &extract32).is_err());

        let rd = register(&mut module, 1);
        let ra = register(&mut module, 2);
        let mut insert32 = make_instruction(
            &mut module,
            153,
            "bsifi",
            vec![rd, ra, immediate(8), immediate(4)],
        );
        let bytes = backend().encode_instruction(&module, &insert32).unwrap();
        let (decoded, _) = backend()
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands, insert32.operands);
        insert32.operands[2] = immediate(0);
        assert!(backend().encode_instruction(&module, &insert32).is_err());
        insert32.operands[2] = immediate(2);
        insert32.operands[3] = immediate(31);
        assert!(backend().encode_instruction(&module, &insert32).is_err());

        let rd = typed_register(&mut module, "r1", Some("general-long"), Some(1));
        let ra = typed_register(&mut module, "r2", Some("general-long"), Some(2));
        let mut extract = make_instruction(
            &mut module,
            194,
            "bslefi",
            vec![rd, ra, immediate(63), immediate(1)],
        );
        let bytes = backend().encode_instruction(&module, &extract).unwrap();
        let (decoded, _) = backend()
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands[2], immediate(63));
        assert_eq!(decoded.operands[3], immediate(1));
        extract.operands[2] = immediate(0);
        assert!(backend().encode_instruction(&module, &extract).is_err());
        extract.operands[2] = immediate(63);
        extract.operands[3] = immediate(2);
        assert!(backend().encode_instruction(&module, &extract).is_err());

        let rd = typed_register(&mut module, "r1", Some("general-long"), Some(1));
        let ra = typed_register(&mut module, "r2", Some("general-long"), Some(2));
        let mut insert = make_instruction(
            &mut module,
            195,
            "bslifi",
            vec![rd, ra, immediate(61), immediate(3)],
        );
        let bytes = backend().encode_instruction(&module, &insert).unwrap();
        let (decoded, _) = backend()
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands[2], immediate(61));
        assert_eq!(decoded.operands[3], immediate(3));
        insert.operands[2] = immediate(0);
        assert!(backend().encode_instruction(&module, &insert).is_err());
        insert.operands[2] = immediate(2);
        insert.operands[3] = immediate(63);
        assert!(backend().encode_instruction(&module, &insert).is_err());

        assert!(
            backend()
                .decode_instruction(&mut module, &[0x64, 0x00, 0xa0, 0x01])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn target_endianness_controls_each_complete_instruction_word() {
        let mut big = module(TargetSpec::microblaze());
        let rd = register(&mut big, 31);
        let ra = register(&mut big, 17);
        let rb = register(&mut big, 3);
        let big_add = make_instruction(&mut big, 1, "add", vec![rd, ra, rb]);

        let mut little = module(TargetSpec::microblazeel());
        let rd = register(&mut little, 31);
        let ra = register(&mut little, 17);
        let rb = register(&mut little, 3);
        let little_add = make_instruction(&mut little, 1, "add", vec![rd, ra, rb]);

        assert_eq!(
            backend().encode_instruction(&big, &big_add).unwrap(),
            [0x03, 0xf1, 0x18, 0x00]
        );
        assert_eq!(
            backend().encode_instruction(&little, &little_add).unwrap(),
            [0x00, 0x18, 0xf1, 0x03]
        );
        assert_eq!(
            backend()
                .decode_instruction(&mut big, &[0x03, 0xf1, 0x18, 0x00])
                .unwrap()
                .unwrap()
                .0
                .operands,
            big_add.operands
        );
        assert_eq!(
            backend()
                .decode_instruction(&mut little, &[0x00, 0x18, 0xf1, 0x03])
                .unwrap()
                .unwrap()
                .0
                .operands,
            little_add.operands
        );

        let mut unspecified = family_module();
        let rd = register(&mut unspecified, 31);
        let ra = register(&mut unspecified, 17);
        let rb = register(&mut unspecified, 3);
        let add = make_instruction(&mut unspecified, 1, "add", vec![rd, ra, rb]);
        assert_eq!(
            backend().encode_instruction(&unspecified, &add).unwrap(),
            [0x00, 0x18, 0xf1, 0x03]
        );
    }

    #[test]
    fn optional_features_gate_all_non_base_forms() {
        for def in INSTRUCTIONS {
            if form_feature(def.opcode).unwrap() == "base" {
                continue;
            }
            let mut module = module(TargetSpec::microblaze());
            let instruction = instruction_with_values(&mut module, def, false);
            assert!(
                backend().encode_instruction(&module, &instruction).is_err(),
                "{}",
                def.mnemonic
            );
        }

        let mut module = module(TargetSpec::microblaze());
        assert!(
            backend()
                .decode_instruction(&mut module, &[0x00, 0x00, 0x01, 0x00])
                .unwrap()
                .is_none()
        );
        let integer64 = module.intern("integer-64").unwrap();
        module.target_mut().features.push(integer64);
        assert_eq!(
            backend()
                .decode_instruction(&mut module, &[0x00, 0x00, 0x01, 0x00])
                .unwrap()
                .unwrap()
                .0
                .opcode,
            174
        );
    }

    #[test]
    fn enabled_64_bit_aliases_are_canonical_decode_names() {
        let mut base = module(TargetSpec::microblaze());
        assert_eq!(
            backend()
                .decode_instruction(&mut base, &[0x90, 0x00, 0x00, 0x60])
                .unwrap()
                .unwrap()
                .0
                .opcode,
            30
        );

        let mut integer64 = module(TargetSpec::microblaze());
        let feature = integer64.intern("integer-64").unwrap();
        integer64.target_mut().features.push(feature);
        assert_eq!(
            backend()
                .decode_instruction(&mut integer64, &[0x90, 0x00, 0x00, 0x60])
                .unwrap()
                .unwrap()
                .0
                .opcode,
            211
        );

        let mut branches = module(TargetSpec::microblaze());
        let branch = branches.intern("branch").unwrap();
        let branch64 = branches.intern("branch-64").unwrap();
        branches.target_mut().features.extend([branch, branch64]);
        assert_eq!(
            backend()
                .decode_instruction(&mut branches, &[0x98, 0x00, 0x00, 0x00])
                .unwrap()
                .unwrap()
                .0
                .opcode,
            217
        );
    }

    #[test]
    fn malformed_and_unsupported_inputs_are_rejected() {
        let mut module = module(TargetSpec::microblaze());
        assert!(
            backend()
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut module, &[0, 0, 0])
                .unwrap()
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut module, &[0xff; 4])
                .unwrap()
                .is_none()
        );

        let unknown = make_instruction(&mut module, 0, "unknown", vec![]);
        assert!(backend().encode_instruction(&module, &unknown).is_err());
        let rd = register(&mut module, 0);
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let wrong_opcode = make_instruction(&mut module, 2, "add", vec![rd, ra, rb]);
        assert!(
            backend()
                .encode_instruction(&module, &wrong_opcode)
                .is_err()
        );
        let wrong_arity = make_instruction(&mut module, 1, "add", vec![]);
        assert!(backend().encode_instruction(&module, &wrong_arity).is_err());
        let expression = make_instruction(
            &mut module,
            46,
            "imm",
            vec![Operand::Expression(Expr::Integer(1))],
        );
        assert!(backend().encode_instruction(&module, &expression).is_err());

        let name = module.intern("bad0").unwrap();
        let bad_register = Operand::Register(Register {
            name,
            class: None,
            index: None,
        });
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let add = make_instruction(&mut module, 1, "add", vec![bad_register, ra, rb]);
        assert!(backend().encode_instruction(&module, &add).is_err());

        let named = Operand::Register(Register {
            name: module.intern("r7").unwrap(),
            class: None,
            index: None,
        });
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let add = make_instruction(&mut module, 1, "add", vec![named, ra, rb]);
        assert_eq!(
            backend().encode_instruction(&module, &add).unwrap(),
            [0x00, 0xe0, 0x00, 0x00]
        );
        let rd = register(&mut module, 7);
        let ra = register(&mut module, 0);
        let rb = register(&mut module, 0);
        let wildcard_add = make_instruction(&mut module, 0, "add", vec![rd, ra, rb]);
        assert_eq!(
            backend()
                .encode_instruction(&module, &wildcard_add)
                .unwrap(),
            [0x00, 0xe0, 0x00, 0x00]
        );
    }

    #[test]
    fn internal_definition_guards_reject_impossible_descriptors() {
        const EMPTY: &[FieldSlice] = &[];
        const TOO_WIDE: &[FieldSlice] = &[
            FieldSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 32,
            },
            FieldSlice {
                instruction_lsb: 0,
                value_lsb: 32,
                width: 1,
            },
        ];
        const MALFORMED: StaticInstructionDef = StaticInstructionDef {
            opcode: 1,
            mnemonic: "bad",
            operands: &[],
            little: &[0, 0],
            big: None,
        };
        let empty = field(ScalarKind::UnsignedImmediate, EMPTY);
        let wide = field(ScalarKind::UnsignedImmediate, TOO_WIDE);
        assert!(raw_value(0, empty).is_err());
        assert!(raw_value(0, wide).is_err());
        assert_eq!(low_mask(32), u32::MAX);
        assert!(decode_register(&mut family_module(), 0, ScalarKind::UnsignedImmediate).is_err());
        assert!(decode_register(&mut family_module(), -1, ScalarKind::GeneralRegister).is_err());
        let mut register_module = family_module();
        let invalid_register = Register {
            name: register_module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        };
        assert!(
            register_value(
                &register_module,
                &invalid_register,
                ScalarKind::UnsignedImmediate
            )
            .is_err()
        );
        assert_eq!(special_register("rpvr1"), Some(0x2001));
        let mut invalid_bsifi = [0, 0, 1, 2];
        assert!(validate_and_normalize_values(153, &mut invalid_bsifi, false).is_err());
        assert!(form_fields(0).is_none());
        assert!(form_mask(0).is_none());
        assert!(form_feature(0).is_none());

        let mut short_values = [0, 0];
        for (opcode, encoding) in [
            (152, true),
            (153, true),
            (153, false),
            (194, true),
            (195, true),
            (195, false),
        ] {
            assert!(validate_and_normalize_values(opcode, &mut short_values, encoding).is_err());
        }
        assert!(form_value(&MALFORMED).is_err());
    }
}

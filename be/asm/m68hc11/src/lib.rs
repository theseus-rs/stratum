#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, BinaryOp, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend, UnaryOp,
};

const ALIASES: &[&str] = &["m68hc11"];
const MODES: &[&str] = &[];
const FEATURES: &[&str] = &["base", "test-mode"];
const OPERAND_KINDS: &[&str] = &["branch", "immediate", "memory"];
const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "M68HC11 Reference Manual",
        license: "Public NXP/Freescale reference manual; derived neutral facts only",
        baseline: "Rev. 6.1, May 21, 2007; SHA-256 37fa698066de1928c1eca5af7397516103eafe9ed0566530c8db021bffbb1218",
    },
    TableProvenance {
        source: "Stratum first-party M68HC11 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Neutral source facts and validation evidence are maintained separately in docs/provenance",
    },
];

/// Static M68HC11 backend metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M68hc11,
    aliases: ALIASES,
    modes: MODES,
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: 316,
};

const OPS_NONE: &[OperandKind] = &[];
const OPS_IMMEDIATE: &[OperandKind] = &[OperandKind::Immediate];
const OPS_MEMORY: &[OperandKind] = &[OperandKind::Memory];
const OPS_BRANCH: &[OperandKind] = &[OperandKind::Expression];
const OPS_MEMORY_IMMEDIATE: &[OperandKind] = &[OperandKind::Memory, OperandKind::Immediate];
const OPS_MEMORY_IMMEDIATE_BRANCH: &[OperandKind] = &[
    OperandKind::Memory,
    OperandKind::Immediate,
    OperandKind::Expression,
];

const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "aba",
        operands: OPS_NONE,
        little: &[0x1b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "abx",
        operands: OPS_NONE,
        little: &[0x3a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "adca",
        operands: OPS_IMMEDIATE,
        little: &[0x89, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "adca",
        operands: OPS_MEMORY,
        little: &[0x99, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "adda",
        operands: OPS_IMMEDIATE,
        little: &[0x8b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "adda",
        operands: OPS_MEMORY,
        little: &[0xbb, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "aby",
        operands: OPS_NONE,
        little: &[0x18, 0x3a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "adca",
        operands: OPS_MEMORY,
        little: &[0xb9, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "adca",
        operands: OPS_MEMORY,
        little: &[0xa9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "adca",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "psha",
        operands: OPS_NONE,
        little: &[0x36],
        big: None,
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "pshb",
        operands: OPS_NONE,
        little: &[0x37],
        big: None,
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "pshx",
        operands: OPS_NONE,
        little: &[0x3c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "pshy",
        operands: OPS_NONE,
        little: &[0x18, 0x3c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "pula",
        operands: OPS_NONE,
        little: &[0x32],
        big: None,
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "pulb",
        operands: OPS_NONE,
        little: &[0x33],
        big: None,
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "pulx",
        operands: OPS_NONE,
        little: &[0x38],
        big: None,
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "puly",
        operands: OPS_NONE,
        little: &[0x18, 0x38],
        big: None,
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "rola",
        operands: OPS_NONE,
        little: &[0x49],
        big: None,
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "rolb",
        operands: OPS_NONE,
        little: &[0x59],
        big: None,
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "rol",
        operands: OPS_MEMORY,
        little: &[0x79, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "rol",
        operands: OPS_MEMORY,
        little: &[0x69, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "rol",
        operands: OPS_MEMORY,
        little: &[0x18, 0x69, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "rora",
        operands: OPS_NONE,
        little: &[0x46],
        big: None,
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "rorb",
        operands: OPS_NONE,
        little: &[0x56],
        big: None,
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "ror",
        operands: OPS_MEMORY,
        little: &[0x76, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "ror",
        operands: OPS_MEMORY,
        little: &[0x66, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "ror",
        operands: OPS_MEMORY,
        little: &[0x18, 0x66, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "rti",
        operands: OPS_NONE,
        little: &[0x3b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "rts",
        operands: OPS_NONE,
        little: &[0x39],
        big: None,
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "sba",
        operands: OPS_NONE,
        little: &[0x10],
        big: None,
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "sbca",
        operands: OPS_IMMEDIATE,
        little: &[0x82, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "sbca",
        operands: OPS_MEMORY,
        little: &[0x92, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "sbca",
        operands: OPS_MEMORY,
        little: &[0xb2, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "sbca",
        operands: OPS_MEMORY,
        little: &[0xa2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "sbca",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "sbcb",
        operands: OPS_IMMEDIATE,
        little: &[0xc2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "sbcb",
        operands: OPS_MEMORY,
        little: &[0xd2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "sbcb",
        operands: OPS_MEMORY,
        little: &[0xf2, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "sbcb",
        operands: OPS_MEMORY,
        little: &[0xe2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "sbcb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe2, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "sec",
        operands: OPS_NONE,
        little: &[0x0d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "sei",
        operands: OPS_NONE,
        little: &[0x0f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "sev",
        operands: OPS_NONE,
        little: &[0x0b],
        big: None,
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "swi",
        operands: OPS_NONE,
        little: &[0x3f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "tab",
        operands: OPS_NONE,
        little: &[0x16],
        big: None,
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "tap",
        operands: OPS_NONE,
        little: &[0x06],
        big: None,
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "tba",
        operands: OPS_NONE,
        little: &[0x17],
        big: None,
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "test",
        operands: OPS_NONE,
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "tpa",
        operands: OPS_NONE,
        little: &[0x07],
        big: None,
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "tsta",
        operands: OPS_NONE,
        little: &[0x4d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "tstb",
        operands: OPS_NONE,
        little: &[0x5d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "tst",
        operands: OPS_MEMORY,
        little: &[0x7d, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "tst",
        operands: OPS_MEMORY,
        little: &[0x6d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "tst",
        operands: OPS_MEMORY,
        little: &[0x18, 0x6d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "tsx",
        operands: OPS_NONE,
        little: &[0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "tsy",
        operands: OPS_NONE,
        little: &[0x18, 0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "txs",
        operands: OPS_NONE,
        little: &[0x35],
        big: None,
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "tys",
        operands: OPS_NONE,
        little: &[0x18, 0x35],
        big: None,
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "wai",
        operands: OPS_NONE,
        little: &[0x3e],
        big: None,
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "xgdx",
        operands: OPS_NONE,
        little: &[0x8f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "xgdy",
        operands: OPS_NONE,
        little: &[0x18, 0x8f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "ldd",
        operands: OPS_IMMEDIATE,
        little: &[0xcc, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "ldd",
        operands: OPS_MEMORY,
        little: &[0xdc, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "ldd",
        operands: OPS_MEMORY,
        little: &[0xfc, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "ldd",
        operands: OPS_MEMORY,
        little: &[0xec, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "ldd",
        operands: OPS_MEMORY,
        little: &[0x18, 0xec, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "lds",
        operands: OPS_IMMEDIATE,
        little: &[0x8e, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "lds",
        operands: OPS_MEMORY,
        little: &[0x9e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "lds",
        operands: OPS_MEMORY,
        little: &[0xbe, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "lds",
        operands: OPS_MEMORY,
        little: &[0xae, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "lds",
        operands: OPS_MEMORY,
        little: &[0x18, 0xae, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "ldx",
        operands: OPS_IMMEDIATE,
        little: &[0xce, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "ldx",
        operands: OPS_MEMORY,
        little: &[0xde, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "ldx",
        operands: OPS_MEMORY,
        little: &[0xfe, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "ldx",
        operands: OPS_MEMORY,
        little: &[0xee, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "ldx",
        operands: OPS_MEMORY,
        little: &[0xcd, 0xee, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "ldy",
        operands: OPS_IMMEDIATE,
        little: &[0x18, 0xce, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "ldy",
        operands: OPS_MEMORY,
        little: &[0x18, 0xde, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "ldy",
        operands: OPS_MEMORY,
        little: &[0x18, 0xfe, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "ldy",
        operands: OPS_MEMORY,
        little: &[0x1a, 0xee, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "ldy",
        operands: OPS_MEMORY,
        little: &[0x18, 0xee, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "lsla",
        operands: OPS_NONE,
        little: &[0x48],
        big: None,
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "lslb",
        operands: OPS_NONE,
        little: &[0x58],
        big: None,
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "lsl",
        operands: OPS_MEMORY,
        little: &[0x78, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "lsl",
        operands: OPS_MEMORY,
        little: &[0x68, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "lsl",
        operands: OPS_MEMORY,
        little: &[0x18, 0x68, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "lsld",
        operands: OPS_NONE,
        little: &[0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "lsra",
        operands: OPS_NONE,
        little: &[0x44],
        big: None,
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "lsrb",
        operands: OPS_NONE,
        little: &[0x54],
        big: None,
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "lsr",
        operands: OPS_MEMORY,
        little: &[0x74, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 92,
        mnemonic: "lsr",
        operands: OPS_MEMORY,
        little: &[0x64, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 93,
        mnemonic: "lsr",
        operands: OPS_MEMORY,
        little: &[0x18, 0x64, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 94,
        mnemonic: "lsrd",
        operands: OPS_NONE,
        little: &[0x04],
        big: None,
    },
    StaticInstructionDef {
        opcode: 95,
        mnemonic: "mul",
        operands: OPS_NONE,
        little: &[0x3d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 96,
        mnemonic: "nega",
        operands: OPS_NONE,
        little: &[0x40],
        big: None,
    },
    StaticInstructionDef {
        opcode: 97,
        mnemonic: "negb",
        operands: OPS_NONE,
        little: &[0x50],
        big: None,
    },
    StaticInstructionDef {
        opcode: 98,
        mnemonic: "neg",
        operands: OPS_MEMORY,
        little: &[0x70, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 99,
        mnemonic: "neg",
        operands: OPS_MEMORY,
        little: &[0x60, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 100,
        mnemonic: "neg",
        operands: OPS_MEMORY,
        little: &[0x18, 0x60, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 101,
        mnemonic: "nop",
        operands: OPS_NONE,
        little: &[0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 102,
        mnemonic: "oraa",
        operands: OPS_IMMEDIATE,
        little: &[0x8a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 103,
        mnemonic: "oraa",
        operands: OPS_MEMORY,
        little: &[0x9a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 104,
        mnemonic: "oraa",
        operands: OPS_MEMORY,
        little: &[0xba, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 105,
        mnemonic: "oraa",
        operands: OPS_MEMORY,
        little: &[0xaa, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 106,
        mnemonic: "oraa",
        operands: OPS_MEMORY,
        little: &[0x18, 0xaa, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 107,
        mnemonic: "orab",
        operands: OPS_IMMEDIATE,
        little: &[0xca, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 108,
        mnemonic: "orab",
        operands: OPS_MEMORY,
        little: &[0xda, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 109,
        mnemonic: "orab",
        operands: OPS_MEMORY,
        little: &[0xfa, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 110,
        mnemonic: "orab",
        operands: OPS_MEMORY,
        little: &[0xea, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 111,
        mnemonic: "orab",
        operands: OPS_MEMORY,
        little: &[0x18, 0xea, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 112,
        mnemonic: "adcb",
        operands: OPS_IMMEDIATE,
        little: &[0xc9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 113,
        mnemonic: "adcb",
        operands: OPS_MEMORY,
        little: &[0xd9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 114,
        mnemonic: "adcb",
        operands: OPS_MEMORY,
        little: &[0xf9, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 115,
        mnemonic: "adcb",
        operands: OPS_MEMORY,
        little: &[0xe9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 116,
        mnemonic: "adcb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe9, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 117,
        mnemonic: "adda",
        operands: OPS_MEMORY,
        little: &[0x9b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 118,
        mnemonic: "adda",
        operands: OPS_MEMORY,
        little: &[0xab, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 119,
        mnemonic: "adda",
        operands: OPS_MEMORY,
        little: &[0x18, 0xab, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 120,
        mnemonic: "addb",
        operands: OPS_IMMEDIATE,
        little: &[0xcb, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 121,
        mnemonic: "addb",
        operands: OPS_MEMORY,
        little: &[0xdb, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 122,
        mnemonic: "addb",
        operands: OPS_MEMORY,
        little: &[0xfb, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 123,
        mnemonic: "addb",
        operands: OPS_MEMORY,
        little: &[0xeb, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 124,
        mnemonic: "addb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xeb, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 125,
        mnemonic: "addd",
        operands: OPS_MEMORY,
        little: &[0xd3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 126,
        mnemonic: "addd",
        operands: OPS_MEMORY,
        little: &[0xf3, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 127,
        mnemonic: "addd",
        operands: OPS_MEMORY,
        little: &[0xe3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 128,
        mnemonic: "addd",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 129,
        mnemonic: "anda",
        operands: OPS_IMMEDIATE,
        little: &[0x84, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 130,
        mnemonic: "anda",
        operands: OPS_MEMORY,
        little: &[0x94, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 131,
        mnemonic: "anda",
        operands: OPS_MEMORY,
        little: &[0xb4, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 132,
        mnemonic: "anda",
        operands: OPS_MEMORY,
        little: &[0xa4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 133,
        mnemonic: "anda",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 134,
        mnemonic: "andb",
        operands: OPS_IMMEDIATE,
        little: &[0xc4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 135,
        mnemonic: "andb",
        operands: OPS_MEMORY,
        little: &[0xd4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 136,
        mnemonic: "andb",
        operands: OPS_MEMORY,
        little: &[0xf4, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 137,
        mnemonic: "andb",
        operands: OPS_MEMORY,
        little: &[0xe4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 138,
        mnemonic: "andb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe4, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 139,
        mnemonic: "asla",
        operands: OPS_NONE,
        little: &[0x48],
        big: None,
    },
    StaticInstructionDef {
        opcode: 140,
        mnemonic: "aslb",
        operands: OPS_NONE,
        little: &[0x58],
        big: None,
    },
    StaticInstructionDef {
        opcode: 141,
        mnemonic: "asl",
        operands: OPS_MEMORY,
        little: &[0x78, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 142,
        mnemonic: "asl",
        operands: OPS_MEMORY,
        little: &[0x68, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 143,
        mnemonic: "asl",
        operands: OPS_MEMORY,
        little: &[0x18, 0x68, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 144,
        mnemonic: "asld",
        operands: OPS_NONE,
        little: &[0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 145,
        mnemonic: "ldaa",
        operands: OPS_MEMORY,
        little: &[0xa6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 146,
        mnemonic: "ldaa",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 147,
        mnemonic: "ldab",
        operands: OPS_IMMEDIATE,
        little: &[0xc6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 148,
        mnemonic: "ldab",
        operands: OPS_MEMORY,
        little: &[0xd6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 149,
        mnemonic: "ldab",
        operands: OPS_MEMORY,
        little: &[0xf6, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 150,
        mnemonic: "ldab",
        operands: OPS_MEMORY,
        little: &[0xe6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 151,
        mnemonic: "ldab",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe6, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 152,
        mnemonic: "staa",
        operands: OPS_MEMORY,
        little: &[0x97, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 153,
        mnemonic: "staa",
        operands: OPS_MEMORY,
        little: &[0xb7, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 154,
        mnemonic: "staa",
        operands: OPS_MEMORY,
        little: &[0xa7, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 155,
        mnemonic: "staa",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa7, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 156,
        mnemonic: "stab",
        operands: OPS_MEMORY,
        little: &[0xd7, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 157,
        mnemonic: "stab",
        operands: OPS_MEMORY,
        little: &[0xf7, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 158,
        mnemonic: "stab",
        operands: OPS_MEMORY,
        little: &[0xe7, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 159,
        mnemonic: "stab",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe7, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 160,
        mnemonic: "std",
        operands: OPS_MEMORY,
        little: &[0xdd, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 161,
        mnemonic: "std",
        operands: OPS_MEMORY,
        little: &[0xfd, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 162,
        mnemonic: "std",
        operands: OPS_MEMORY,
        little: &[0xed, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 163,
        mnemonic: "std",
        operands: OPS_MEMORY,
        little: &[0x18, 0xed, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 164,
        mnemonic: "stop",
        operands: OPS_NONE,
        little: &[0xcf],
        big: None,
    },
    StaticInstructionDef {
        opcode: 165,
        mnemonic: "sts",
        operands: OPS_MEMORY,
        little: &[0x9f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 166,
        mnemonic: "sts",
        operands: OPS_MEMORY,
        little: &[0xbf, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 167,
        mnemonic: "sts",
        operands: OPS_MEMORY,
        little: &[0xaf, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 168,
        mnemonic: "sts",
        operands: OPS_MEMORY,
        little: &[0x18, 0xaf, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 169,
        mnemonic: "stx",
        operands: OPS_MEMORY,
        little: &[0xdf, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 170,
        mnemonic: "stx",
        operands: OPS_MEMORY,
        little: &[0xff, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 171,
        mnemonic: "stx",
        operands: OPS_MEMORY,
        little: &[0xef, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 172,
        mnemonic: "stx",
        operands: OPS_MEMORY,
        little: &[0xcd, 0xef, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 173,
        mnemonic: "sty",
        operands: OPS_MEMORY,
        little: &[0x18, 0xdf, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 174,
        mnemonic: "sty",
        operands: OPS_MEMORY,
        little: &[0x18, 0xff, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 175,
        mnemonic: "sty",
        operands: OPS_MEMORY,
        little: &[0x1a, 0xef, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 176,
        mnemonic: "sty",
        operands: OPS_MEMORY,
        little: &[0x18, 0xef, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 177,
        mnemonic: "suba",
        operands: OPS_IMMEDIATE,
        little: &[0x80, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 178,
        mnemonic: "suba",
        operands: OPS_MEMORY,
        little: &[0x90, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 179,
        mnemonic: "suba",
        operands: OPS_MEMORY,
        little: &[0xb0, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 180,
        mnemonic: "suba",
        operands: OPS_MEMORY,
        little: &[0xa0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 181,
        mnemonic: "suba",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 182,
        mnemonic: "subb",
        operands: OPS_IMMEDIATE,
        little: &[0xc0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 183,
        mnemonic: "subb",
        operands: OPS_MEMORY,
        little: &[0xd0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 184,
        mnemonic: "subb",
        operands: OPS_MEMORY,
        little: &[0xf0, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 185,
        mnemonic: "subb",
        operands: OPS_MEMORY,
        little: &[0xe0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 186,
        mnemonic: "subb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 187,
        mnemonic: "subd",
        operands: OPS_IMMEDIATE,
        little: &[0x83, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 188,
        mnemonic: "subd",
        operands: OPS_MEMORY,
        little: &[0x93, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 189,
        mnemonic: "subd",
        operands: OPS_MEMORY,
        little: &[0xb3, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 190,
        mnemonic: "subd",
        operands: OPS_MEMORY,
        little: &[0xa3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 191,
        mnemonic: "subd",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 192,
        mnemonic: "addd",
        operands: OPS_IMMEDIATE,
        little: &[0xc3, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 193,
        mnemonic: "bra",
        operands: OPS_BRANCH,
        little: &[0x20, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 194,
        mnemonic: "bsr",
        operands: OPS_BRANCH,
        little: &[0x8d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 195,
        mnemonic: "jmp",
        operands: OPS_BRANCH,
        little: &[0x7e, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 196,
        mnemonic: "jmp",
        operands: OPS_MEMORY,
        little: &[0x6e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 197,
        mnemonic: "jsr",
        operands: OPS_BRANCH,
        little: &[0x9d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 198,
        mnemonic: "ldaa",
        operands: OPS_IMMEDIATE,
        little: &[0x86, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 199,
        mnemonic: "ldaa",
        operands: OPS_MEMORY,
        little: &[0x96, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 200,
        mnemonic: "ldaa",
        operands: OPS_MEMORY,
        little: &[0xb6, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 201,
        mnemonic: "asra",
        operands: OPS_NONE,
        little: &[0x47],
        big: None,
    },
    StaticInstructionDef {
        opcode: 202,
        mnemonic: "asrb",
        operands: OPS_NONE,
        little: &[0x57],
        big: None,
    },
    StaticInstructionDef {
        opcode: 203,
        mnemonic: "asr",
        operands: OPS_MEMORY,
        little: &[0x77, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 204,
        mnemonic: "asr",
        operands: OPS_MEMORY,
        little: &[0x67, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 205,
        mnemonic: "asr",
        operands: OPS_MEMORY,
        little: &[0x18, 0x67, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 206,
        mnemonic: "bcc",
        operands: OPS_BRANCH,
        little: &[0x24, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 207,
        mnemonic: "bcs",
        operands: OPS_BRANCH,
        little: &[0x25, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 208,
        mnemonic: "beq",
        operands: OPS_BRANCH,
        little: &[0x27, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 209,
        mnemonic: "bge",
        operands: OPS_BRANCH,
        little: &[0x2c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 210,
        mnemonic: "bgt",
        operands: OPS_BRANCH,
        little: &[0x2e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 211,
        mnemonic: "bhi",
        operands: OPS_BRANCH,
        little: &[0x22, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 212,
        mnemonic: "bhs",
        operands: OPS_BRANCH,
        little: &[0x24, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 213,
        mnemonic: "ble",
        operands: OPS_BRANCH,
        little: &[0x2f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 214,
        mnemonic: "blo",
        operands: OPS_BRANCH,
        little: &[0x25, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 215,
        mnemonic: "bls",
        operands: OPS_BRANCH,
        little: &[0x23, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 216,
        mnemonic: "blt",
        operands: OPS_BRANCH,
        little: &[0x2d, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 217,
        mnemonic: "bmi",
        operands: OPS_BRANCH,
        little: &[0x2b, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 218,
        mnemonic: "bne",
        operands: OPS_BRANCH,
        little: &[0x26, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 219,
        mnemonic: "bpl",
        operands: OPS_BRANCH,
        little: &[0x2a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 220,
        mnemonic: "brn",
        operands: OPS_BRANCH,
        little: &[0x21, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 221,
        mnemonic: "bvc",
        operands: OPS_BRANCH,
        little: &[0x28, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 222,
        mnemonic: "bvs",
        operands: OPS_BRANCH,
        little: &[0x29, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 223,
        mnemonic: "bclr",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x15, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 224,
        mnemonic: "bclr",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x1d, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 225,
        mnemonic: "bclr",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x18, 0x1d, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 226,
        mnemonic: "brclr",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x13, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 227,
        mnemonic: "brclr",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x1f, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 228,
        mnemonic: "brclr",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x18, 0x1f, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 229,
        mnemonic: "brset",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x12, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 230,
        mnemonic: "brset",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x1e, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 231,
        mnemonic: "brset",
        operands: OPS_MEMORY_IMMEDIATE_BRANCH,
        little: &[0x18, 0x1e, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 232,
        mnemonic: "bset",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x14, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 233,
        mnemonic: "bset",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x1c, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 234,
        mnemonic: "bset",
        operands: OPS_MEMORY_IMMEDIATE,
        little: &[0x18, 0x1c, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 235,
        mnemonic: "bita",
        operands: OPS_IMMEDIATE,
        little: &[0x85, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 236,
        mnemonic: "bita",
        operands: OPS_MEMORY,
        little: &[0x95, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 237,
        mnemonic: "bita",
        operands: OPS_MEMORY,
        little: &[0xb5, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 238,
        mnemonic: "bita",
        operands: OPS_MEMORY,
        little: &[0xa5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 239,
        mnemonic: "bita",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 240,
        mnemonic: "bitb",
        operands: OPS_IMMEDIATE,
        little: &[0xc5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 241,
        mnemonic: "bitb",
        operands: OPS_MEMORY,
        little: &[0xd5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 242,
        mnemonic: "bitb",
        operands: OPS_MEMORY,
        little: &[0xf5, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 243,
        mnemonic: "bitb",
        operands: OPS_MEMORY,
        little: &[0xe5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 244,
        mnemonic: "bitb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe5, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 245,
        mnemonic: "cba",
        operands: OPS_NONE,
        little: &[0x11],
        big: None,
    },
    StaticInstructionDef {
        opcode: 246,
        mnemonic: "clc",
        operands: OPS_NONE,
        little: &[0x0c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 247,
        mnemonic: "cli",
        operands: OPS_NONE,
        little: &[0x0e],
        big: None,
    },
    StaticInstructionDef {
        opcode: 248,
        mnemonic: "clra",
        operands: OPS_NONE,
        little: &[0x4f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 249,
        mnemonic: "clrb",
        operands: OPS_NONE,
        little: &[0x5f],
        big: None,
    },
    StaticInstructionDef {
        opcode: 250,
        mnemonic: "clv",
        operands: OPS_NONE,
        little: &[0x0a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 251,
        mnemonic: "clr",
        operands: OPS_MEMORY,
        little: &[0x7f, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 252,
        mnemonic: "clr",
        operands: OPS_MEMORY,
        little: &[0x6f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 253,
        mnemonic: "clr",
        operands: OPS_MEMORY,
        little: &[0x18, 0x6f, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 254,
        mnemonic: "cmpa",
        operands: OPS_IMMEDIATE,
        little: &[0x81, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 255,
        mnemonic: "cmpa",
        operands: OPS_MEMORY,
        little: &[0x91, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 256,
        mnemonic: "cmpa",
        operands: OPS_MEMORY,
        little: &[0xb1, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 257,
        mnemonic: "cmpa",
        operands: OPS_MEMORY,
        little: &[0xa1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 258,
        mnemonic: "cmpa",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 259,
        mnemonic: "cmpb",
        operands: OPS_IMMEDIATE,
        little: &[0xc1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 260,
        mnemonic: "cmpb",
        operands: OPS_MEMORY,
        little: &[0xd1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 261,
        mnemonic: "cmpb",
        operands: OPS_MEMORY,
        little: &[0xf1, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 262,
        mnemonic: "cmpb",
        operands: OPS_MEMORY,
        little: &[0xe1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 263,
        mnemonic: "cmpb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe1, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 264,
        mnemonic: "coma",
        operands: OPS_NONE,
        little: &[0x43],
        big: None,
    },
    StaticInstructionDef {
        opcode: 265,
        mnemonic: "comb",
        operands: OPS_NONE,
        little: &[0x53],
        big: None,
    },
    StaticInstructionDef {
        opcode: 266,
        mnemonic: "com",
        operands: OPS_MEMORY,
        little: &[0x73, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 267,
        mnemonic: "com",
        operands: OPS_MEMORY,
        little: &[0x63, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 268,
        mnemonic: "com",
        operands: OPS_MEMORY,
        little: &[0x18, 0x63, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 269,
        mnemonic: "cpd",
        operands: OPS_IMMEDIATE,
        little: &[0x1a, 0x83, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 270,
        mnemonic: "cpd",
        operands: OPS_MEMORY,
        little: &[0x1a, 0x93, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 271,
        mnemonic: "cpd",
        operands: OPS_MEMORY,
        little: &[0x1a, 0xb3, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 272,
        mnemonic: "cpd",
        operands: OPS_MEMORY,
        little: &[0x1a, 0xa3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 273,
        mnemonic: "cpd",
        operands: OPS_MEMORY,
        little: &[0xcd, 0xa3, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 274,
        mnemonic: "cpx",
        operands: OPS_IMMEDIATE,
        little: &[0x8c, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 275,
        mnemonic: "cpx",
        operands: OPS_MEMORY,
        little: &[0x9c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 276,
        mnemonic: "cpx",
        operands: OPS_MEMORY,
        little: &[0xbc, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 277,
        mnemonic: "cpx",
        operands: OPS_MEMORY,
        little: &[0xac, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 278,
        mnemonic: "cpx",
        operands: OPS_MEMORY,
        little: &[0xcd, 0xac, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 279,
        mnemonic: "cpy",
        operands: OPS_IMMEDIATE,
        little: &[0x18, 0x8c, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 280,
        mnemonic: "cpy",
        operands: OPS_MEMORY,
        little: &[0x18, 0x9c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 281,
        mnemonic: "cpy",
        operands: OPS_MEMORY,
        little: &[0x18, 0xbc, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 282,
        mnemonic: "cpy",
        operands: OPS_MEMORY,
        little: &[0x1a, 0xac, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 283,
        mnemonic: "cpy",
        operands: OPS_MEMORY,
        little: &[0x18, 0xac, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 284,
        mnemonic: "daa",
        operands: OPS_NONE,
        little: &[0x19],
        big: None,
    },
    StaticInstructionDef {
        opcode: 285,
        mnemonic: "des",
        operands: OPS_NONE,
        little: &[0x34],
        big: None,
    },
    StaticInstructionDef {
        opcode: 286,
        mnemonic: "dex",
        operands: OPS_NONE,
        little: &[0x09],
        big: None,
    },
    StaticInstructionDef {
        opcode: 287,
        mnemonic: "dey",
        operands: OPS_NONE,
        little: &[0x18, 0x09],
        big: None,
    },
    StaticInstructionDef {
        opcode: 288,
        mnemonic: "fdiv",
        operands: OPS_NONE,
        little: &[0x03],
        big: None,
    },
    StaticInstructionDef {
        opcode: 289,
        mnemonic: "idiv",
        operands: OPS_NONE,
        little: &[0x02],
        big: None,
    },
    StaticInstructionDef {
        opcode: 290,
        mnemonic: "ins",
        operands: OPS_NONE,
        little: &[0x31],
        big: None,
    },
    StaticInstructionDef {
        opcode: 291,
        mnemonic: "inx",
        operands: OPS_NONE,
        little: &[0x08],
        big: None,
    },
    StaticInstructionDef {
        opcode: 292,
        mnemonic: "iny",
        operands: OPS_NONE,
        little: &[0x18, 0x08],
        big: None,
    },
    StaticInstructionDef {
        opcode: 293,
        mnemonic: "deca",
        operands: OPS_NONE,
        little: &[0x4a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 294,
        mnemonic: "decb",
        operands: OPS_NONE,
        little: &[0x5a],
        big: None,
    },
    StaticInstructionDef {
        opcode: 295,
        mnemonic: "inca",
        operands: OPS_NONE,
        little: &[0x4c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 296,
        mnemonic: "incb",
        operands: OPS_NONE,
        little: &[0x5c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 297,
        mnemonic: "dec",
        operands: OPS_MEMORY,
        little: &[0x7a, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 298,
        mnemonic: "dec",
        operands: OPS_MEMORY,
        little: &[0x6a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 299,
        mnemonic: "dec",
        operands: OPS_MEMORY,
        little: &[0x18, 0x6a, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 300,
        mnemonic: "inc",
        operands: OPS_MEMORY,
        little: &[0x7c, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 301,
        mnemonic: "inc",
        operands: OPS_MEMORY,
        little: &[0x6c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 302,
        mnemonic: "inc",
        operands: OPS_MEMORY,
        little: &[0x18, 0x6c, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 303,
        mnemonic: "eora",
        operands: OPS_IMMEDIATE,
        little: &[0x88, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 304,
        mnemonic: "eora",
        operands: OPS_MEMORY,
        little: &[0x98, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 305,
        mnemonic: "eora",
        operands: OPS_MEMORY,
        little: &[0xb8, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 306,
        mnemonic: "eora",
        operands: OPS_MEMORY,
        little: &[0xa8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 307,
        mnemonic: "eora",
        operands: OPS_MEMORY,
        little: &[0x18, 0xa8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 308,
        mnemonic: "eorb",
        operands: OPS_IMMEDIATE,
        little: &[0xc8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 309,
        mnemonic: "eorb",
        operands: OPS_MEMORY,
        little: &[0xd8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 310,
        mnemonic: "eorb",
        operands: OPS_MEMORY,
        little: &[0xf8, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 311,
        mnemonic: "eorb",
        operands: OPS_MEMORY,
        little: &[0xe8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 312,
        mnemonic: "eorb",
        operands: OPS_MEMORY,
        little: &[0x18, 0xe8, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 313,
        mnemonic: "jmp",
        operands: OPS_MEMORY,
        little: &[0x18, 0x6e, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 314,
        mnemonic: "jsr",
        operands: OPS_MEMORY,
        little: &[0xbd, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 315,
        mnemonic: "jsr",
        operands: OPS_MEMORY,
        little: &[0xad, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 316,
        mnemonic: "jsr",
        operands: OPS_MEMORY,
        little: &[0x18, 0xad, 0x00],
        big: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Immediate8,
    Immediate16,
    DirectMemory8,
    ExtendedMemory16,
    IndexedX8,
    IndexedY8,
    Relative8,
    DirectTarget8,
    ExtendedTarget16,
}

impl Field {
    const fn width(self) -> usize {
        match self {
            Self::Immediate8
            | Self::DirectMemory8
            | Self::IndexedX8
            | Self::IndexedY8
            | Self::Relative8
            | Self::DirectTarget8 => 1,
            Self::Immediate16 | Self::ExtendedMemory16 | Self::ExtendedTarget16 => 2,
        }
    }
}

const NO_FIELDS: &[Field] = &[];
const IMMEDIATE8: &[Field] = &[Field::Immediate8];
const IMMEDIATE16: &[Field] = &[Field::Immediate16];
const DIRECT_MEMORY8: &[Field] = &[Field::DirectMemory8];
const EXTENDED_MEMORY16: &[Field] = &[Field::ExtendedMemory16];
const INDEXED_X8: &[Field] = &[Field::IndexedX8];
const INDEXED_Y8: &[Field] = &[Field::IndexedY8];
const RELATIVE8: &[Field] = &[Field::Relative8];
const DIRECT_TARGET8: &[Field] = &[Field::DirectTarget8];
const EXTENDED_TARGET16: &[Field] = &[Field::ExtendedTarget16];
const DIRECT_MASK: &[Field] = &[Field::DirectMemory8, Field::Immediate8];
const INDEXED_X_MASK: &[Field] = &[Field::IndexedX8, Field::Immediate8];
const INDEXED_Y_MASK: &[Field] = &[Field::IndexedY8, Field::Immediate8];
const DIRECT_MASK_RELATIVE: &[Field] = &[Field::DirectMemory8, Field::Immediate8, Field::Relative8];
const INDEXED_X_MASK_RELATIVE: &[Field] = &[Field::IndexedX8, Field::Immediate8, Field::Relative8];
const INDEXED_Y_MASK_RELATIVE: &[Field] = &[Field::IndexedY8, Field::Immediate8, Field::Relative8];

fn fields_for(definition: &StaticInstructionDef) -> Result<&'static [Field]> {
    if definition.operands.is_empty() {
        return Ok(NO_FIELDS);
    }

    let fields = match definition.opcode {
        3 | 5 | 32 | 37 | 102 | 107 | 112 | 120 | 129 | 134 | 147 | 177 | 182 | 198 | 235 | 240
        | 254 | 259 | 303 | 308 => IMMEDIATE8,
        63 | 68 | 73 | 78 | 187 | 192 | 269 | 274 | 279 => IMMEDIATE16,
        4 | 33 | 38 | 64 | 69 | 74 | 79 | 103 | 108 | 113 | 117 | 121 | 125 | 130 | 135 | 148
        | 152 | 156 | 160 | 165 | 169 | 173 | 178 | 183 | 188 | 199 | 236 | 241 | 255 | 260
        | 270 | 275 | 280 | 304 | 309 => DIRECT_MEMORY8,
        6 | 8 | 21 | 26 | 34 | 39 | 53 | 65 | 70 | 75 | 80 | 85 | 91 | 98 | 104 | 109 | 114
        | 122 | 126 | 131 | 136 | 141 | 149 | 153 | 157 | 161 | 166 | 170 | 174 | 179 | 184
        | 189 | 200 | 203 | 237 | 242 | 251 | 256 | 261 | 266 | 271 | 276 | 281 | 297 | 300
        | 305 | 310 | 314 => EXTENDED_MEMORY16,
        9 | 22 | 27 | 35 | 40 | 54 | 66 | 71 | 76 | 81 | 86 | 92 | 99 | 105 | 110 | 115 | 118
        | 123 | 127 | 132 | 137 | 142 | 145 | 150 | 154 | 158 | 162 | 167 | 171 | 175 | 180
        | 185 | 190 | 196 | 204 | 238 | 243 | 252 | 257 | 262 | 267 | 272 | 277 | 282 | 298
        | 301 | 306 | 311 | 315 => INDEXED_X8,
        10 | 23 | 28 | 36 | 41 | 55 | 67 | 72 | 77 | 82 | 87 | 93 | 100 | 106 | 111 | 116 | 119
        | 124 | 128 | 133 | 138 | 143 | 146 | 151 | 155 | 159 | 163 | 168 | 172 | 176 | 181
        | 186 | 191 | 205 | 239 | 244 | 253 | 258 | 263 | 268 | 273 | 278 | 283 | 299 | 302
        | 307 | 312 | 313 | 316 => INDEXED_Y8,
        193 | 194 | 206 | 207 | 208 | 209 | 210 | 211 | 212 | 213 | 214 | 215 | 216 | 217 | 218
        | 219 | 220 | 221 | 222 => RELATIVE8,
        195 => EXTENDED_TARGET16,
        197 => DIRECT_TARGET8,
        223 | 232 => DIRECT_MASK,
        224 | 233 => INDEXED_X_MASK,
        225 | 234 => INDEXED_Y_MASK,
        226 | 229 => DIRECT_MASK_RELATIVE,
        227 | 230 => INDEXED_X_MASK_RELATIVE,
        228 | 231 => INDEXED_Y_MASK_RELATIVE,
        _ => return Err(Error::Malformed("M68HC11 operand layout")),
    };
    Ok(fields)
}

fn extension_len(fields: &[Field]) -> usize {
    fields.iter().map(|field| field.width()).sum()
}

fn form_enabled(module: &AsmModule, definition: &StaticInstructionDef) -> Result<bool> {
    if definition.opcode != 49 {
        return Ok(true);
    }
    let mut enabled = false;
    for feature in &module.target().features {
        if module.resolve(*feature)? == "test-mode" {
            enabled = true;
        }
    }
    Ok(enabled)
}

fn concrete(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = concrete(expr)?;
            match op {
                UnaryOp::Neg => value
                    .checked_neg()
                    .ok_or(Error::ValueOutOfRange("expression")),
                UnaryOp::BitNot => Ok(!value),
                UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = concrete(lhs)?;
            let rhs = concrete(rhs)?;
            match op {
                BinaryOp::Add => lhs.checked_add(rhs),
                BinaryOp::Sub => lhs.checked_sub(rhs),
                BinaryOp::Mul => lhs.checked_mul(rhs),
                BinaryOp::Div => lhs.checked_div(rhs),
                BinaryOp::Rem => lhs.checked_rem(rhs),
                BinaryOp::BitAnd => Some(lhs & rhs),
                BinaryOp::BitOr => Some(lhs | rhs),
                BinaryOp::BitXor => Some(lhs ^ rhs),
                BinaryOp::Shl => u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shl(rhs)),
                BinaryOp::Shr => u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shr(rhs)),
                BinaryOp::Eq => Some(if lhs == rhs { -1 } else { 0 }),
                BinaryOp::Ne => Some(if lhs == rhs { 0 } else { -1 }),
                BinaryOp::Lt => Some(if lhs < rhs { -1 } else { 0 }),
                BinaryOp::Gt => Some(if lhs > rhs { -1 } else { 0 }),
                BinaryOp::Le => Some(if lhs <= rhs { -1 } else { 0 }),
                BinaryOp::Ge => Some(if lhs >= rhs { -1 } else { 0 }),
            }
            .ok_or(Error::ValueOutOfRange("expression"))
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("relocatable expression"))
        }
    }
}

fn unsigned8(value: i128) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange("8-bit operand"))
}

fn unsigned16(value: i128) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange("16-bit operand"))
}

fn relative8(value: i128) -> Result<u8> {
    let value = i8::try_from(value).map_err(|_| Error::ValueOutOfRange("relative offset"))?;
    Ok(value.to_be_bytes()[0])
}

fn memory_value(
    module: &AsmModule,
    operand: &Operand,
    expected_base: Option<&str>,
) -> Result<i128> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("M68HC11 memory index"));
    }
    match (memory.base.as_ref(), expected_base) {
        (None, None) => {}
        (Some(base), Some(expected)) if module.resolve(base.name)? == expected => {}
        _ => return Err(Error::Unsupported("M68HC11 memory base")),
    }
    let displacement = memory
        .displacement
        .as_ref()
        .ok_or(Error::Unsupported("M68HC11 memory displacement"))?;
    concrete(displacement)
}

fn encode_field(
    module: &AsmModule,
    operand: &Operand,
    field: Field,
    bytes: &mut Vec<u8>,
) -> Result<()> {
    match (field, operand) {
        (Field::Immediate8, Operand::Immediate(expr))
        | (Field::DirectTarget8, Operand::Expression(expr)) => {
            bytes.push(unsigned8(concrete(expr)?)?);
        }
        (Field::Immediate16, Operand::Immediate(expr))
        | (Field::ExtendedTarget16, Operand::Expression(expr)) => {
            bytes.extend_from_slice(&unsigned16(concrete(expr)?)?.to_be_bytes());
        }
        (Field::DirectMemory8, _) => {
            bytes.push(unsigned8(memory_value(module, operand, None)?)?);
        }
        (Field::ExtendedMemory16, _) => {
            bytes.extend_from_slice(
                &unsigned16(memory_value(module, operand, None)?)?.to_be_bytes(),
            );
        }
        (Field::IndexedX8, _) => {
            bytes.push(unsigned8(memory_value(module, operand, Some("x"))?)?);
        }
        (Field::IndexedY8, _) => {
            bytes.push(unsigned8(memory_value(module, operand, Some("y"))?)?);
        }
        (Field::Relative8, Operand::Expression(expr)) => bytes.push(relative8(concrete(expr)?)?),
        _ => return Err(Error::Unsupported("instruction operand form")),
    }
    Ok(())
}

fn opcode_prefix<'a>(definition: &'a StaticInstructionDef, fields: &[Field]) -> Result<&'a [u8]> {
    let prefix_len = definition
        .little
        .len()
        .checked_sub(extension_len(fields))
        .ok_or(Error::Malformed("M68HC11 instruction size"))?;
    if prefix_len == 0 {
        return Err(Error::Malformed("M68HC11 opcode prefix"));
    }
    definition
        .little
        .get(..prefix_len)
        .ok_or(Error::Malformed("M68HC11 opcode prefix"))
}

fn encode_form(
    module: &AsmModule,
    instruction: &Instruction,
    definition: &StaticInstructionDef,
) -> Result<Vec<u8>> {
    let fields = fields_for(definition)?;
    if instruction.operands.len() != fields.len() {
        return Err(Error::Unsupported("instruction operand form"));
    }
    let prefix = opcode_prefix(definition, fields)?;
    let mut bytes = prefix.to_vec();
    for (operand, field) in instruction.operands.iter().zip(fields) {
        encode_field(module, operand, *field, &mut bytes)?;
    }
    Ok(bytes)
}

fn decode_memory(module: &mut AsmModule, value: i128, base: Option<&str>) -> Result<Operand> {
    let base = match base {
        Some(name) => Some(Register {
            name: module.intern(name)?,
            class: None,
            index: None,
        }),
        None => None,
    };
    Ok(Operand::Memory(MemoryOperand {
        base,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(value)),
    }))
}

fn read_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8> {
    let value = *bytes
        .get(*cursor)
        .ok_or(Error::Malformed("M68HC11 extension byte"))?;
    *cursor += 1;
    Ok(value)
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16> {
    let high = read_u8(bytes, cursor)?;
    let low = read_u8(bytes, cursor)?;
    Ok(u16::from_be_bytes([high, low]))
}

fn decode_field(
    module: &mut AsmModule,
    bytes: &[u8],
    cursor: &mut usize,
    field: Field,
) -> Result<Operand> {
    let operand = match field {
        Field::Immediate8 => {
            let value = read_u8(bytes, cursor)?;
            Operand::Immediate(Expr::Integer(i128::from(value)))
        }
        Field::Immediate16 => {
            let value = read_u16(bytes, cursor)?;
            Operand::Immediate(Expr::Integer(i128::from(value)))
        }
        Field::DirectMemory8 => {
            let value = read_u8(bytes, cursor)?;
            decode_memory(module, i128::from(value), None)?
        }
        Field::ExtendedMemory16 => {
            let value = read_u16(bytes, cursor)?;
            decode_memory(module, i128::from(value), None)?
        }
        Field::IndexedX8 => {
            let value = read_u8(bytes, cursor)?;
            decode_memory(module, i128::from(value), Some("x"))?
        }
        Field::IndexedY8 => {
            let value = read_u8(bytes, cursor)?;
            decode_memory(module, i128::from(value), Some("y"))?
        }
        Field::Relative8 => {
            let value = i8::from_be_bytes([read_u8(bytes, cursor)?]);
            Operand::Expression(Expr::Integer(i128::from(value)))
        }
        Field::DirectTarget8 => {
            let value = read_u8(bytes, cursor)?;
            Operand::Expression(Expr::Integer(i128::from(value)))
        }
        Field::ExtendedTarget16 => {
            let value = read_u16(bytes, cursor)?;
            Operand::Expression(Expr::Integer(i128::from(value)))
        }
    };
    Ok(operand)
}

/// M68HC11 backend registered by the assembly target registry.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Creates an M68HC11 backend backed by the clean-room typed codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the number of instruction forms in the backend table.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTIONS.len()
    }

    /// Returns static family metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M68hc11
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
        let mut recognized = false;
        let mut operand_error = None;
        for definition in INSTRUCTIONS {
            if definition.mnemonic != mnemonic
                || (instruction.opcode != 0 && instruction.opcode != definition.opcode)
                || !form_enabled(module, definition)?
            {
                continue;
            }
            recognized = true;
            match encode_form(module, instruction, definition) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    if operand_error.is_none() {
                        operand_error = Some(error);
                    }
                }
            }
        }
        if recognized {
            Err(operand_error.unwrap_or(Error::Unsupported("instruction operand form")))
        } else {
            Err(Error::Unsupported("instruction encoding"))
        }
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        for definition in INSTRUCTIONS {
            let fields = fields_for(definition)?;
            let size = definition.little.len();
            let Some(encoded) = bytes.get(..size) else {
                continue;
            };
            if !form_enabled(module, definition)? {
                continue;
            }
            let prefix = opcode_prefix(definition, fields)?;
            if !encoded.starts_with(prefix) {
                continue;
            }

            let mnemonic = module.intern(definition.mnemonic)?;
            let mut instruction = Instruction::new(definition.opcode, mnemonic);
            let mut cursor = prefix.len();
            for field in fields {
                instruction
                    .operands
                    .push(decode_field(module, encoded, &mut cursor, *field)?);
            }
            if definition.opcode == 49 {
                instruction.features.push(module.intern("test-mode")?);
            }
            instruction.encoding = Some(InstructionEncoding {
                bytes: encoded.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, size)));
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
    use alloc::format;
    use alloc::vec;
    use stratum_asm::AsmTarget;

    const BAD_LAYOUT: StaticInstructionDef = StaticInstructionDef {
        opcode: 999,
        mnemonic: "bad",
        operands: OPS_IMMEDIATE,
        little: &[0xaa, 0x00],
        big: None,
    };
    const BAD_SIZE: StaticInstructionDef = StaticInstructionDef {
        opcode: 63,
        mnemonic: "bad",
        operands: OPS_IMMEDIATE,
        little: &[0xaa],
        big: None,
    };
    const BAD_PREFIX: StaticInstructionDef = StaticInstructionDef {
        opcode: 1,
        mnemonic: "bad",
        operands: OPS_NONE,
        little: &[],
        big: None,
    };

    fn module(test_mode: bool) -> AsmModule {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M68hc11));
        if test_mode {
            let feature = module.intern("test-mode").unwrap();
            module.target_mut().features.push(feature);
        }
        module
    }

    fn memory(module: &mut AsmModule, value: i128, base: Option<&str>) -> Operand {
        let base = base.map(|name| Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        });
        Operand::Memory(MemoryOperand {
            base,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(value)),
        })
    }

    fn sample_operand(module: &mut AsmModule, field: Field) -> Operand {
        match field {
            Field::Immediate8 => Operand::Immediate(Expr::Integer(0x5a)),
            Field::Immediate16 => Operand::Immediate(Expr::Integer(0x1234)),
            Field::DirectMemory8 => memory(module, 0x56, None),
            Field::ExtendedMemory16 => memory(module, 0x3456, None),
            Field::IndexedX8 => memory(module, 0x12, Some("x")),
            Field::IndexedY8 => memory(module, 0x34, Some("y")),
            Field::Relative8 => Operand::Expression(Expr::Integer(-2)),
            Field::DirectTarget8 => Operand::Expression(Expr::Integer(0x78)),
            Field::ExtendedTarget16 => Operand::Expression(Expr::Integer(0x5678)),
        }
    }

    fn sample_bytes(definition: &StaticInstructionDef, fields: &[Field]) -> Vec<u8> {
        let prefix_len = definition.little.len() - extension_len(fields);
        let mut bytes = definition.little.get(..prefix_len).unwrap().to_vec();
        for field in fields {
            match field {
                Field::Immediate8 => bytes.push(0x5a),
                Field::Immediate16 => bytes.extend_from_slice(&[0x12, 0x34]),
                Field::DirectMemory8 => bytes.push(0x56),
                Field::ExtendedMemory16 => bytes.extend_from_slice(&[0x34, 0x56]),
                Field::IndexedX8 => bytes.push(0x12),
                Field::IndexedY8 => bytes.push(0x34),
                Field::Relative8 => bytes.push(0xfe),
                Field::DirectTarget8 => bytes.push(0x78),
                Field::ExtendedTarget16 => bytes.extend_from_slice(&[0x56, 0x78]),
            }
        }
        bytes
    }

    const fn canonical_opcode(opcode: u32) -> u32 {
        match opcode {
            139 => 83,
            140 => 84,
            141 => 85,
            142 => 86,
            143 => 87,
            144 => 88,
            212 => 206,
            214 => 207,
            _ => opcode,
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
    fn every_approved_form_encodes_and_canonically_round_trips() {
        let backend = Backend::new();
        let mut module = module(true);

        for definition in INSTRUCTIONS {
            let fields = fields_for(definition).unwrap();
            let operands = fields
                .iter()
                .map(|field| sample_operand(&mut module, *field))
                .collect();
            let instruction = make_instruction(
                &mut module,
                definition.opcode,
                definition.mnemonic,
                operands,
            );
            let expected = sample_bytes(definition, fields);
            let encoded = backend.encode_instruction(&module, &instruction).unwrap();
            assert_eq!(encoded, expected, "form {}", definition.opcode);

            let (decoded, used) = backend
                .decode_instruction(&mut module, &encoded)
                .unwrap()
                .unwrap();
            assert_eq!(used, encoded.len(), "form {}", definition.opcode);
            assert_eq!(decoded.opcode, canonical_opcode(definition.opcode));
            assert_eq!(decoded.operands, instruction.operands);
            let encoding = decoded.encoding.as_ref().unwrap();
            assert!(encoding.canonical);
            assert_eq!(encoding.bytes, encoded);
            assert_eq!(
                backend.encode_instruction(&module, &decoded).unwrap(),
                encoded
            );
        }
    }

    #[test]
    fn immediate_relative_and_target_boundaries_are_checked() {
        let backend = Backend::new();
        let mut module = module(false);

        for value in [0, 255] {
            let instruction = make_instruction(
                &mut module,
                3,
                "adca",
                vec![Operand::Immediate(Expr::Integer(value))],
            );
            assert!(backend.encode_instruction(&module, &instruction).is_ok());
        }
        for value in [-1, 256] {
            let instruction = make_instruction(
                &mut module,
                3,
                "adca",
                vec![Operand::Immediate(Expr::Integer(value))],
            );
            assert!(matches!(
                backend.encode_instruction(&module, &instruction),
                Err(Error::ValueOutOfRange(_))
            ));
        }

        for value in [0, 65_535] {
            let instruction = make_instruction(
                &mut module,
                63,
                "ldd",
                vec![Operand::Immediate(Expr::Integer(value))],
            );
            assert!(backend.encode_instruction(&module, &instruction).is_ok());
        }
        for value in [-1, 65_536] {
            let instruction = make_instruction(
                &mut module,
                63,
                "ldd",
                vec![Operand::Immediate(Expr::Integer(value))],
            );
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }

        for value in [-128, 127] {
            let instruction = make_instruction(
                &mut module,
                193,
                "bra",
                vec![Operand::Expression(Expr::Integer(value))],
            );
            assert!(backend.encode_instruction(&module, &instruction).is_ok());
        }
        for value in [-129, 128] {
            let instruction = make_instruction(
                &mut module,
                193,
                "bra",
                vec![Operand::Expression(Expr::Integer(value))],
            );
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }

        let direct = make_instruction(
            &mut module,
            197,
            "jsr",
            vec![Operand::Expression(Expr::Integer(0xff))],
        );
        assert_eq!(
            backend.encode_instruction(&module, &direct).unwrap(),
            [0x9d, 0xff]
        );
        let extended = make_instruction(
            &mut module,
            195,
            "jmp",
            vec![Operand::Expression(Expr::Integer(0x1234))],
        );
        assert_eq!(
            backend.encode_instruction(&module, &extended).unwrap(),
            [0x7e, 0x12, 0x34]
        );
    }

    #[test]
    fn memory_modes_are_typed_and_strictly_validated() {
        let backend = Backend::new();
        let mut module = module(false);

        let cases = [
            (4, "adca", memory(&mut module, 0xff, None), vec![0x99, 0xff]),
            (
                6,
                "adda",
                memory(&mut module, 0xffff, None),
                vec![0xbb, 0xff, 0xff],
            ),
            (
                9,
                "adca",
                memory(&mut module, 0xff, Some("x")),
                vec![0xa9, 0xff],
            ),
            (
                10,
                "adca",
                memory(&mut module, 0xff, Some("y")),
                vec![0x18, 0xa9, 0xff],
            ),
        ];
        for (opcode, mnemonic, operand, expected) in cases {
            let instruction = make_instruction(&mut module, opcode, mnemonic, vec![operand]);
            assert_eq!(
                backend.encode_instruction(&module, &instruction).unwrap(),
                expected
            );
        }

        for value in [-1, 256] {
            let operand = memory(&mut module, value, None);
            let instruction = make_instruction(&mut module, 4, "adca", vec![operand]);
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }
        for value in [-1, 65_536] {
            let operand = memory(&mut module, value, None);
            let instruction = make_instruction(&mut module, 6, "adda", vec![operand]);
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }

        let wrong_base = memory(&mut module, 1, Some("y"));
        let instruction = make_instruction(&mut module, 9, "adca", vec![wrong_base]);
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let direct_with_base = memory(&mut module, 1, Some("x"));
        let instruction = make_instruction(&mut module, 4, "adca", vec![direct_with_base]);
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut malformed = MemoryOperand::new();
        let instruction = make_instruction(
            &mut module,
            9,
            "adca",
            vec![Operand::Memory(malformed.clone())],
        );
        assert!(backend.encode_instruction(&module, &instruction).is_err());
        malformed.base = Some(Register {
            name: module.intern("x").unwrap(),
            class: None,
            index: None,
        });
        malformed.displacement = Some(Expr::Integer(1));
        malformed.index = malformed.base;
        let instruction = make_instruction(
            &mut module,
            9,
            "adca",
            vec![Operand::Memory(malformed.clone())],
        );
        assert!(backend.encode_instruction(&module, &instruction).is_err());
        malformed.index = None;
        malformed.scale = 2;
        let instruction =
            make_instruction(&mut module, 9, "adca", vec![Operand::Memory(malformed)]);
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn multi_extension_forms_preserve_documented_byte_order() {
        let backend = Backend::new();
        let mut module = module(false);
        let indexed = memory(&mut module, 0x12, Some("y"));
        let instruction = make_instruction(
            &mut module,
            228,
            "brclr",
            vec![
                indexed,
                Operand::Immediate(Expr::Integer(0xa5)),
                Operand::Expression(Expr::Integer(-2)),
            ],
        );
        assert_eq!(
            backend.encode_instruction(&module, &instruction).unwrap(),
            [0x18, 0x1f, 0x12, 0xa5, 0xfe]
        );
        let (decoded, used) = backend
            .decode_instruction(&mut module, &[0x18, 0x1f, 0x12, 0xa5, 0xfe])
            .unwrap()
            .unwrap();
        assert_eq!(used, 5);
        assert_eq!(decoded.operands, instruction.operands);
    }

    #[test]
    fn mode_is_gated_for_encoding_and_decoding() {
        let backend = Backend::new();
        let mut module = module(false);
        let test = make_instruction(&mut module, 49, "test", vec![]);
        assert!(backend.encode_instruction(&module, &test).is_err());
        assert!(
            backend
                .decode_instruction(&mut module, &[0x00])
                .unwrap()
                .is_none()
        );

        let feature = module.intern("test-mode").unwrap();
        module.target_mut().features.push(feature);
        assert_eq!(backend.encode_instruction(&module, &test).unwrap(), [0x00]);
        let (decoded, used) = backend
            .decode_instruction(&mut module, &[0x00])
            .unwrap()
            .unwrap();
        assert_eq!(used, 1);
        assert_eq!(decoded.opcode, 49);
        assert_eq!(decoded.features, vec![feature]);
    }

    #[test]
    fn aliases_and_opcode_zero_use_explicit_canonical_policy() {
        let backend = Backend::new();
        let mut module = module(false);
        let aliases: &[(&[u8], u32, &str)] = &[
            (&[0x48], 83, "lsla"),
            (&[0x58], 84, "lslb"),
            (&[0x78, 0x12, 0x34], 85, "lsl"),
            (&[0x68, 0x12], 86, "lsl"),
            (&[0x18, 0x68, 0x12], 87, "lsl"),
            (&[0x05], 88, "lsld"),
            (&[0x24, 0xfe], 206, "bcc"),
            (&[0x25, 0xfe], 207, "bcs"),
        ];
        for &(bytes, opcode, mnemonic) in aliases {
            let (decoded, _) = backend
                .decode_instruction(&mut module, bytes)
                .unwrap()
                .unwrap();
            assert_eq!(decoded.opcode, opcode);
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnemonic);
        }

        let direct_operand = memory(&mut module, 0x12, None);
        let direct = make_instruction(&mut module, 0, "adca", vec![direct_operand]);
        assert_eq!(
            backend.encode_instruction(&module, &direct).unwrap(),
            [0x99, 0x12]
        );
        let extended_operand = memory(&mut module, 0x1234, None);
        let extended = make_instruction(&mut module, 0, "adca", vec![extended_operand]);
        assert_eq!(
            backend.encode_instruction(&module, &extended).unwrap(),
            [0xb9, 0x12, 0x34]
        );
    }

    #[test]
    fn malformed_and_unresolved_inputs_are_rejected_without_raw_fallback() {
        let backend = Backend::new();
        let mut module = module(false);
        let symbol = module.intern("external").unwrap();
        let unresolved = make_instruction(
            &mut module,
            3,
            "adca",
            vec![Operand::Immediate(Expr::Symbol(symbol))],
        );
        assert!(backend.encode_instruction(&module, &unresolved).is_err());
        let unresolved_memory = Operand::Memory(MemoryOperand {
            displacement: Some(Expr::Symbol(symbol)),
            ..MemoryOperand::new()
        });
        let unresolved = make_instruction(&mut module, 4, "adca", vec![unresolved_memory]);
        assert!(backend.encode_instruction(&module, &unresolved).is_err());

        let wrong_kind = make_instruction(
            &mut module,
            3,
            "adca",
            vec![Operand::Expression(Expr::Integer(1))],
        );
        assert!(backend.encode_instruction(&module, &wrong_kind).is_err());
        let wrong_count = make_instruction(&mut module, 3, "adca", vec![]);
        assert!(backend.encode_instruction(&module, &wrong_count).is_err());
        let wrong_opcode = make_instruction(
            &mut module,
            4,
            "adca",
            vec![Operand::Immediate(Expr::Integer(1))],
        );
        assert!(backend.encode_instruction(&module, &wrong_opcode).is_err());
        let unknown = make_instruction(&mut module, 0, "unknown", vec![]);
        assert!(backend.encode_instruction(&module, &unknown).is_err());

        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .decode_instruction(&mut module, &[0x18])
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .decode_instruction(&mut module, &[0x41])
                .unwrap()
                .is_none()
        );

        assert!(fields_for(&BAD_LAYOUT).is_err());
        let bad = make_instruction(
            &mut module,
            63,
            "bad",
            vec![Operand::Immediate(Expr::Integer(1))],
        );
        assert!(encode_form(&module, &bad, &BAD_SIZE).is_err());
        let bad = make_instruction(&mut module, 1, "bad", vec![]);
        assert!(encode_form(&module, &bad, &BAD_PREFIX).is_err());
    }

    #[test]
    fn absolute_expression_operators_are_resolved_before_range_checks() {
        let unary = [
            (UnaryOp::Neg, -2),
            (UnaryOp::BitNot, !2),
            (UnaryOp::LogicalNot, 0),
        ];
        for (op, expected) in unary {
            assert_eq!(
                concrete(&Expr::unary(op, Expr::Integer(2))).unwrap(),
                expected
            );
        }
        assert_eq!(
            concrete(&Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0))).unwrap(),
            1
        );

        let binary = [
            (BinaryOp::Add, 9),
            (BinaryOp::Sub, 3),
            (BinaryOp::Mul, 18),
            (BinaryOp::Div, 2),
            (BinaryOp::Rem, 0),
            (BinaryOp::BitAnd, 2),
            (BinaryOp::BitOr, 7),
            (BinaryOp::BitXor, 5),
            (BinaryOp::Shl, 48),
            (BinaryOp::Shr, 0),
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ];
        for (op, expected) in binary {
            assert_eq!(
                concrete(&Expr::binary(op, Expr::Integer(6), Expr::Integer(3))).unwrap(),
                expected
            );
        }
        let comparisons = [
            (BinaryOp::Eq, 3, 3, -1),
            (BinaryOp::Ne, 3, 3, 0),
            (BinaryOp::Lt, 3, 6, -1),
            (BinaryOp::Gt, 3, 6, 0),
            (BinaryOp::Le, 3, 6, -1),
            (BinaryOp::Ge, 3, 6, 0),
        ];
        for (op, lhs, rhs, expected) in comparisons {
            assert_eq!(
                concrete(&Expr::binary(op, Expr::Integer(lhs), Expr::Integer(rhs))).unwrap(),
                expected
            );
        }
        assert!(
            concrete(&Expr::binary(
                BinaryOp::Div,
                Expr::Integer(1),
                Expr::Integer(0)
            ))
            .is_err()
        );
        assert!(concrete(&Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN))).is_err());
    }

    #[test]
    fn public_metadata_and_constructors_are_consistent() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::M68hc11);
        assert_eq!(backend.instruction_count(), 316);
        assert_eq!(backend.metadata(), METADATA);
        #[expect(
            clippy::default_constructed_unit_structs,
            reason = "exercise the public Default implementation"
        )]
        let default = Backend::default();
        assert_eq!(default.family(), IsaFamily::M68hc11);
        assert!(format!("{backend:?}").contains("Backend"));
    }

    #[test]
    fn non_test_mode_features_do_not_enable_test_opcode() {
        let mut module = module(false);
        let base_feature = module.intern("base").unwrap();
        module.target_mut().features.push(base_feature);
        let test_mnemonic = module.intern("test").unwrap();
        let instruction = Instruction::new(49, test_mnemonic);
        assert!(backend().encode_instruction(&module, &instruction).is_err());
    }
}

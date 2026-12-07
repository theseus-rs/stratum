#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::{Architecture, Endianness};

/// One semantic raw-word preservation form; `.word` and `.inst` are spelling aliases.
const RAW_FORMS: usize = 1;
const NOP_WORD: u32 = 0x0100_0000;
const RETL_WORD: u32 = 0x81c3_e008;
const RET_WORD: u32 = 0x81c7_e008;
const RESTORE_WORD: u32 = 0x81e8_0000;
const DONE_WORD: u32 = 0x81f0_0000;
const RETRY_WORD: u32 = 0x83f0_0000;

/// Exact public signature count for the declared reviewed union.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + FIXED_DEFS.len()
    + BRANCH_DEFS.len()
    + FP_BRANCH_DEFS.len()
    + TRAP_DEFS.len()
    + INT_DEFS.len()
    + LOAD_STORE_DEFS.len()
    + FP_OP_DEFS.len()
    + 11;

/// Digest of the exact 166-signature declared-scope inventory.
pub const MANIFEST_SHA256: &str =
    "feb3cca65c4816a4f66b909d5359941df0c81de8cc365658f11c3b10d0cfceb5";

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "SPARC International, The SPARC Architecture Manual, Version 8",
        license: "Public specification terms; independently expressed neutral facts only; source copyright and terms remain with SPARC International",
        baseline: "Revision SAV080SI9308; Appendix F, printed pages 227-231; reviewed PDF SHA-256 af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38",
    },
    TableProvenance {
        source: "SPARC International, The SPARC Architecture Manual, Version 9",
        license: "Public specification terms; independently expressed neutral facts only; source copyright and terms remain with SPARC International",
        baseline: "Revision SAV09R1459912; normative Appendix A and Appendix E opcode maps; reviewed PDF SHA-256 72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62",
    },
    TableProvenance {
        source: "Stratum first-party SPARC backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Exact declared inventory be/asm/sparc/spec/sparc-v8-v9-declared.tsv SHA-256 feb3cca65c4816a4f66b909d5359941df0c81de8cc365658f11c3b10d0cfceb5; validation evidence is maintained separately in docs/provenance/backends/families.json",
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
    "sparcv8",
    "sparcv9",
    "integer",
    "floating-point",
    "privileged",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x01],
        big: Some(&[0x01, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "retl",
        operands: &[],
        little: &[0x08, 0xe0, 0xc3, 0x81],
        big: Some(&[0x81, 0xc3, 0xe0, 0x08]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "ret",
        operands: &[],
        little: &[0x08, 0xe0, 0xc7, 0x81],
        big: Some(&[0x81, 0xc7, 0xe0, 0x08]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for SPARC.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Sparc,
    aliases: &["sparc", "sparc64", "sparcv9"],
    modes: &["sparc32", "sparcv8", "sparcv9", "sparc64"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized SPARC assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Sparc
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
        let word = encode_word(module, mnemonic, &instruction.operands)?;
        Ok(word_bytes(module, word))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(raw) = bytes.get(..4) else {
            return Ok(None);
        };
        let raw: [u8; 4] = raw
            .try_into()
            .ok()
            .ok_or(Error::Malformed("sparc instruction width"))?;
        let word = match endian(module) {
            Endianness::Big => u32::from_be_bytes(raw),
            Endianness::Little => u32::from_le_bytes(raw),
        };
        Ok(Some((decode_word(module, word, raw)?, 4)))
    }
}

/// Constructs a new SPARC [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn is_v9(module: &AsmModule) -> bool {
    module
        .target()
        .spec
        .is_some_and(|spec| spec.arch == Architecture::Sparc64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterClass {
    Gpr,
    Fpr,
    Asr,
    Pr,
}

#[derive(Debug, Clone, Copy)]
enum Operand2 {
    Register(u8),
    Immediate(i128),
}

#[derive(Debug, Clone, Copy)]
struct FixedDef {
    mnemonic: &'static str,
    word: u32,
}

#[derive(Debug, Clone, Copy)]
struct CondDef {
    mnemonic: &'static str,
    cond: u8,
}

#[derive(Debug, Clone, Copy)]
enum IntKind {
    Alu,
    Shift32,
    Shift64,
}

#[derive(Debug, Clone, Copy)]
struct IntDef {
    mnemonic: &'static str,
    op3: u8,
    kind: IntKind,
}

#[derive(Debug, Clone, Copy)]
enum MemoryKind {
    Load(RegisterClass),
    Store(RegisterClass),
}

#[derive(Debug, Clone, Copy)]
struct LoadStoreDef {
    mnemonic: &'static str,
    op3: u8,
    kind: MemoryKind,
}

#[derive(Debug, Clone, Copy)]
enum FpKind {
    Unary,
    Binary,
    Compare,
}

#[derive(Debug, Clone, Copy)]
struct FpOpDef {
    mnemonic: &'static str,
    op3: u8,
    opf: u16,
    kind: FpKind,
}

const FIXED_DEFS: &[FixedDef] = &[
    FixedDef {
        mnemonic: "nop",
        word: NOP_WORD,
    },
    FixedDef {
        mnemonic: "retl",
        word: RETL_WORD,
    },
    FixedDef {
        mnemonic: "ret",
        word: RET_WORD,
    },
    FixedDef {
        mnemonic: "restore",
        word: RESTORE_WORD,
    },
    FixedDef {
        mnemonic: "done",
        word: DONE_WORD,
    },
    FixedDef {
        mnemonic: "retry",
        word: RETRY_WORD,
    },
];

const BRANCH_DEFS: &[CondDef] = &[
    CondDef {
        mnemonic: "bn",
        cond: 0x0,
    },
    CondDef {
        mnemonic: "be",
        cond: 0x1,
    },
    CondDef {
        mnemonic: "ble",
        cond: 0x2,
    },
    CondDef {
        mnemonic: "bl",
        cond: 0x3,
    },
    CondDef {
        mnemonic: "bleu",
        cond: 0x4,
    },
    CondDef {
        mnemonic: "bcs",
        cond: 0x5,
    },
    CondDef {
        mnemonic: "blu",
        cond: 0x5,
    },
    CondDef {
        mnemonic: "bneg",
        cond: 0x6,
    },
    CondDef {
        mnemonic: "bvs",
        cond: 0x7,
    },
    CondDef {
        mnemonic: "ba",
        cond: 0x8,
    },
    CondDef {
        mnemonic: "b",
        cond: 0x8,
    },
    CondDef {
        mnemonic: "bne",
        cond: 0x9,
    },
    CondDef {
        mnemonic: "bg",
        cond: 0xa,
    },
    CondDef {
        mnemonic: "bge",
        cond: 0xb,
    },
    CondDef {
        mnemonic: "bgu",
        cond: 0xc,
    },
    CondDef {
        mnemonic: "bcc",
        cond: 0xd,
    },
    CondDef {
        mnemonic: "bgeu",
        cond: 0xd,
    },
    CondDef {
        mnemonic: "bpos",
        cond: 0xe,
    },
    CondDef {
        mnemonic: "bvc",
        cond: 0xf,
    },
];

const FP_BRANCH_DEFS: &[CondDef] = &[
    CondDef {
        mnemonic: "fbn",
        cond: 0x0,
    },
    CondDef {
        mnemonic: "fbne",
        cond: 0x1,
    },
    CondDef {
        mnemonic: "fblg",
        cond: 0x2,
    },
    CondDef {
        mnemonic: "fbul",
        cond: 0x3,
    },
    CondDef {
        mnemonic: "fbl",
        cond: 0x4,
    },
    CondDef {
        mnemonic: "fbug",
        cond: 0x5,
    },
    CondDef {
        mnemonic: "fbg",
        cond: 0x6,
    },
    CondDef {
        mnemonic: "fbu",
        cond: 0x7,
    },
    CondDef {
        mnemonic: "fba",
        cond: 0x8,
    },
    CondDef {
        mnemonic: "fbe",
        cond: 0x9,
    },
    CondDef {
        mnemonic: "fbue",
        cond: 0xa,
    },
    CondDef {
        mnemonic: "fbge",
        cond: 0xb,
    },
    CondDef {
        mnemonic: "fbuge",
        cond: 0xc,
    },
    CondDef {
        mnemonic: "fble",
        cond: 0xd,
    },
    CondDef {
        mnemonic: "fbule",
        cond: 0xe,
    },
    CondDef {
        mnemonic: "fbo",
        cond: 0xf,
    },
];

const TRAP_DEFS: &[CondDef] = &[
    CondDef {
        mnemonic: "tn",
        cond: 0x0,
    },
    CondDef {
        mnemonic: "te",
        cond: 0x1,
    },
    CondDef {
        mnemonic: "tle",
        cond: 0x2,
    },
    CondDef {
        mnemonic: "tl",
        cond: 0x3,
    },
    CondDef {
        mnemonic: "tleu",
        cond: 0x4,
    },
    CondDef {
        mnemonic: "tcs",
        cond: 0x5,
    },
    CondDef {
        mnemonic: "tneg",
        cond: 0x6,
    },
    CondDef {
        mnemonic: "tvs",
        cond: 0x7,
    },
    CondDef {
        mnemonic: "ta",
        cond: 0x8,
    },
    CondDef {
        mnemonic: "tne",
        cond: 0x9,
    },
    CondDef {
        mnemonic: "tg",
        cond: 0xa,
    },
    CondDef {
        mnemonic: "tge",
        cond: 0xb,
    },
    CondDef {
        mnemonic: "tgu",
        cond: 0xc,
    },
    CondDef {
        mnemonic: "tcc",
        cond: 0xd,
    },
    CondDef {
        mnemonic: "tpos",
        cond: 0xe,
    },
    CondDef {
        mnemonic: "tvc",
        cond: 0xf,
    },
];

const INT_DEFS: &[IntDef] = &[
    IntDef {
        mnemonic: "add",
        op3: 0x00,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "and",
        op3: 0x01,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "or",
        op3: 0x02,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "xor",
        op3: 0x03,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "sub",
        op3: 0x04,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "andn",
        op3: 0x05,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "orn",
        op3: 0x06,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "xnor",
        op3: 0x07,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "addx",
        op3: 0x08,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "umul",
        op3: 0x0a,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "smul",
        op3: 0x0b,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "subx",
        op3: 0x0c,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "udiv",
        op3: 0x0e,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "sdiv",
        op3: 0x0f,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "addcc",
        op3: 0x10,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "andcc",
        op3: 0x11,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "orcc",
        op3: 0x12,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "xorcc",
        op3: 0x13,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "subcc",
        op3: 0x14,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "andncc",
        op3: 0x15,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "orncc",
        op3: 0x16,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "xnorcc",
        op3: 0x17,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "addxcc",
        op3: 0x18,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "umulcc",
        op3: 0x1a,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "smulcc",
        op3: 0x1b,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "subxcc",
        op3: 0x1c,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "udivcc",
        op3: 0x1e,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "sdivcc",
        op3: 0x1f,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "taddcc",
        op3: 0x20,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "tsubcc",
        op3: 0x21,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "taddcctv",
        op3: 0x22,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "tsubcctv",
        op3: 0x23,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "mulscc",
        op3: 0x24,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "sll",
        op3: 0x25,
        kind: IntKind::Shift32,
    },
    IntDef {
        mnemonic: "srl",
        op3: 0x26,
        kind: IntKind::Shift32,
    },
    IntDef {
        mnemonic: "sra",
        op3: 0x27,
        kind: IntKind::Shift32,
    },
    IntDef {
        mnemonic: "sllx",
        op3: 0x25,
        kind: IntKind::Shift64,
    },
    IntDef {
        mnemonic: "srlx",
        op3: 0x26,
        kind: IntKind::Shift64,
    },
    IntDef {
        mnemonic: "srax",
        op3: 0x27,
        kind: IntKind::Shift64,
    },
    IntDef {
        mnemonic: "save",
        op3: 0x3c,
        kind: IntKind::Alu,
    },
    IntDef {
        mnemonic: "restore",
        op3: 0x3d,
        kind: IntKind::Alu,
    },
];

const LOAD_STORE_DEFS: &[LoadStoreDef] = &[
    LoadStoreDef {
        mnemonic: "ld",
        op3: 0x00,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldub",
        op3: 0x01,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "lduh",
        op3: 0x02,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldd",
        op3: 0x03,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "st",
        op3: 0x04,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "stb",
        op3: 0x05,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "sth",
        op3: 0x06,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "std",
        op3: 0x07,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldsw",
        op3: 0x08,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldsb",
        op3: 0x09,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldsh",
        op3: 0x0a,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldx",
        op3: 0x0b,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldstub",
        op3: 0x0d,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "stx",
        op3: 0x0e,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "swap",
        op3: 0x0f,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ld",
        op3: 0x20,
        kind: MemoryKind::Load(RegisterClass::Fpr),
    },
    LoadStoreDef {
        mnemonic: "ldfsr",
        op3: 0x21,
        kind: MemoryKind::Load(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "ldd",
        op3: 0x23,
        kind: MemoryKind::Load(RegisterClass::Fpr),
    },
    LoadStoreDef {
        mnemonic: "st",
        op3: 0x24,
        kind: MemoryKind::Store(RegisterClass::Fpr),
    },
    LoadStoreDef {
        mnemonic: "stfsr",
        op3: 0x25,
        kind: MemoryKind::Store(RegisterClass::Gpr),
    },
    LoadStoreDef {
        mnemonic: "std",
        op3: 0x27,
        kind: MemoryKind::Store(RegisterClass::Fpr),
    },
];

const FP_OP_DEFS: &[FpOpDef] = &[
    FpOpDef {
        mnemonic: "fmovs",
        op3: 0x34,
        opf: 0x001,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fmovd",
        op3: 0x34,
        opf: 0x002,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fmovq",
        op3: 0x34,
        opf: 0x003,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fnegs",
        op3: 0x34,
        opf: 0x005,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fnegd",
        op3: 0x34,
        opf: 0x006,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fnegq",
        op3: 0x34,
        opf: 0x007,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fabss",
        op3: 0x34,
        opf: 0x009,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fabsd",
        op3: 0x34,
        opf: 0x00a,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fabsq",
        op3: 0x34,
        opf: 0x00b,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fsqrts",
        op3: 0x34,
        opf: 0x029,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fsqrtd",
        op3: 0x34,
        opf: 0x02a,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fsqrtq",
        op3: 0x34,
        opf: 0x02b,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fadds",
        op3: 0x34,
        opf: 0x041,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "faddd",
        op3: 0x34,
        opf: 0x042,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "faddq",
        op3: 0x34,
        opf: 0x043,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fsubs",
        op3: 0x34,
        opf: 0x045,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fsubd",
        op3: 0x34,
        opf: 0x046,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fsubq",
        op3: 0x34,
        opf: 0x047,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fmuls",
        op3: 0x34,
        opf: 0x049,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fmuld",
        op3: 0x34,
        opf: 0x04a,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fmulq",
        op3: 0x34,
        opf: 0x04b,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fdivs",
        op3: 0x34,
        opf: 0x04d,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fdivd",
        op3: 0x34,
        opf: 0x04e,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fdivq",
        op3: 0x34,
        opf: 0x04f,
        kind: FpKind::Binary,
    },
    FpOpDef {
        mnemonic: "fitos",
        op3: 0x34,
        opf: 0x0c4,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fitod",
        op3: 0x34,
        opf: 0x0c8,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fstod",
        op3: 0x34,
        opf: 0x0c9,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fstoi",
        op3: 0x34,
        opf: 0x0d1,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fdtoi",
        op3: 0x34,
        opf: 0x0d2,
        kind: FpKind::Unary,
    },
    FpOpDef {
        mnemonic: "fcmps",
        op3: 0x35,
        opf: 0x051,
        kind: FpKind::Compare,
    },
    FpOpDef {
        mnemonic: "fcmpd",
        op3: 0x35,
        opf: 0x052,
        kind: FpKind::Compare,
    },
    FpOpDef {
        mnemonic: "fcmpq",
        op3: 0x35,
        opf: 0x053,
        kind: FpKind::Compare,
    },
    FpOpDef {
        mnemonic: "fcmpes",
        op3: 0x35,
        opf: 0x055,
        kind: FpKind::Compare,
    },
    FpOpDef {
        mnemonic: "fcmped",
        op3: 0x35,
        opf: 0x056,
        kind: FpKind::Compare,
    },
    FpOpDef {
        mnemonic: "fcmpeq",
        op3: 0x35,
        opf: 0x057,
        kind: FpKind::Compare,
    },
];

fn fixed_available(module: &AsmModule, def: FixedDef) -> bool {
    !matches!(def.mnemonic, "done" | "retry") || is_v9(module)
}

fn int_available(module: &AsmModule, def: IntDef) -> bool {
    !matches!(def.kind, IntKind::Shift64) || is_v9(module)
}

fn load_store_available(module: &AsmModule, def: LoadStoreDef) -> bool {
    !matches!(def.op3, 0x08 | 0x0b | 0x0e) || is_v9(module)
}

fn fp_available(module: &AsmModule, def: FpOpDef) -> bool {
    !matches!(def.opf, 0x002 | 0x003 | 0x006 | 0x007 | 0x00a | 0x00b) || is_v9(module)
}

fn read_state_selector_is_public(module: &AsmModule, class: RegisterClass, selector: u8) -> bool {
    match class {
        RegisterClass::Asr => selector <= 4 || selector >= 16,
        RegisterClass::Pr => is_v9(module) && selector <= 14,
        RegisterClass::Gpr | RegisterClass::Fpr => false,
    }
}

fn write_state_selector_is_public(module: &AsmModule, class: RegisterClass, selector: u8) -> bool {
    read_state_selector_is_public(module, class, selector)
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    if matches!(mnemonic, "insn" | ".word" | ".inst") {
        return raw_word(module, operands, "sparc raw instruction");
    }
    if let Some(fixed) = FIXED_DEFS.iter().find(|fixed| {
        fixed.mnemonic == mnemonic && operands.is_empty() && fixed_available(module, **fixed)
    }) {
        return Ok(fixed.word);
    }
    if mnemonic == "sethi" {
        return encode_sethi(module, operands);
    }
    if mnemonic == "call" {
        return encode_call(module, operands);
    }
    if let Some(def) = BRANCH_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_branch(module, *def, 0x2, operands);
    }
    if let Some(def) = FP_BRANCH_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_branch(module, *def, 0x6, operands);
    }
    if let Some(def) = TRAP_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_trap(module, *def, operands);
    }
    if mnemonic == "jmpl" {
        return encode_jmpl(module, operands);
    }
    if mnemonic == "flush" {
        return encode_flush(module, operands);
    }
    if mnemonic == "membar" {
        if !is_v9(module) {
            return Err(Error::Unsupported("sparc-v9 membar"));
        }
        return encode_membar(module, operands);
    }
    if mnemonic == "rd" {
        return encode_read_state(module, 0x28, RegisterClass::Asr, operands);
    }
    if mnemonic == "wr" {
        return encode_write_state(module, 0x30, RegisterClass::Asr, operands);
    }
    if mnemonic == "rdpr" {
        if !is_v9(module) {
            return Err(Error::Unsupported("sparc-v9 privileged register"));
        }
        return encode_read_state(module, 0x2a, RegisterClass::Pr, operands);
    }
    if mnemonic == "wrpr" {
        if !is_v9(module) {
            return Err(Error::Unsupported("sparc-v9 privileged register"));
        }
        return encode_write_state(module, 0x32, RegisterClass::Pr, operands);
    }
    if mnemonic == "mov" {
        return encode_mov(module, operands);
    }
    if mnemonic == "cmp" {
        return encode_cmp(module, operands);
    }
    if let Some(def) = INT_DEFS
        .iter()
        .find(|def| def.mnemonic == mnemonic && int_available(module, **def))
    {
        return encode_int(module, *def, operands);
    }
    if let Some(word) = encode_load_store(module, mnemonic, operands)? {
        return Ok(word);
    }
    if let Some(def) = FP_OP_DEFS
        .iter()
        .find(|def| def.mnemonic == mnemonic && fp_available(module, **def))
    {
        return encode_fp(module, *def, operands);
    }
    Err(Error::Unsupported("sparc instruction encoding"))
}

fn encode_sethi(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "sparc sethi")?;
    let imm = unsigned_immediate(module, operand(operands, 0)?, 22, "sparc sethi immediate")?;
    let rd = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
    Ok((u32::from(rd) << 25) | (0x4 << 22) | imm)
}

fn encode_call(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 1, "sparc call")?;
    let imm = shifted_signed_immediate(
        module,
        operand(operands, 0)?,
        30,
        2,
        "sparc call displacement",
    )?;
    Ok((0x1 << 30) | imm)
}

fn encode_branch(module: &AsmModule, def: CondDef, op2: u8, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 1, "sparc branch")?;
    let operand = operand(operands, 0)?;
    let disp = shifted_signed_immediate(module, operand, 22, 2, "sparc branch displacement")?;
    Ok((u32::from(def.cond) << 25) | (u32::from(op2) << 22) | disp)
}

fn encode_trap(module: &AsmModule, def: CondDef, operands: &[Operand]) -> Result<u32> {
    let (rs1, op2) = match operands {
        [single] => (0, operand2(module, single, "sparc trap operand")?),
        [first, second] => (
            register_operand(module, first, RegisterClass::Gpr)?,
            operand2(module, second, "sparc trap operand")?,
        ),
        _ => return Err(Error::Malformed("sparc trap operands")),
    };
    format3(0x2, def.cond, 0x3a, rs1, op2, false)
}

fn encode_jmpl(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "sparc jmpl")?;
    let (rs1, op2) = address_operand(module, operand(operands, 0)?, "sparc jmpl address")?;
    let rd = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
    format3(0x2, rd, 0x38, rs1, op2, false)
}

fn encode_flush(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 1, "sparc flush")?;
    let (rs1, op2) = address_operand(module, operand(operands, 0)?, "sparc flush address")?;
    format3(0x2, 0, 0x3b, rs1, op2, false)
}

fn encode_membar(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 1, "sparc membar")?;
    let mask = unsigned_immediate(module, operand(operands, 0)?, 7, "sparc membar mask")?;
    Ok((0x2 << 30) | (0x28 << 19) | (15 << 14) | (1 << 13) | mask)
}

fn encode_read_state(
    module: &AsmModule,
    op3: u8,
    class: RegisterClass,
    operands: &[Operand],
) -> Result<u32> {
    expect_operands(operands, 2, "sparc read state register")?;
    let special = register_operand(module, operand(operands, 0)?, class)?;
    if !read_state_selector_is_public(module, class, special) {
        return Err(Error::ValueOutOfRange("sparc state-register selector"));
    }
    let rd = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
    format3(0x2, rd, op3, special, Operand2::Register(0), false)
}

fn encode_write_state(
    module: &AsmModule,
    op3: u8,
    class: RegisterClass,
    operands: &[Operand],
) -> Result<u32> {
    expect_operands(operands, 3, "sparc write state register")?;
    let rs1 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
    let op2 = operand2(module, operand(operands, 1)?, "sparc write state operand")?;
    let special = register_operand(module, operand(operands, 2)?, class)?;
    if !write_state_selector_is_public(module, class, special) {
        return Err(Error::ValueOutOfRange("sparc state-register selector"));
    }
    format3(0x2, special, op3, rs1, op2, false)
}

fn encode_mov(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "sparc mov")?;
    let op2 = operand2(module, operand(operands, 0)?, "sparc mov source")?;
    let rd = register_operand(module, operand(operands, 1)?, RegisterClass::Gpr)?;
    format3(0x2, rd, 0x02, 0, op2, false)
}

fn encode_cmp(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "sparc cmp")?;
    let rs1 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
    let op2 = operand2(module, operand(operands, 1)?, "sparc cmp source")?;
    format3(0x2, 0, 0x14, rs1, op2, false)
}

fn encode_int(module: &AsmModule, def: IntDef, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 3, "sparc integer operands")?;
    let rs1 = register_operand(module, operand(operands, 0)?, RegisterClass::Gpr)?;
    let op2 = operand2(module, operand(operands, 1)?, "sparc integer operand")?;
    let rd = register_operand(module, operand(operands, 2)?, RegisterClass::Gpr)?;
    let shift64 = matches!(def.kind, IntKind::Shift64);
    if matches!(def.kind, IntKind::Shift32 | IntKind::Shift64) {
        return encode_shift(def.op3, rs1, op2, rd, shift64);
    }
    format3(0x2, rd, def.op3, rs1, op2, false)
}

fn encode_shift(op3: u8, rs1: u8, op2: Operand2, rd: u8, shift64: bool) -> Result<u32> {
    let base =
        (0x2 << 30) | (u32::from(rd) << 25) | (u32::from(op3) << 19) | (u32::from(rs1) << 14);
    let x_bit = if shift64 { 1 << 12 } else { 0 };
    let word = match op2 {
        Operand2::Register(rs2) => base | x_bit | u32::from(rs2),
        Operand2::Immediate(value) => {
            let max = if shift64 { 63 } else { 31 };
            let amount =
                u32::try_from(value).map_err(|_| Error::ValueOutOfRange("sparc shift amount"))?;
            if amount > max {
                return Err(Error::ValueOutOfRange("sparc shift amount"));
            }
            base | (1 << 13) | x_bit | amount
        }
    };
    Ok(word)
}

fn encode_load_store(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    for def in LOAD_STORE_DEFS.iter().filter(|def| {
        def.mnemonic == mnemonic
            && load_store_available(module, **def)
            && (operands.len() == 2 || is_fsr_access(**def) && operands.len() == 1)
    }) {
        if is_fsr_access(*def) {
            let [Operand::Memory(memory)] = operands else {
                continue;
            };
            let (rs1, op2) = memory_operand(module, memory, "sparc fsr memory operand")?;
            return Ok(Some(format3(0x3, 0, def.op3, rs1, op2, false)?));
        }
        match load_store_operands(module, operands, def.kind) {
            Ok(Some((reg, memory))) => {
                validate_memory_register(reg, *def)?;
                let (rs1, op2) = memory_operand(module, memory, "sparc memory operand")?;
                let word = format3(0x3, reg, def.op3, rs1, op2, false)?;
                return Ok(Some(word));
            }
            Ok(None)
            | Err(Error::Malformed(_) | Error::Unsupported(_) | Error::ValueOutOfRange(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn encode_fp(module: &AsmModule, def: FpOpDef, operands: &[Operand]) -> Result<u32> {
    match def.kind {
        FpKind::Unary => {
            expect_operands(operands, 2, "sparc floating-point unary operands")?;
            let rs2 = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let rd = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            validate_fp_registers(def, 0, rs2, rd)?;
            Ok(fp_word(def, 0, rs2, rd))
        }
        FpKind::Binary => {
            expect_operands(operands, 3, "sparc floating-point binary operands")?;
            let rs1 = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let rs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            let rd = register_operand(module, operand(operands, 2)?, RegisterClass::Fpr)?;
            validate_fp_registers(def, rs1, rs2, rd)?;
            Ok(fp_word(def, rs1, rs2, rd))
        }
        FpKind::Compare => {
            expect_operands(operands, 2, "sparc floating-point compare operands")?;
            let rs1 = register_operand(module, operand(operands, 0)?, RegisterClass::Fpr)?;
            let rs2 = register_operand(module, operand(operands, 1)?, RegisterClass::Fpr)?;
            validate_fp_registers(def, rs1, rs2, 0)?;
            Ok(fp_word(def, rs1, rs2, 0))
        }
    }
}

fn fp_word(def: FpOpDef, rs1: u8, rs2: u8, rd: u8) -> u32 {
    (0x2 << 30)
        | (u32::from(rd) << 25)
        | (u32::from(def.op3) << 19)
        | (u32::from(rs1) << 14)
        | (u32::from(def.opf) << 5)
        | u32::from(rs2)
}

fn validate_fp_registers(def: FpOpDef, rs1: u8, rs2: u8, rd: u8) -> Result<()> {
    let (rs1_alignment, rs2_alignment, rd_alignment) = fp_register_alignments(def);
    if rs1.is_multiple_of(rs1_alignment)
        && rs2.is_multiple_of(rs2_alignment)
        && rd.is_multiple_of(rd_alignment)
    {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange(
            "sparc floating-point register alignment",
        ))
    }
}

fn fp_register_alignments(def: FpOpDef) -> (u8, u8, u8) {
    match def.mnemonic {
        "fitod" | "fstod" => (1, 1, 2),
        "fdtoi" => (1, 2, 1),
        mnemonic if mnemonic.ends_with('d') => (2, 2, 2),
        mnemonic if mnemonic.ends_with('q') => (4, 4, 4),
        _ => (1, 1, 1),
    }
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if let Some(fixed) = FIXED_DEFS
        .iter()
        .find(|fixed| fixed.word == word && fixed_available(module, **fixed))
    {
        return decoded_simple(module, fixed.mnemonic, raw);
    }
    let major_op = op(word);
    if major_op == 0x0 {
        decode_format2(module, word, raw)
    } else if major_op == 0x1 {
        decode_call(module, word, raw)
    } else if major_op == 0x2 {
        decode_format3(module, word, raw)
    } else {
        decode_load_store(module, word, raw)
    }
}

fn decoded_simple(
    module: &mut AsmModule,
    mnemonic: &'static str,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_format2(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    match op2(word) {
        0x2 => decode_branch(module, word, raw, BRANCH_DEFS, "bn"),
        0x4 => decode_sethi(module, word, raw),
        0x6 => decode_branch(module, word, raw, FP_BRANCH_DEFS, "fbn"),
        _ => decoded_raw(module, word, raw),
    }
}

fn decode_sethi(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let imm = word & 0x003f_ffff;
    let rd = rd(word);
    if imm == 0 && rd == 0 {
        return decoded_simple(module, "nop", raw);
    }
    let mut instruction = Instruction::new(0, module.intern("sethi")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(imm))));
    instruction
        .operands
        .push(decoded_register(module, rd, RegisterClass::Gpr)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_branch(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
    table: &[CondDef],
    fallback: &'static str,
) -> Result<Instruction> {
    if word & (1 << 29) != 0 {
        return decoded_raw(module, word, raw);
    }
    let condition = cond(word);
    let mnemonic = canonical_condition(table, condition).unwrap_or(fallback);
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.operands.push(Operand::Immediate(Expr::Integer(
        sign_extend(word & 0x003f_ffff, 22) << 2,
    )));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_call(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern("call")?);
    instruction.operands.push(Operand::Immediate(Expr::Integer(
        sign_extend(word & 0x3fff_ffff, 30) << 2,
    )));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_format3(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    match op3(word) {
        0x28 if is_v9(module) && rs1(word) == 15 && i_bit(word) => decode_membar(module, word, raw),
        0x28 => decode_read_state(module, word, raw, "rd", RegisterClass::Asr),
        0x2a if is_v9(module) => decode_read_state(module, word, raw, "rdpr", RegisterClass::Pr),
        0x30 => decode_write_state(module, word, raw, "wr", RegisterClass::Asr),
        0x32 if is_v9(module) => decode_write_state(module, word, raw, "wrpr", RegisterClass::Pr),
        0x34 | 0x35 => decode_fp(module, word, raw),
        0x38 => decode_jmpl(module, word, raw),
        0x3a => decode_trap(module, word, raw),
        0x3b => decode_flush(module, word, raw),
        0x3c | 0x3d => decode_int(module, word, raw),
        0x3e => decode_done_retry(module, word, raw),
        _ => {
            if INT_DEFS.iter().any(|def| def.op3 == op3(word)) {
                decode_int(module, word, raw)
            } else {
                decoded_raw(module, word, raw)
            }
        }
    }
}

fn decode_membar(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if rd(word) != 0 || word & (0x3f << 7) != 0 {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern("membar")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word & 0x7f))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_read_state(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
    mnemonic: &'static str,
    class: RegisterClass,
) -> Result<Instruction> {
    let selector = rs1(word);
    if word & 0x3fff != 0 || !read_state_selector_is_public(module, class, selector) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction
        .operands
        .push(decoded_state_register(module, selector, class)?);
    instruction
        .operands
        .push(decoded_register(module, rd(word), RegisterClass::Gpr)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_write_state(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
    mnemonic: &'static str,
    class: RegisterClass,
) -> Result<Instruction> {
    let selector = rd(word);
    if !canonical_operand2(word) || !write_state_selector_is_public(module, class, selector) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction
        .operands
        .push(decoded_register(module, rs1(word), RegisterClass::Gpr)?);
    instruction.operands.push(decoded_operand2(module, word)?);
    instruction
        .operands
        .push(decoded_state_register(module, selector, class)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_jmpl(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if word == RETL_WORD {
        return decoded_simple(module, "retl", raw);
    }
    if word == RET_WORD {
        return decoded_simple(module, "ret", raw);
    }
    if !canonical_operand2(word) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern("jmpl")?);
    instruction.operands.push(decoded_memory(module, word)?);
    instruction
        .operands
        .push(decoded_register(module, rd(word), RegisterClass::Gpr)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_trap(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if word & (1 << 29) != 0 || !canonical_operand2(word) {
        return decoded_raw(module, word, raw);
    }
    let mnemonic = canonical_condition(TRAP_DEFS, rd(word)).unwrap_or("tn");
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    if rs1(word) != 0 {
        instruction
            .operands
            .push(decoded_register(module, rs1(word), RegisterClass::Gpr)?);
    }
    instruction.operands.push(decoded_operand2(module, word)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_flush(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if rd(word) != 0 || !canonical_operand2(word) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern("flush")?);
    instruction.operands.push(decoded_memory(module, word)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_int(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if word == RESTORE_WORD {
        return decoded_simple(module, "restore", raw);
    }
    let Some(def) = decode_int_def(module, word) else {
        return decoded_raw(module, word, raw);
    };
    if !canonical_int_operand2(word, def.kind) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern(def.mnemonic)?);
    instruction
        .operands
        .push(decoded_register(module, rs1(word), RegisterClass::Gpr)?);
    instruction
        .operands
        .push(decoded_int_operand2(module, word, def.kind)?);
    instruction
        .operands
        .push(decoded_register(module, rd(word), RegisterClass::Gpr)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_int_def(module: &AsmModule, word: u32) -> Option<IntDef> {
    let word_op3 = op3(word);
    if (0x25..=0x27).contains(&word_op3) && (word & (1 << 12)) != 0 {
        return INT_DEFS.iter().copied().find(|def| {
            def.op3 == word_op3
                && matches!(def.kind, IntKind::Shift64)
                && int_available(module, *def)
        });
    }
    INT_DEFS.iter().copied().find(|def| def.op3 == word_op3)
}

fn decode_done_retry(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if !is_v9(module) {
        return decoded_raw(module, word, raw);
    }
    match word {
        DONE_WORD => decoded_simple(module, "done", raw),
        RETRY_WORD => decoded_simple(module, "retry", raw),
        _ => decoded_raw(module, word, raw),
    }
}

fn decode_load_store(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let Some(def) = LOAD_STORE_DEFS
        .iter()
        .find(|def| def.op3 == op3(word) && load_store_available(module, **def))
    else {
        return decoded_raw(module, word, raw);
    };
    if !canonical_operand2(word) {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern(def.mnemonic)?);
    if is_fsr_access(*def) {
        if rd(word) != 0 {
            return decoded_raw(module, word, raw);
        }
        instruction.operands.push(decoded_memory(module, word)?);
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: true,
        });
        return Ok(instruction);
    }
    if validate_memory_register(rd(word), *def).is_err() {
        return decoded_raw(module, word, raw);
    }
    let reg_class = match def.kind {
        MemoryKind::Load(class) | MemoryKind::Store(class) => class,
    };
    match def.kind {
        MemoryKind::Load(_) => {
            instruction.operands.push(decoded_memory(module, word)?);
            instruction
                .operands
                .push(decoded_register(module, rd(word), reg_class)?);
        }
        MemoryKind::Store(_) => {
            instruction
                .operands
                .push(decoded_register(module, rd(word), reg_class)?);
            instruction.operands.push(decoded_memory(module, word)?);
        }
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decode_fp(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let word_opf = u16::try_from((word >> 5) & 0x01ff)
        .ok()
        .ok_or(Error::ValueOutOfRange("sparc fp opf"))?;
    let Some(def) = FP_OP_DEFS
        .iter()
        .find(|def| def.op3 == op3(word) && def.opf == word_opf && fp_available(module, **def))
    else {
        return decoded_raw(module, word, raw);
    };
    if matches!(def.kind, FpKind::Unary) && rs1(word) != 0
        || matches!(def.kind, FpKind::Compare) && rd(word) != 0
        || validate_fp_registers(*def, rs1(word), rs2(word), rd(word)).is_err()
    {
        return decoded_raw(module, word, raw);
    }
    let mut instruction = Instruction::new(0, module.intern(def.mnemonic)?);
    match def.kind {
        FpKind::Unary => {
            instruction
                .operands
                .push(decoded_register(module, rs2(word), RegisterClass::Fpr)?);
            instruction
                .operands
                .push(decoded_register(module, rd(word), RegisterClass::Fpr)?);
        }
        FpKind::Binary => {
            instruction
                .operands
                .push(decoded_register(module, rs1(word), RegisterClass::Fpr)?);
            instruction
                .operands
                .push(decoded_register(module, rs2(word), RegisterClass::Fpr)?);
            instruction
                .operands
                .push(decoded_register(module, rd(word), RegisterClass::Fpr)?);
        }
        FpKind::Compare => {
            instruction
                .operands
                .push(decoded_register(module, rs1(word), RegisterClass::Fpr)?);
            instruction
                .operands
                .push(decoded_register(module, rs2(word), RegisterClass::Fpr)?);
        }
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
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

fn format3(major_op: u8, rd: u8, sub_op: u8, rs1: u8, op2: Operand2, x_bit: bool) -> Result<u32> {
    let mut word = (u32::from(major_op) << 30)
        | (u32::from(rd) << 25)
        | (u32::from(sub_op) << 19)
        | (u32::from(rs1) << 14);
    if x_bit {
        word |= 1 << 12;
    }
    match op2 {
        Operand2::Register(rs2_value) => {
            word |= u32::from(rs2_value);
        }
        Operand2::Immediate(value) => {
            word |= 1 << 13;
            word |= signed_bits(value, 13, "sparc simm13")?;
        }
    }
    Ok(word)
}

const fn is_fsr_access(def: LoadStoreDef) -> bool {
    matches!(def.op3, 0x21 | 0x25)
}

fn validate_memory_register(register: u8, def: LoadStoreDef) -> Result<()> {
    let alignment = match def.op3 {
        0x03 | 0x07 | 0x23 | 0x27 => 2,
        _ => 1,
    };
    if register.is_multiple_of(alignment) {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange("sparc paired memory register"))
    }
}

fn load_store_operands<'a>(
    module: &AsmModule,
    operands: &'a [Operand],
    kind: MemoryKind,
) -> Result<Option<(u8, &'a MemoryOperand)>> {
    match kind {
        MemoryKind::Load(class) => match operands {
            [Operand::Memory(memory), register] => {
                Ok(Some((register_operand(module, register, class)?, memory)))
            }
            _ => Ok(None),
        },
        MemoryKind::Store(class) => match operands {
            [register, Operand::Memory(memory)] => {
                Ok(Some((register_operand(module, register, class)?, memory)))
            }
            _ => Ok(None),
        },
    }
}

fn address_operand(
    module: &AsmModule,
    operand: &Operand,
    what: &'static str,
) -> Result<(u8, Operand2)> {
    match operand {
        Operand::Memory(memory) => memory_operand(module, memory, what),
        Operand::Register(register) => Ok((
            register_value(module, register, RegisterClass::Gpr)?,
            Operand2::Immediate(0),
        )),
        Operand::Immediate(_) | Operand::Expression(_) => Ok((0, operand2(module, operand, what)?)),
        _ => Err(Error::Malformed(what)),
    }
}

fn memory_operand(
    module: &AsmModule,
    memory: &MemoryOperand,
    what: &'static str,
) -> Result<(u8, Operand2)> {
    if memory.scale != 1 {
        return Err(Error::Unsupported("sparc scaled memory operand"));
    }
    let base = match &memory.base {
        Some(register) => register_value(module, register, RegisterClass::Gpr)?,
        None => 0,
    };
    if let Some(index) = &memory.index {
        if memory.displacement.is_some() {
            return Err(Error::Unsupported(
                "sparc indexed displacement memory operand",
            ));
        }
        return Ok((
            base,
            Operand2::Register(register_value(module, index, RegisterClass::Gpr)?),
        ));
    }
    let displacement = match &memory.displacement {
        Some(expr) => expr_value(module, expr, what)?,
        None => 0,
    };
    Ok((base, Operand2::Immediate(displacement)))
}

fn operand2(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<Operand2> {
    match operand {
        Operand::Register(register) => {
            let register = register_value(module, register, RegisterClass::Gpr)?;
            Ok(Operand2::Register(register))
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            Ok(Operand2::Immediate(immediate_value(module, operand, what)?))
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn decoded_memory(module: &mut AsmModule, word: u32) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register_from_index(module, rs1(word), RegisterClass::Gpr)?);
    if i_bit(word) {
        let displacement = sign_extend(word & 0x1fff, 13);
        if displacement != 0 {
            memory.displacement = Some(Expr::Integer(displacement));
        }
    } else {
        memory.index = Some(register_from_index(module, rs2(word), RegisterClass::Gpr)?);
    }
    Ok(Operand::Memory(memory))
}

fn decoded_operand2(module: &mut AsmModule, word: u32) -> Result<Operand> {
    if i_bit(word) {
        Ok(Operand::Immediate(Expr::Integer(sign_extend(
            word & 0x1fff,
            13,
        ))))
    } else {
        decoded_register(module, rs2(word), RegisterClass::Gpr)
    }
}

fn decoded_int_operand2(module: &mut AsmModule, word: u32, kind: IntKind) -> Result<Operand> {
    if i_bit(word) {
        let value = match kind {
            IntKind::Shift32 => i128::from(word & 0x1f),
            IntKind::Shift64 => i128::from(word & 0x3f),
            IntKind::Alu => sign_extend(word & 0x1fff, 13),
        };
        Ok(Operand::Immediate(Expr::Integer(value)))
    } else {
        decoded_register(module, rs2(word), RegisterClass::Gpr)
    }
}

fn decoded_register(module: &mut AsmModule, index: u8, class: RegisterClass) -> Result<Operand> {
    let register = register_from_index(module, index, class)?;
    Ok(Operand::Register(register))
}

fn decoded_state_register(
    module: &mut AsmModule,
    index: u8,
    class: RegisterClass,
) -> Result<Operand> {
    decoded_register(module, index, class)
}

const fn canonical_operand2(word: u32) -> bool {
    i_bit(word) || word & 0x1fe0 == 0
}

const fn canonical_int_operand2(word: u32, kind: IntKind) -> bool {
    match kind {
        IntKind::Alu => canonical_operand2(word),
        IntKind::Shift32 => word & 0x1fe0 == 0,
        IntKind::Shift64 if i_bit(word) => word & 0x0fc0 == 0 && word & (1 << 12) != 0,
        IntKind::Shift64 => word & 0x0fe0 == 0 && word & (1 << 12) != 0,
    }
}

fn register_from_index(
    module: &mut AsmModule,
    index: u8,
    class: RegisterClass,
) -> Result<Register> {
    let name = register_name(index, class);
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(register_class_name(class))?),
        index: Some(u16::from(index)),
    })
}

fn register_operand(module: &AsmModule, operand: &Operand, class: RegisterClass) -> Result<u8> {
    match operand {
        Operand::Register(register) => register_value(module, register, class),
        _ => Err(Error::Malformed("sparc register operand")),
    }
}

fn register_value(module: &AsmModule, register: &Register, class: RegisterClass) -> Result<u8> {
    if let Some(actual) = register.class
        && module.resolve(actual)? != register_class_name(class)
    {
        return Err(Error::Malformed("sparc register class"));
    }
    let name = module.resolve(register.name)?;
    let named = parse_register_name(name, class).ok_or(Error::Malformed("sparc register"))?;
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("sparc register"))?;
        if index < register_count(class) && index == named {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("sparc register"));
    }
    Ok(named)
}

fn parse_register_name(name: &str, class: RegisterClass) -> Option<u8> {
    let name = name.trim_start_matches(['%', '$']);
    match class {
        RegisterClass::Gpr => parse_gpr_name(name),
        RegisterClass::Fpr => parse_numbered(name, "f", 32),
        RegisterClass::Asr => parse_asr_name(name),
        RegisterClass::Pr => parse_pr_name(name),
    }
}

fn parse_gpr_name(name: &str) -> Option<u8> {
    parse_numbered(name, "r", 32).or_else(|| {
        Some(match name {
            "g0" | "zero" => 0,
            "g1" => 1,
            "g2" => 2,
            "g3" => 3,
            "g4" => 4,
            "g5" => 5,
            "g6" => 6,
            "g7" => 7,
            "o0" => 8,
            "o1" => 9,
            "o2" => 10,
            "o3" => 11,
            "o4" => 12,
            "o5" => 13,
            "o6" | "sp" => 14,
            "o7" => 15,
            "l0" => 16,
            "l1" => 17,
            "l2" => 18,
            "l3" => 19,
            "l4" => 20,
            "l5" => 21,
            "l6" => 22,
            "l7" => 23,
            "i0" => 24,
            "i1" => 25,
            "i2" => 26,
            "i3" => 27,
            "i4" => 28,
            "i5" => 29,
            "i6" | "fp" => 30,
            "i7" => 31,
            _ => return None,
        })
    })
}

fn parse_asr_name(name: &str) -> Option<u8> {
    parse_numbered(name, "asr", 32).or_else(|| {
        Some(match name {
            "y" => 0,
            "psr" => 1,
            "wim" => 2,
            "tbr" => 3,
            "tick" => 4,
            _ => return None,
        })
    })
}

fn parse_pr_name(name: &str) -> Option<u8> {
    Some(match name {
        "tpc" => 0,
        "tnpc" => 1,
        "tstate" => 2,
        "tt" => 3,
        "tick" => 4,
        "tba" => 5,
        "pstate" => 6,
        "tl" => 7,
        "pil" => 8,
        "cwp" => 9,
        "cansave" => 10,
        "canrestore" => 11,
        "cleanwin" => 12,
        "otherwin" => 13,
        "wstate" => 14,
        _ => return parse_numbered(name, "pr", 32),
    })
}

fn parse_numbered(name: &str, prefix: &str, limit: u8) -> Option<u8> {
    let raw = name.strip_prefix(prefix)?;
    let value = raw.parse::<u8>().ok()?;
    (value < limit).then_some(value)
}

fn register_name(index: u8, class: RegisterClass) -> alloc::string::String {
    match class {
        RegisterClass::Gpr => match index {
            0 => "g0".into(),
            1 => "g1".into(),
            2 => "g2".into(),
            3 => "g3".into(),
            4 => "g4".into(),
            5 => "g5".into(),
            6 => "g6".into(),
            7 => "g7".into(),
            8 => "o0".into(),
            9 => "o1".into(),
            10 => "o2".into(),
            11 => "o3".into(),
            12 => "o4".into(),
            13 => "o5".into(),
            14 => "sp".into(),
            15 => "o7".into(),
            16 => "l0".into(),
            17 => "l1".into(),
            18 => "l2".into(),
            19 => "l3".into(),
            20 => "l4".into(),
            21 => "l5".into(),
            22 => "l6".into(),
            23 => "l7".into(),
            24 => "i0".into(),
            25 => "i1".into(),
            26 => "i2".into(),
            27 => "i3".into(),
            28 => "i4".into(),
            29 => "i5".into(),
            30 => "fp".into(),
            31 => "i7".into(),
            _ => format!("r{index}"),
        },
        RegisterClass::Fpr => format!("f{index}"),
        RegisterClass::Asr => match index {
            0 => "y".into(),
            1 => "psr".into(),
            2 => "wim".into(),
            3 => "tbr".into(),
            4 => "tick".into(),
            _ => format!("asr{index}"),
        },
        RegisterClass::Pr => match index {
            0 => "tpc".into(),
            1 => "tnpc".into(),
            2 => "tstate".into(),
            3 => "tt".into(),
            4 => "tick".into(),
            5 => "tba".into(),
            6 => "pstate".into(),
            7 => "tl".into(),
            8 => "pil".into(),
            9 => "cwp".into(),
            10 => "cansave".into(),
            11 => "canrestore".into(),
            12 => "cleanwin".into(),
            13 => "otherwin".into(),
            14 => "wstate".into(),
            _ => format!("pr{index}"),
        },
    }
}

const fn register_class_name(class: RegisterClass) -> &'static str {
    match class {
        RegisterClass::Gpr => "gpr",
        RegisterClass::Fpr => "fpr",
        RegisterClass::Asr => "asr",
        RegisterClass::Pr => "pr",
    }
}

const fn register_count(class: RegisterClass) -> u8 {
    match class {
        RegisterClass::Gpr | RegisterClass::Fpr | RegisterClass::Asr | RegisterClass::Pr => 32,
    }
}

fn raw_word(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u32> {
    expect_operands(operands, 1, what)?;
    let value = immediate_value(module, operand(operands, 0)?, what)?;
    if !(0..=i128::from(u32::MAX)).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    u32::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn unsigned_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    let value = u128::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    let max = (1_u128 << bits) - 1;
    if value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    u32::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn shifted_signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    shift: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    let divisor = 1_i128 << shift;
    if value % divisor != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    signed_bits(value / divisor, bits, what)
}

fn signed_bits(value: i128, bits: u8, what: &'static str) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u32::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn immediate_value(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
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
        .ok_or(Error::Malformed("sparc instruction operand"))
}

fn canonical_condition(table: &[CondDef], condition: u8) -> Option<&'static str> {
    table
        .iter()
        .find(|def| def.cond == condition)
        .map(|def| def.mnemonic)
}

const fn op(word: u32) -> u8 {
    ((word >> 30) & 0x3) as u8
}

const fn rd(word: u32) -> u8 {
    ((word >> 25) & 0x1f) as u8
}

const fn cond(word: u32) -> u8 {
    ((word >> 25) & 0x0f) as u8
}

const fn op2(word: u32) -> u8 {
    ((word >> 22) & 0x7) as u8
}

const fn op3(word: u32) -> u8 {
    ((word >> 19) & 0x3f) as u8
}

const fn rs1(word: u32) -> u8 {
    ((word >> 14) & 0x1f) as u8
}

const fn i_bit(word: u32) -> bool {
    ((word >> 13) & 1) != 0
}

const fn rs2(word: u32) -> u8 {
    (word & 0x1f) as u8
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 128_u8 - bits;
    (i128::from(value) << shift) >> shift
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Big, |spec| spec.endian)
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match endian(module) {
        Endianness::Big => word.to_be_bytes().to_vec(),
        Endianness::Little => word.to_le_bytes().to_vec(),
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_lines,
    reason = "SPARC encoder coverage keeps long helper fixtures together"
)]
mod tests {
    use super::{INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use stratum_asm::{
        AsmModule, AsmSection, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend,
    };
    use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

    macro_rules! must {
        ($result:expr) => {
            $result.expect("test operation should succeed")
        };
    }

    macro_rules! some {
        ($option:expr) => {
            $option.expect("test option should be present")
        };
    }

    fn reg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(reg_value(module, name, index))
    }

    fn mem(base: Register, displacement: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(displacement)),
        })
    }

    #[test]
    fn metadata_reports_raw_lossless_sparc_support() {
        let backend = backend();
        assert_eq!(backend.family(), stratum_asm::IsaFamily::Sparc);
        assert_eq!(backend.metadata().family, stratum_asm::IsaFamily::Sparc);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert!(INSTRUCTION_FORMS > super::INSTRUCTIONS.len());
    }

    #[test]
    fn encodes_common_sparc64_forms() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());

        let nop = must!(module.intern("nop"));
        assert_eq!(
            must!(backend.encode_instruction(&module, &Instruction::new(0, nop))),
            [0x01, 0x00, 0x00, 0x00]
        );

        let add = must!(module.intern("add"));
        let mut instruction = Instruction::new(0, add);
        instruction.operands = vec![
            reg(&mut module, "g1", 1),
            reg(&mut module, "g2", 2),
            reg(&mut module, "g3", 3),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x86, 0x00, 0x40, 0x02]
        );

        let load = must!(module.intern("ldx"));
        let mut instruction = Instruction::new(0, load);
        let sp = Register {
            name: must!(module.intern("sp")),
            class: None,
            index: Some(14),
        };
        instruction.operands = vec![mem(sp, 2047), reg(&mut module, "i0", 24)];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xf0, 0x5b, 0xa7, 0xff]
        );

        let store = must!(module.intern("stx"));
        let mut instruction = Instruction::new(0, store);
        instruction.operands = vec![reg(&mut module, "i0", 24), mem(sp, 2047)];
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xf0, 0x73, 0xa7, 0xff]
        );
    }

    #[test]
    fn decodes_known_and_raw_words() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
        for (bytes, mnemonic) in [
            ([0x01, 0x00, 0x00, 0x00], "nop"),
            ([0x81, 0xc3, 0xe0, 0x08], "retl"),
            ([0x86, 0x00, 0x40, 0x02], "add"),
            ([0xff, 0xff, 0xff, 0xff], "insn"),
        ] {
            let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), mnemonic);
            assert_eq!(
                must!(backend.encode_instruction(&module, &decoded)),
                bytes.to_vec()
            );
        }
    }

    #[test]
    fn table_forms_decode_and_structured_encode() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
        let mut words = vec![0x0100_0000, 0x4000_0001, 0x8328_0000, 0x8568_0000];

        for fixed in super::FIXED_DEFS {
            words.push(fixed.word);
        }
        for def in super::BRANCH_DEFS {
            words.push((u32::from(def.cond) << 25) | (0x2 << 22));
        }
        for def in super::FP_BRANCH_DEFS {
            words.push((u32::from(def.cond) << 25) | (0x6 << 22));
        }
        for def in super::TRAP_DEFS {
            words.push((0x2 << 30) | (u32::from(def.cond) << 25) | (0x3a << 19) | (1 << 13));
        }
        for def in super::INT_DEFS {
            words.push(
                super::format3(0x2, 3, def.op3, 1, super::Operand2::Immediate(0), false).unwrap(),
            );
            words.push(
                super::format3(0x2, 3, def.op3, 1, super::Operand2::Register(2), false).unwrap(),
            );
        }
        for def in super::LOAD_STORE_DEFS {
            let rd = if super::is_fsr_access(*def) { 0 } else { 2 };
            words.push(
                super::format3(0x3, rd, def.op3, 1, super::Operand2::Immediate(0), false).unwrap(),
            );
            words.push(
                super::format3(0x3, rd, def.op3, 1, super::Operand2::Register(2), false).unwrap(),
            );
        }
        for def in super::FP_OP_DEFS {
            let (rs1_alignment, rs2_alignment, rd_alignment) = super::fp_register_alignments(*def);
            let rs1 = if matches!(def.kind, super::FpKind::Unary) {
                0
            } else {
                rs1_alignment
            };
            let rd = if matches!(def.kind, super::FpKind::Compare) {
                0
            } else {
                rd_alignment
            };
            words.push(super::fp_word(*def, rs1, rs2_alignment, rd));
        }

        for word in words {
            let raw = word.to_be_bytes();
            let mut decoded = must!(super::decode_word(&mut module, word, raw));
            let mnemonic = must!(module.resolve(decoded.mnemonic));
            if mnemonic == "insn" {
                continue;
            }
            decoded.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &decoded)).len(),
                raw.len(),
                "structured re-encode failed for {mnemonic}"
            );
        }
    }

    #[test]
    fn primary_selector_space_is_cache_free_in_v8_and_v9() {
        let mut specifications = vec![TargetSpec::sparc(), TargetSpec::sparc64()];
        let mut little_v9 = TargetSpec::sparc64();
        little_v9.endian = stratum_oir::Endianness::Little;
        specifications.push(little_v9);

        for specification in specifications {
            let little = specification.endian == stratum_oir::Endianness::Little;
            let mut module = AsmModule::from_target_spec(specification);

            for op2 in 0_u32..8 {
                for rd in 0_u32..32 {
                    for low in [0_u32, 1, 0x0020_0000, 0x003f_ffff] {
                        assert_cache_free_word(&mut module, (rd << 25) | (op2 << 22) | low, little);
                    }
                }
            }
            for low in [0_u32, 1, 0x2000_0000, 0x3fff_ffff] {
                assert_cache_free_word(&mut module, (1 << 30) | low, little);
            }

            for major in [2_u32, 3] {
                for op3 in 0_u32..64 {
                    for rd in 0_u32..32 {
                        for rs1 in 0_u32..32 {
                            for low in [
                                0_u32, 1, 0x1f, 0x20, 0x1000, 0x1fe0, 0x2000, 0x201f, 0x203f,
                                0x2fff, 0x3000, 0x3fff,
                            ] {
                                let word =
                                    (major << 30) | (rd << 25) | (op3 << 19) | (rs1 << 14) | low;
                                assert_cache_free_word(&mut module, word, little);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn encoder_dispatch_and_helper_edges_are_covered() {
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());

        let mut v8 = AsmModule::from_target_spec(TargetSpec::sparc());
        assert!(super::encode_word(&v8, "membar", &[imm(0)]).is_err());
        assert!(!encode_ok_with(&mut v8, "rdpr", |module| {
            vec![reg(module, "tpc", 0), reg(module, "g1", 1)]
        }));
        assert!(!encode_ok_with(&mut v8, "wrpr", |module| {
            vec![
                reg(module, "g1", 1),
                reg(module, "g2", 2),
                reg(module, "tstate", 2),
            ]
        }));

        for mnemonic in ["insn", ".word", ".inst"] {
            assert!(super::encode_word(&module, mnemonic, &[imm(0x0100_0000)]).is_ok());
        }
        for fixed in super::FIXED_DEFS {
            assert!(super::encode_word(&module, fixed.mnemonic, &[]).is_ok());
        }
        assert!(encode_ok_with(&mut module, "sethi", |module| {
            vec![imm(0x12345), reg(module, "g1", 1)]
        }));
        assert!(super::encode_word(&module, "call", &[imm(4)]).is_ok());
        assert!(super::encode_word(&module, "call", &[imm(2)]).is_err());
        for def in super::BRANCH_DEFS {
            assert!(super::encode_word(&module, def.mnemonic, &[imm(0)]).is_ok());
        }
        for def in super::FP_BRANCH_DEFS {
            assert!(super::encode_word(&module, def.mnemonic, &[imm(0)]).is_ok());
        }
        for def in super::TRAP_DEFS {
            assert!(super::encode_word(&module, def.mnemonic, &[imm(7)]).is_ok());
            assert!(encode_ok_with(&mut module, def.mnemonic, |module| {
                vec![reg(module, "g1", 1), imm(7)]
            }));
        }

        let base = reg_value(&mut module, "g1", 1);
        let index = reg_value(&mut module, "g2", 2);
        let memory = mem_indexed(base, index);
        assert!(encode_ok_with(&mut module, "jmpl", |module| {
            vec![memory.clone(), reg(module, "g3", 3)]
        }));
        assert!(super::encode_word(&module, "flush", core::slice::from_ref(&memory)).is_ok());
        assert!(super::encode_word(&module, "membar", &[imm(0x7f)]).is_ok());
        assert!(encode_ok_with(&mut module, "rd", |module| {
            vec![reg(module, "y", 0), reg(module, "g1", 1)]
        }));
        assert!(encode_ok_with(&mut module, "wr", |module| {
            vec![reg(module, "g1", 1), imm(1), reg(module, "asr4", 4)]
        }));
        assert!(!encode_ok_with(&mut module, "rd", |module| {
            vec![reg(module, "asr5", 5), reg(module, "g1", 1)]
        }));
        assert!(!encode_ok_with(&mut module, "wr", |module| {
            vec![reg(module, "g1", 1), imm(1), reg(module, "asr5", 5)]
        }));
        assert!(encode_ok_with(&mut module, "rdpr", |module| {
            vec![reg(module, "tpc", 0), reg(module, "g1", 1)]
        }));
        assert!(encode_ok_with(&mut module, "wrpr", |module| {
            vec![
                reg(module, "g1", 1),
                reg(module, "g2", 2),
                reg(module, "tstate", 2),
            ]
        }));
        assert!(encode_ok_with(&mut module, "mov", |module| {
            vec![reg(module, "g1", 1), reg(module, "g2", 2)]
        }));
        assert!(encode_ok_with(&mut module, "cmp", |module| {
            vec![reg(module, "g1", 1), imm(-1)]
        }));

        for def in super::INT_DEFS {
            assert!(encode_ok_with(&mut module, def.mnemonic, |module| {
                vec![
                    reg(module, "g1", 1),
                    reg(module, "g2", 2),
                    reg(module, "g3", 3),
                ]
            }));
            assert!(encode_ok_with(&mut module, def.mnemonic, |module| {
                vec![reg(module, "g1", 1), imm(1), reg(module, "g3", 3)]
            }));
        }
        assert!(!encode_ok_with(&mut module, "sll", |module| {
            vec![reg(module, "g1", 1), imm(32), reg(module, "g3", 3)]
        }));

        for def in super::LOAD_STORE_DEFS {
            let class = match def.kind {
                super::MemoryKind::Load(class) | super::MemoryKind::Store(class) => class,
            };
            let register = if matches!(class, super::RegisterClass::Fpr) {
                reg(&mut module, "f2", 2)
            } else {
                reg(&mut module, "r2", 2)
            };
            let base = reg_value(&mut module, "g1", 1);
            let memory = mem(base, 4);
            let operands = if super::is_fsr_access(*def) {
                vec![memory]
            } else {
                match def.kind {
                    super::MemoryKind::Load(_) => vec![memory, register],
                    super::MemoryKind::Store(_) => vec![register, memory],
                }
            };
            assert!(
                super::encode_word(&module, def.mnemonic, &operands).is_ok(),
                "{}",
                def.mnemonic
            );
        }
        assert!(
            super::encode_load_store(&module, "ldfsr", &[imm(0)])
                .unwrap()
                .is_none()
        );

        let mut donor = AsmModule::from_target_spec(TargetSpec::sparc64());
        let mut unresolved = must!(donor.intern("donor-0"));
        for index in 1..128 {
            unresolved = must!(donor.intern(&alloc::format!("donor-{index}")));
        }
        let unresolved_register = Operand::Register(Register {
            name: unresolved,
            class: None,
            index: Some(1),
        });
        let base = reg_value(&mut module, "g1", 1);
        assert!(
            super::encode_load_store(&module, "ld", &[mem(base, 0), unresolved_register]).is_err()
        );
        for def in super::FP_OP_DEFS {
            let (rs1_alignment, rs2_alignment, rd_alignment) = super::fp_register_alignments(*def);
            let operands = match def.kind {
                super::FpKind::Unary => vec![
                    reg(
                        &mut module,
                        &alloc::format!("f{rs2_alignment}"),
                        u16::from(rs2_alignment),
                    ),
                    reg(
                        &mut module,
                        &alloc::format!("f{rd_alignment}"),
                        u16::from(rd_alignment),
                    ),
                ],
                super::FpKind::Binary => vec![
                    reg(
                        &mut module,
                        &alloc::format!("f{rs1_alignment}"),
                        u16::from(rs1_alignment),
                    ),
                    reg(
                        &mut module,
                        &alloc::format!("f{rs2_alignment}"),
                        u16::from(rs2_alignment),
                    ),
                    reg(
                        &mut module,
                        &alloc::format!("f{rd_alignment}"),
                        u16::from(rd_alignment),
                    ),
                ],
                super::FpKind::Compare => vec![
                    reg(
                        &mut module,
                        &alloc::format!("f{rs1_alignment}"),
                        u16::from(rs1_alignment),
                    ),
                    reg(
                        &mut module,
                        &alloc::format!("f{rs2_alignment}"),
                        u16::from(rs2_alignment),
                    ),
                ],
            };
            assert!(super::encode_word(&module, def.mnemonic, &operands).is_ok());
        }
        assert!(!encode_ok_with(&mut module, "faddd", |module| {
            vec![
                reg(module, "f1", 1),
                reg(module, "f1", 1),
                reg(module, "f1", 1),
            ]
        }));
        assert!(super::encode_word(&module, "unknown", &[]).is_err());

        for class in [
            super::RegisterClass::Gpr,
            super::RegisterClass::Fpr,
            super::RegisterClass::Asr,
            super::RegisterClass::Pr,
        ] {
            assert_ne!(super::register_class_name(class), "");
            assert!(super::register_count(class) > 0);
            for index in 0..super::register_count(class) {
                let name = super::register_name(index, class);
                assert!(super::parse_register_name(&name, class).is_some(), "{name}");
            }
        }
        assert_eq!(
            super::parse_register_name("%sp", super::RegisterClass::Gpr),
            Some(14)
        );
        assert_eq!(
            super::parse_register_name("$f31", super::RegisterClass::Fpr),
            Some(31)
        );
        assert_eq!(
            super::parse_register_name("bad", super::RegisterClass::Gpr),
            None
        );
        assert!(super::raw_word(&module, &[imm(-1)], "raw").is_err());
        assert!(super::raw_word(&module, &[imm(i128::from(u32::MAX) + 1)], "raw").is_err());
        assert!(super::signed_bits(4096, 13, "edge").is_err());
        assert!(super::unsigned_immediate(&module, &imm(-1), 7, "edge").is_err());
        let g1 = reg(&mut module, "g1", 1);
        assert!(super::immediate_value(&module, &g1, "edge").is_err());
    }

    #[test]
    fn decoder_dispatch_edges_are_covered() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
        assert!(must!(backend.decode_instruction(&mut module, &[0x01, 0x02, 0x03])).is_none());

        let mut little = AsmModule::from_target_spec(TargetSpec::sparc64());
        let mut spec = TargetSpec::sparc64();
        spec.endian = stratum_oir::Endianness::Little;
        little.target_mut().spec = Some(spec);
        assert_eq!(super::word_bytes(&little, 0x0102_0304), vec![4, 3, 2, 1]);
        assert!(must!(backend.decode_instruction(&mut little, &[0, 0, 0, 0])).is_some());

        let mut words = vec![
            0x0100_0001,
            0x0000_0000,
            super::format3(0x2, 1, 0x28, 2, super::Operand2::Register(0), false).unwrap(),
            super::format3(0x2, 1, 0x2a, 2, super::Operand2::Register(0), false).unwrap(),
            super::format3(0x2, 2, 0x30, 1, super::Operand2::Immediate(1), false).unwrap(),
            super::format3(0x2, 2, 0x32, 1, super::Operand2::Register(3), false).unwrap(),
            super::format3(0x2, 3, 0x38, 1, super::Operand2::Immediate(4), false).unwrap(),
            super::format3(0x2, 0, 0x3b, 1, super::Operand2::Register(2), false).unwrap(),
            super::format3(0x2, 1, 0x3a, 2, super::Operand2::Register(3), false).unwrap(),
            super::format3(0x2, 0, 0x3e, 1, super::Operand2::Register(0), false).unwrap(),
            0x81f0_0000,
            0x83f0_0000,
            super::format3(0x3, 1, 0x3f, 2, super::Operand2::Immediate(0), false).unwrap(),
            super::format3(0x2, 1, 0x34, 2, super::Operand2::Immediate(0), false).unwrap(),
        ];
        for def in super::INT_DEFS {
            words.push(
                super::format3(0x2, 3, def.op3, 1, super::Operand2::Immediate(1), true).unwrap(),
            );
        }
        for word in words {
            let raw = word.to_be_bytes();
            assert!(super::decode_word(&mut module, word, raw).is_ok());
        }
    }

    #[test]
    fn direct_helper_edges_are_covered() {
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
        let raw = [0, 0, 0, 0];

        assert!(super::encode_word(&module, "ba", &[imm(-4)]).is_ok());
        assert!(super::encode_word(&module, "ta", &[]).is_err());

        assert!(super::decode_sethi(&mut module, super::NOP_WORD, raw).is_ok());
        assert!(super::decode_membar(&mut module, 0x7f, raw).is_ok());
        assert!(super::decode_jmpl(&mut module, super::RETL_WORD, raw).is_ok());
        assert!(super::decode_jmpl(&mut module, super::RET_WORD, raw).is_ok());
        assert!(super::decode_int(&mut module, super::RESTORE_WORD, raw).is_ok());
        assert!(super::decode_int(&mut module, 0x8000_0000, raw).is_ok());
        assert!(super::decode_int(&mut module, 0x81f0_4000, raw).is_ok());
        assert!(super::decode_done_retry(&mut module, super::DONE_WORD, raw).is_ok());
        assert!(super::decode_done_retry(&mut module, super::RETRY_WORD, raw).is_ok());
        assert!(super::decode_done_retry(&mut module, 0x8000_0000, raw).is_ok());

        let g1 = reg_value(&mut module, "g1", 1);
        let g2 = reg_value(&mut module, "g2", 2);
        let f1 = reg_value(&mut module, "f1", 1);
        let base_memory = MemoryOperand {
            base: Some(g1),
            index: None,
            scale: 1,
            displacement: None,
        };
        let g3 = reg(&mut module, "g3", 3);
        assert!(
            super::encode_load_store(&module, "ld", &[Operand::Memory(base_memory.clone()), g3])
                .unwrap()
                .is_some()
        );
        let g3_for_load = reg(&mut module, "g3", 3);
        assert!(
            super::encode_load_store(&module, "ld", &[g3_for_load.clone(), imm(0)])
                .unwrap()
                .is_none()
        );
        assert_eq!(
            super::load_store_operands(
                &module,
                &[g3_for_load, imm(0)],
                super::MemoryKind::Load(super::RegisterClass::Gpr)
            )
            .unwrap(),
            None
        );
        let g3_for_store = reg(&mut module, "g3", 3);
        assert_eq!(
            super::load_store_operands(
                &module,
                &[Operand::Memory(base_memory.clone()), g3_for_store],
                super::MemoryKind::Store(super::RegisterClass::Gpr)
            )
            .unwrap(),
            None
        );

        assert!(super::address_operand(&module, &Operand::Memory(base_memory), "addr").is_ok());
        let g3_address = reg(&mut module, "g3", 3);
        assert!(super::address_operand(&module, &g3_address, "addr").is_ok());
        assert!(super::address_operand(&module, &imm(4), "addr").is_ok());
        assert!(super::address_operand(&module, &Operand::VectorLane(0), "addr").is_err());

        let scaled = MemoryOperand {
            base: None,
            index: None,
            scale: 2,
            displacement: None,
        };
        assert!(super::memory_operand(&module, &scaled, "mem").is_err());
        let absolute = MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: None,
        };
        assert!(super::memory_operand(&module, &absolute, "mem").is_ok());
        let indexed_with_disp = MemoryOperand {
            base: Some(reg_value(&mut module, "g1", 1)),
            index: Some(g2),
            scale: 1,
            displacement: Some(Expr::Integer(1)),
        };
        assert!(super::memory_operand(&module, &indexed_with_disp, "mem").is_err());

        let g4 = reg(&mut module, "g4", 4);
        assert!(super::operand2(&module, &g4, "op2").is_ok());
        assert!(super::operand2(&module, &Operand::VectorLane(0), "op2").is_err());
        assert!(super::decoded_register(&mut module, 1, super::RegisterClass::Gpr).is_ok());
        assert!(super::register_operand(&module, &imm(0), super::RegisterClass::Gpr).is_err());

        let out_of_range = Register {
            name: must!(module.intern("r32")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_value(&module, &out_of_range, super::RegisterClass::Gpr).is_err());
        let inconsistent = Register {
            name: must!(module.intern("g1")),
            class: None,
            index: Some(2),
        };
        assert!(super::register_value(&module, &inconsistent, super::RegisterClass::Gpr).is_err());
        let too_large = Register {
            name: must!(module.intern("r256")),
            class: None,
            index: Some(256),
        };
        assert!(super::register_value(&module, &too_large, super::RegisterClass::Gpr).is_err());
        let named = Register {
            name: must!(module.intern("g5")),
            class: None,
            index: None,
        };
        assert_eq!(
            super::register_value(&module, &named, super::RegisterClass::Gpr).unwrap(),
            5
        );
        let bad_named = Register {
            name: must!(module.intern("bad")),
            class: None,
            index: None,
        };
        assert!(super::register_value(&module, &bad_named, super::RegisterClass::Gpr).is_err());

        assert_eq!(
            super::parse_register_name("bad", super::RegisterClass::Asr),
            None
        );
        assert_eq!(super::register_name(40, super::RegisterClass::Gpr), "r40");
        assert_eq!(super::register_name(40, super::RegisterClass::Asr), "asr40");
        assert_eq!(super::register_name(40, super::RegisterClass::Pr), "pr40");
        assert_eq!(super::register_count(super::RegisterClass::Asr), 32);
        assert_eq!(super::register_count(super::RegisterClass::Pr), 32);
        assert!(!super::read_state_selector_is_public(
            &module,
            super::RegisterClass::Gpr,
            0
        ));

        assert!(super::unsigned_immediate(&module, &imm(128), 7, "uimm").is_err());
        assert!(super::shifted_signed_immediate(&module, &imm(2), 30, 2, "shifted").is_err());
        let text = must!(module.intern(".text"));
        let section = must!(module.add_section(AsmSection::new(
            text,
            SectionKind::Text,
            4,
            SectionFlags::code(),
        )));
        assert_eq!(
            super::expr_value(
                &module,
                &Expr::SectionOffset { section, offset: 9 },
                "section"
            )
            .unwrap(),
            9
        );
        let symbol = must!(module.intern("symbol"));
        assert!(super::expr_value(&module, &Expr::Symbol(symbol), "symbol").is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
        assert!(super::operand(&[], 0).is_err());
        assert_eq!(super::word_bytes(&module, 0x0102_0304), vec![1, 2, 3, 4]);

        assert!(super::register_value(&module, &f1, super::RegisterClass::Fpr).is_ok());
        assert!(super::encode_shift(0x25, 1, super::Operand2::Immediate(-1), 2, false).is_err());
        let wide_gpr = reg_value(&mut module, "%g0", 256);
        assert!(super::register_value(&module, &wide_gpr, super::RegisterClass::Gpr).is_err());
    }

    #[test]
    fn v8_availability_fp_alignment_and_register_index_branches() {
        let mut v8 = AsmModule::from_target_spec(TargetSpec::sparc());
        let mut v9 = AsmModule::from_target_spec(TargetSpec::sparc64());

        assert!(!super::read_state_selector_is_public(
            &v8,
            super::RegisterClass::Pr,
            0
        ));

        let v8_mem = Operand::Memory(MemoryOperand {
            base: Some(reg_value(&mut v8, "g1", 1)),
            index: None,
            scale: 1,
            displacement: None,
        });
        let v8_g2 = reg(&mut v8, "g2", 2);
        assert_eq!(
            super::encode_load_store(&v8, "ldx", &[v8_mem, v8_g2]).unwrap(),
            None
        );

        let v9_mem = Operand::Memory(MemoryOperand {
            base: Some(reg_value(&mut v9, "g1", 1)),
            index: None,
            scale: 1,
            displacement: None,
        });
        assert_eq!(
            super::encode_load_store(&v9, "ld", &[v9_mem]).unwrap(),
            None
        );

        let f0 = reg(&mut v9, "f0", 0);
        let f1 = reg(&mut v9, "f1", 1);
        let f2 = reg(&mut v9, "f2", 2);
        assert!(super::encode_word(&v9, "faddd", &[f0.clone(), f1.clone(), f2.clone()]).is_err());
        assert!(super::encode_word(&v9, "faddd", &[f0, f2, f1]).is_err());

        // Non-canonical FP compare with rd != 0 and FP binary with unaligned rs1 fall back to raw.
        let bad_fcmp = (0x2_u32 << 30) | (1 << 25) | (0x35 << 19) | (0x051 << 5);
        let dec_fcmp = super::decode_fp(&mut v9, bad_fcmp, bad_fcmp.to_be_bytes()).unwrap();
        assert_eq!(v9.resolve(dec_fcmp.mnemonic).unwrap(), "insn");

        let bad_faddd = (0x2_u32 << 30) | (0x34 << 19) | (1 << 14) | (0x042 << 5);
        let dec_faddd = super::decode_fp(&mut v9, bad_faddd, bad_faddd.to_be_bytes()).unwrap();
        assert_eq!(v9.resolve(dec_faddd.mnemonic).unwrap(), "insn");

        // Valid register name paired with out-of-range numeric index.
        let index_oob = Register {
            name: must!(v9.intern("g0")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_value(&v9, &index_oob, super::RegisterClass::Gpr).is_err());
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode_ok_with<F>(module: &mut AsmModule, mnemonic: &str, operands: F) -> bool
    where
        F: FnOnce(&mut AsmModule) -> vec::Vec<Operand>,
    {
        let operands = operands(module);
        super::encode_word(module, mnemonic, &operands).is_ok()
    }

    fn reg_value(module: &mut AsmModule, name: &str, index: u16) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        }
    }

    fn assert_cache_free_word(module: &mut AsmModule, word: u32, little: bool) {
        let bytes = if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        };
        let decoded = backend().decode_instruction(module, &bytes).unwrap();
        let (mut instruction, consumed) = decoded.unwrap();
        assert_eq!(consumed, 4);
        instruction.encoding = None;
        assert_eq!(
            backend().encode_instruction(module, &instruction).unwrap(),
            bytes,
            "0x{word:08x}"
        );
    }

    fn mem_indexed(base: Register, index: Register) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: Some(index),
            scale: 1,
            displacement: None,
        })
    }
}

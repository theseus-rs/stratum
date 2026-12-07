#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::{ByteReader, ByteWriter, Endianness};

const RAW_FORMS: usize = 3;

/// Total number of instruction forms exposed by the `WebAssembly` backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + PRIMARY_DEFS.len()
    + NUMERIC_DEFS.len()
    + MISC_PREFIX_DEFS.len()
    + SIMD_PREFIX_DEFS.len()
    + ATOMIC_PREFIX_DEFS.len();

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "World Wide Web Consortium (W3C) WebAssembly Core Specification and WebAssembly Community Group Extension Specifications (public-specification)",
        license: "W3C Software and Document Notice and License; copyrighted standards with derived neutral facts only",
        baseline: "W3C Core Specification CRD 2026-12-03 (https://www.w3.org/TR/2026/CRD-wasm-core-2-20261203/, SHA-256 913d5fc170e3bb9c5ecb71dffcc5cda16618acdaeca7d483a72aabdcf69aeed2); W3C Core 2.0 CR 2024-12-17 (https://www.w3.org/TR/2024/CR-wasm-core-2-20241217/, SHA-256 ee9773c8e60be487720dbcddf23f4a8e5600d09cca58b166f03ee6c974591ef7); W3C CG Threads Draft 2023-10-10 (https://webassembly.github.io/threads/core/bikeshed/, SHA-256 e889fed1c6e82575071722c1436f58d747f9f523497a0fa3eb58acf3e76da8b1); W3C CG Tail Call Draft 2023-03-01 (https://webassembly.github.io/tail-call/core/bikeshed/, SHA-256 794f235646a0c7247cc299f64c385a5cba05945acdf1bbb5244caaf8514519be); W3C CG Typed Function References Draft 2024-12-09 (https://webassembly.github.io/function-references/core/bikeshed/, SHA-256 53add6823de864acb8f73b934b56f448fdb229d3662b7c12a0e82aaf53fb505e)",
    },
    TableProvenance {
        source: "Stratum first-party WebAssembly backend and opcode-name tables",
        license: "Apache-2.0 OR MIT",
        baseline: "Raw reserved/proposal opcode handling and validation evidence are maintained separately in docs/provenance",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "vector_lane",
    "predicate",
    "mask",
    "condition_code",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "mvp",
    "wasm32",
    "wasm64",
    "multi-value",
    "sign-extension",
    "reference-types",
    "bulk-memory",
    "nontrapping-float-to-int",
    "tail-call",
    "typed-function-references",
    "simd128",
    "atomics",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 1,
    mnemonic: "nop",
    operands: &[],
    little: &[0x01],
    big: None,
}];

/// Family metadata (aliases, modes, features, and provenance) for `WebAssembly`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Wasm,
    aliases: &["wasm32", "wasm64"],
    modes: &["wasm32", "wasm64"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized `WebAssembly` assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Wasm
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

/// Constructs a new `WebAssembly` [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmFormat {
    None,
    BlockType,
    Label,
    BrTable,
    CallIndirect,
    Index,
    TwoIndexes,
    MemArg,
    ZeroByte,
    IndexZeroByte,
    TwoZeroBytes,
    I32,
    I64,
    F32,
    F64,
    SelectTypes,
    HeapType,
    V128,
    Shuffle,
    Lane,
    MemLane,
}

#[derive(Debug, Clone, Copy)]
struct PrimaryDef {
    mnemonic: &'static str,
    opcode: u8,
    imm: ImmFormat,
}

#[derive(Debug, Clone, Copy)]
struct PrefixDef {
    mnemonic: &'static str,
    prefix: u8,
    code: u32,
    imm: ImmFormat,
}

const PREFIX_MISC: u8 = 0xfc;
const PREFIX_SIMD: u8 = 0xfd;
const PREFIX_ATOMIC: u8 = 0xfe;

const PRIMARY_DEFS: &[PrimaryDef] = &[
    PrimaryDef {
        mnemonic: "unreachable",
        opcode: 0x00,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "nop",
        opcode: 0x01,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "block",
        opcode: 0x02,
        imm: ImmFormat::BlockType,
    },
    PrimaryDef {
        mnemonic: "loop",
        opcode: 0x03,
        imm: ImmFormat::BlockType,
    },
    PrimaryDef {
        mnemonic: "if",
        opcode: 0x04,
        imm: ImmFormat::BlockType,
    },
    PrimaryDef {
        mnemonic: "else",
        opcode: 0x05,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "end",
        opcode: 0x0b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "br",
        opcode: 0x0c,
        imm: ImmFormat::Label,
    },
    PrimaryDef {
        mnemonic: "br_if",
        opcode: 0x0d,
        imm: ImmFormat::Label,
    },
    PrimaryDef {
        mnemonic: "br_table",
        opcode: 0x0e,
        imm: ImmFormat::BrTable,
    },
    PrimaryDef {
        mnemonic: "return",
        opcode: 0x0f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "call",
        opcode: 0x10,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "call_indirect",
        opcode: 0x11,
        imm: ImmFormat::CallIndirect,
    },
    PrimaryDef {
        mnemonic: "return_call",
        opcode: 0x12,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "return_call_indirect",
        opcode: 0x13,
        imm: ImmFormat::CallIndirect,
    },
    PrimaryDef {
        mnemonic: "call_ref",
        opcode: 0x14,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "return_call_ref",
        opcode: 0x15,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "drop",
        opcode: 0x1a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "select",
        opcode: 0x1b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "select",
        opcode: 0x1c,
        imm: ImmFormat::SelectTypes,
    },
    PrimaryDef {
        mnemonic: "local.get",
        opcode: 0x20,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "local.set",
        opcode: 0x21,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "local.tee",
        opcode: 0x22,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "global.get",
        opcode: 0x23,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "global.set",
        opcode: 0x24,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "table.get",
        opcode: 0x25,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "table.set",
        opcode: 0x26,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "i32.load",
        opcode: 0x28,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load",
        opcode: 0x29,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "f32.load",
        opcode: 0x2a,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "f64.load",
        opcode: 0x2b,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.load8_s",
        opcode: 0x2c,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.load8_u",
        opcode: 0x2d,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.load16_s",
        opcode: 0x2e,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.load16_u",
        opcode: 0x2f,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load8_s",
        opcode: 0x30,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load8_u",
        opcode: 0x31,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load16_s",
        opcode: 0x32,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load16_u",
        opcode: 0x33,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load32_s",
        opcode: 0x34,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.load32_u",
        opcode: 0x35,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.store",
        opcode: 0x36,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.store",
        opcode: 0x37,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "f32.store",
        opcode: 0x38,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "f64.store",
        opcode: 0x39,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.store8",
        opcode: 0x3a,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i32.store16",
        opcode: 0x3b,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.store8",
        opcode: 0x3c,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.store16",
        opcode: 0x3d,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "i64.store32",
        opcode: 0x3e,
        imm: ImmFormat::MemArg,
    },
    PrimaryDef {
        mnemonic: "memory.size",
        opcode: 0x3f,
        imm: ImmFormat::ZeroByte,
    },
    PrimaryDef {
        mnemonic: "memory.grow",
        opcode: 0x40,
        imm: ImmFormat::ZeroByte,
    },
    PrimaryDef {
        mnemonic: "i32.const",
        opcode: 0x41,
        imm: ImmFormat::I32,
    },
    PrimaryDef {
        mnemonic: "i64.const",
        opcode: 0x42,
        imm: ImmFormat::I64,
    },
    PrimaryDef {
        mnemonic: "f32.const",
        opcode: 0x43,
        imm: ImmFormat::F32,
    },
    PrimaryDef {
        mnemonic: "f64.const",
        opcode: 0x44,
        imm: ImmFormat::F64,
    },
    PrimaryDef {
        mnemonic: "ref.null",
        opcode: 0xd0,
        imm: ImmFormat::HeapType,
    },
    PrimaryDef {
        mnemonic: "ref.is_null",
        opcode: 0xd1,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "ref.func",
        opcode: 0xd2,
        imm: ImmFormat::Index,
    },
    PrimaryDef {
        mnemonic: "ref.as_non_null",
        opcode: 0xd4,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "br_on_null",
        opcode: 0xd5,
        imm: ImmFormat::Label,
    },
    PrimaryDef {
        mnemonic: "br_on_non_null",
        opcode: 0xd6,
        imm: ImmFormat::Label,
    },
];

const NUMERIC_DEFS: &[PrimaryDef] = &[
    PrimaryDef {
        mnemonic: "i32.eqz",
        opcode: 0x45,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.eq",
        opcode: 0x46,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.ne",
        opcode: 0x47,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.lt_s",
        opcode: 0x48,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.lt_u",
        opcode: 0x49,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.gt_s",
        opcode: 0x4a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.gt_u",
        opcode: 0x4b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.le_s",
        opcode: 0x4c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.le_u",
        opcode: 0x4d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.ge_s",
        opcode: 0x4e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.ge_u",
        opcode: 0x4f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.eqz",
        opcode: 0x50,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.eq",
        opcode: 0x51,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.ne",
        opcode: 0x52,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.lt_s",
        opcode: 0x53,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.lt_u",
        opcode: 0x54,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.gt_s",
        opcode: 0x55,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.gt_u",
        opcode: 0x56,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.le_s",
        opcode: 0x57,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.le_u",
        opcode: 0x58,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.ge_s",
        opcode: 0x59,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.ge_u",
        opcode: 0x5a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.eq",
        opcode: 0x5b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.ne",
        opcode: 0x5c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.lt",
        opcode: 0x5d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.gt",
        opcode: 0x5e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.le",
        opcode: 0x5f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.ge",
        opcode: 0x60,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.eq",
        opcode: 0x61,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.ne",
        opcode: 0x62,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.lt",
        opcode: 0x63,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.gt",
        opcode: 0x64,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.le",
        opcode: 0x65,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.ge",
        opcode: 0x66,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.clz",
        opcode: 0x67,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.ctz",
        opcode: 0x68,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.popcnt",
        opcode: 0x69,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.add",
        opcode: 0x6a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.sub",
        opcode: 0x6b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.mul",
        opcode: 0x6c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.div_s",
        opcode: 0x6d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.div_u",
        opcode: 0x6e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.rem_s",
        opcode: 0x6f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.rem_u",
        opcode: 0x70,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.and",
        opcode: 0x71,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.or",
        opcode: 0x72,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.xor",
        opcode: 0x73,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.shl",
        opcode: 0x74,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.shr_s",
        opcode: 0x75,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.shr_u",
        opcode: 0x76,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.rotl",
        opcode: 0x77,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.rotr",
        opcode: 0x78,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.clz",
        opcode: 0x79,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.ctz",
        opcode: 0x7a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.popcnt",
        opcode: 0x7b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.add",
        opcode: 0x7c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.sub",
        opcode: 0x7d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.mul",
        opcode: 0x7e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.div_s",
        opcode: 0x7f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.div_u",
        opcode: 0x80,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.rem_s",
        opcode: 0x81,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.rem_u",
        opcode: 0x82,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.and",
        opcode: 0x83,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.or",
        opcode: 0x84,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.xor",
        opcode: 0x85,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.shl",
        opcode: 0x86,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.shr_s",
        opcode: 0x87,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.shr_u",
        opcode: 0x88,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.rotl",
        opcode: 0x89,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.rotr",
        opcode: 0x8a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.abs",
        opcode: 0x8b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.neg",
        opcode: 0x8c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.ceil",
        opcode: 0x8d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.floor",
        opcode: 0x8e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.trunc",
        opcode: 0x8f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.nearest",
        opcode: 0x90,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.sqrt",
        opcode: 0x91,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.add",
        opcode: 0x92,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.sub",
        opcode: 0x93,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.mul",
        opcode: 0x94,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.div",
        opcode: 0x95,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.min",
        opcode: 0x96,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.max",
        opcode: 0x97,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.copysign",
        opcode: 0x98,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.abs",
        opcode: 0x99,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.neg",
        opcode: 0x9a,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.ceil",
        opcode: 0x9b,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.floor",
        opcode: 0x9c,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.trunc",
        opcode: 0x9d,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.nearest",
        opcode: 0x9e,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.sqrt",
        opcode: 0x9f,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.add",
        opcode: 0xa0,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.sub",
        opcode: 0xa1,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.mul",
        opcode: 0xa2,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.div",
        opcode: 0xa3,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.min",
        opcode: 0xa4,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.max",
        opcode: 0xa5,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.copysign",
        opcode: 0xa6,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.wrap_i64",
        opcode: 0xa7,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.trunc_f32_s",
        opcode: 0xa8,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.trunc_f32_u",
        opcode: 0xa9,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.trunc_f64_s",
        opcode: 0xaa,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.trunc_f64_u",
        opcode: 0xab,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.extend_i32_s",
        opcode: 0xac,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.extend_i32_u",
        opcode: 0xad,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.trunc_f32_s",
        opcode: 0xae,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.trunc_f32_u",
        opcode: 0xaf,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.trunc_f64_s",
        opcode: 0xb0,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.trunc_f64_u",
        opcode: 0xb1,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.convert_i32_s",
        opcode: 0xb2,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.convert_i32_u",
        opcode: 0xb3,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.convert_i64_s",
        opcode: 0xb4,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.convert_i64_u",
        opcode: 0xb5,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.demote_f64",
        opcode: 0xb6,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.convert_i32_s",
        opcode: 0xb7,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.convert_i32_u",
        opcode: 0xb8,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.convert_i64_s",
        opcode: 0xb9,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.convert_i64_u",
        opcode: 0xba,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.promote_f32",
        opcode: 0xbb,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.reinterpret_f32",
        opcode: 0xbc,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.reinterpret_f64",
        opcode: 0xbd,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f32.reinterpret_i32",
        opcode: 0xbe,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "f64.reinterpret_i64",
        opcode: 0xbf,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.extend8_s",
        opcode: 0xc0,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i32.extend16_s",
        opcode: 0xc1,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.extend8_s",
        opcode: 0xc2,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.extend16_s",
        opcode: 0xc3,
        imm: ImmFormat::None,
    },
    PrimaryDef {
        mnemonic: "i64.extend32_s",
        opcode: 0xc4,
        imm: ImmFormat::None,
    },
];

const MISC_PREFIX_DEFS: &[PrefixDef] = &[
    prefix("i32.trunc_sat_f32_s", PREFIX_MISC, 0, ImmFormat::None),
    prefix("i32.trunc_sat_f32_u", PREFIX_MISC, 1, ImmFormat::None),
    prefix("i32.trunc_sat_f64_s", PREFIX_MISC, 2, ImmFormat::None),
    prefix("i32.trunc_sat_f64_u", PREFIX_MISC, 3, ImmFormat::None),
    prefix("i64.trunc_sat_f32_s", PREFIX_MISC, 4, ImmFormat::None),
    prefix("i64.trunc_sat_f32_u", PREFIX_MISC, 5, ImmFormat::None),
    prefix("i64.trunc_sat_f64_s", PREFIX_MISC, 6, ImmFormat::None),
    prefix("i64.trunc_sat_f64_u", PREFIX_MISC, 7, ImmFormat::None),
    prefix("memory.init", PREFIX_MISC, 8, ImmFormat::IndexZeroByte),
    prefix("data.drop", PREFIX_MISC, 9, ImmFormat::Index),
    prefix("memory.copy", PREFIX_MISC, 10, ImmFormat::TwoZeroBytes),
    prefix("memory.fill", PREFIX_MISC, 11, ImmFormat::ZeroByte),
    prefix("table.init", PREFIX_MISC, 12, ImmFormat::TwoIndexes),
    prefix("elem.drop", PREFIX_MISC, 13, ImmFormat::Index),
    prefix("table.copy", PREFIX_MISC, 14, ImmFormat::TwoIndexes),
    prefix("table.grow", PREFIX_MISC, 15, ImmFormat::Index),
    prefix("table.size", PREFIX_MISC, 16, ImmFormat::Index),
    prefix("table.fill", PREFIX_MISC, 17, ImmFormat::Index),
];

const SIMD_PREFIX_DEFS: &[PrefixDef] = &[
    prefix("v128.load", PREFIX_SIMD, 0, ImmFormat::MemArg),
    prefix("v128.load8x8_s", PREFIX_SIMD, 1, ImmFormat::MemArg),
    prefix("v128.load8x8_u", PREFIX_SIMD, 2, ImmFormat::MemArg),
    prefix("v128.load16x4_s", PREFIX_SIMD, 3, ImmFormat::MemArg),
    prefix("v128.load16x4_u", PREFIX_SIMD, 4, ImmFormat::MemArg),
    prefix("v128.load32x2_s", PREFIX_SIMD, 5, ImmFormat::MemArg),
    prefix("v128.load32x2_u", PREFIX_SIMD, 6, ImmFormat::MemArg),
    prefix("v128.load8_splat", PREFIX_SIMD, 7, ImmFormat::MemArg),
    prefix("v128.load16_splat", PREFIX_SIMD, 8, ImmFormat::MemArg),
    prefix("v128.load32_splat", PREFIX_SIMD, 9, ImmFormat::MemArg),
    prefix("v128.load64_splat", PREFIX_SIMD, 10, ImmFormat::MemArg),
    prefix("v128.store", PREFIX_SIMD, 11, ImmFormat::MemArg),
    prefix("v128.const", PREFIX_SIMD, 12, ImmFormat::V128),
    prefix("i8x16.shuffle", PREFIX_SIMD, 13, ImmFormat::Shuffle),
    prefix("i8x16.swizzle", PREFIX_SIMD, 14, ImmFormat::None),
    prefix("i8x16.splat", PREFIX_SIMD, 15, ImmFormat::None),
    prefix("i16x8.splat", PREFIX_SIMD, 16, ImmFormat::None),
    prefix("i32x4.splat", PREFIX_SIMD, 17, ImmFormat::None),
    prefix("i64x2.splat", PREFIX_SIMD, 18, ImmFormat::None),
    prefix("f32x4.splat", PREFIX_SIMD, 19, ImmFormat::None),
    prefix("f64x2.splat", PREFIX_SIMD, 20, ImmFormat::None),
    prefix("i8x16.extract_lane_s", PREFIX_SIMD, 21, ImmFormat::Lane),
    prefix("i8x16.extract_lane_u", PREFIX_SIMD, 22, ImmFormat::Lane),
    prefix("i8x16.replace_lane", PREFIX_SIMD, 23, ImmFormat::Lane),
    prefix("i16x8.extract_lane_s", PREFIX_SIMD, 24, ImmFormat::Lane),
    prefix("i16x8.extract_lane_u", PREFIX_SIMD, 25, ImmFormat::Lane),
    prefix("i16x8.replace_lane", PREFIX_SIMD, 26, ImmFormat::Lane),
    prefix("i32x4.extract_lane", PREFIX_SIMD, 27, ImmFormat::Lane),
    prefix("i32x4.replace_lane", PREFIX_SIMD, 28, ImmFormat::Lane),
    prefix("i64x2.extract_lane", PREFIX_SIMD, 29, ImmFormat::Lane),
    prefix("i64x2.replace_lane", PREFIX_SIMD, 30, ImmFormat::Lane),
    prefix("f32x4.extract_lane", PREFIX_SIMD, 31, ImmFormat::Lane),
    prefix("f32x4.replace_lane", PREFIX_SIMD, 32, ImmFormat::Lane),
    prefix("f64x2.extract_lane", PREFIX_SIMD, 33, ImmFormat::Lane),
    prefix("f64x2.replace_lane", PREFIX_SIMD, 34, ImmFormat::Lane),
    prefix("i8x16.eq", PREFIX_SIMD, 35, ImmFormat::None),
    prefix("i8x16.ne", PREFIX_SIMD, 36, ImmFormat::None),
    prefix("i8x16.lt_s", PREFIX_SIMD, 37, ImmFormat::None),
    prefix("i8x16.lt_u", PREFIX_SIMD, 38, ImmFormat::None),
    prefix("i8x16.gt_s", PREFIX_SIMD, 39, ImmFormat::None),
    prefix("i8x16.gt_u", PREFIX_SIMD, 40, ImmFormat::None),
    prefix("i8x16.le_s", PREFIX_SIMD, 41, ImmFormat::None),
    prefix("i8x16.le_u", PREFIX_SIMD, 42, ImmFormat::None),
    prefix("i8x16.ge_s", PREFIX_SIMD, 43, ImmFormat::None),
    prefix("i8x16.ge_u", PREFIX_SIMD, 44, ImmFormat::None),
    prefix("i16x8.eq", PREFIX_SIMD, 45, ImmFormat::None),
    prefix("i16x8.ne", PREFIX_SIMD, 46, ImmFormat::None),
    prefix("i16x8.lt_s", PREFIX_SIMD, 47, ImmFormat::None),
    prefix("i16x8.lt_u", PREFIX_SIMD, 48, ImmFormat::None),
    prefix("i16x8.gt_s", PREFIX_SIMD, 49, ImmFormat::None),
    prefix("i16x8.gt_u", PREFIX_SIMD, 50, ImmFormat::None),
    prefix("i16x8.le_s", PREFIX_SIMD, 51, ImmFormat::None),
    prefix("i16x8.le_u", PREFIX_SIMD, 52, ImmFormat::None),
    prefix("i16x8.ge_s", PREFIX_SIMD, 53, ImmFormat::None),
    prefix("i16x8.ge_u", PREFIX_SIMD, 54, ImmFormat::None),
    prefix("i32x4.eq", PREFIX_SIMD, 55, ImmFormat::None),
    prefix("i32x4.ne", PREFIX_SIMD, 56, ImmFormat::None),
    prefix("i32x4.lt_s", PREFIX_SIMD, 57, ImmFormat::None),
    prefix("i32x4.lt_u", PREFIX_SIMD, 58, ImmFormat::None),
    prefix("i32x4.gt_s", PREFIX_SIMD, 59, ImmFormat::None),
    prefix("i32x4.gt_u", PREFIX_SIMD, 60, ImmFormat::None),
    prefix("i32x4.le_s", PREFIX_SIMD, 61, ImmFormat::None),
    prefix("i32x4.le_u", PREFIX_SIMD, 62, ImmFormat::None),
    prefix("i32x4.ge_s", PREFIX_SIMD, 63, ImmFormat::None),
    prefix("i32x4.ge_u", PREFIX_SIMD, 64, ImmFormat::None),
    prefix("f32x4.eq", PREFIX_SIMD, 65, ImmFormat::None),
    prefix("f32x4.ne", PREFIX_SIMD, 66, ImmFormat::None),
    prefix("f32x4.lt", PREFIX_SIMD, 67, ImmFormat::None),
    prefix("f32x4.gt", PREFIX_SIMD, 68, ImmFormat::None),
    prefix("f32x4.le", PREFIX_SIMD, 69, ImmFormat::None),
    prefix("f32x4.ge", PREFIX_SIMD, 70, ImmFormat::None),
    prefix("f64x2.eq", PREFIX_SIMD, 71, ImmFormat::None),
    prefix("f64x2.ne", PREFIX_SIMD, 72, ImmFormat::None),
    prefix("f64x2.lt", PREFIX_SIMD, 73, ImmFormat::None),
    prefix("f64x2.gt", PREFIX_SIMD, 74, ImmFormat::None),
    prefix("f64x2.le", PREFIX_SIMD, 75, ImmFormat::None),
    prefix("f64x2.ge", PREFIX_SIMD, 76, ImmFormat::None),
    prefix("v128.not", PREFIX_SIMD, 77, ImmFormat::None),
    prefix("v128.and", PREFIX_SIMD, 78, ImmFormat::None),
    prefix("v128.andnot", PREFIX_SIMD, 79, ImmFormat::None),
    prefix("v128.or", PREFIX_SIMD, 80, ImmFormat::None),
    prefix("v128.xor", PREFIX_SIMD, 81, ImmFormat::None),
    prefix("v128.bitselect", PREFIX_SIMD, 82, ImmFormat::None),
    prefix("v128.any_true", PREFIX_SIMD, 83, ImmFormat::None),
    prefix("v128.load8_lane", PREFIX_SIMD, 84, ImmFormat::MemLane),
    prefix("v128.load16_lane", PREFIX_SIMD, 85, ImmFormat::MemLane),
    prefix("v128.load32_lane", PREFIX_SIMD, 86, ImmFormat::MemLane),
    prefix("v128.load64_lane", PREFIX_SIMD, 87, ImmFormat::MemLane),
    prefix("v128.store8_lane", PREFIX_SIMD, 88, ImmFormat::MemLane),
    prefix("v128.store16_lane", PREFIX_SIMD, 89, ImmFormat::MemLane),
    prefix("v128.store32_lane", PREFIX_SIMD, 90, ImmFormat::MemLane),
    prefix("v128.store64_lane", PREFIX_SIMD, 91, ImmFormat::MemLane),
    prefix("v128.load32_zero", PREFIX_SIMD, 92, ImmFormat::MemArg),
    prefix("v128.load64_zero", PREFIX_SIMD, 93, ImmFormat::MemArg),
    prefix("f32x4.demote_f64x2_zero", PREFIX_SIMD, 94, ImmFormat::None),
    prefix("f64x2.promote_low_f32x4", PREFIX_SIMD, 95, ImmFormat::None),
    prefix("i8x16.abs", PREFIX_SIMD, 0x60, ImmFormat::None),
    prefix("i8x16.neg", PREFIX_SIMD, 0x61, ImmFormat::None),
    prefix("i8x16.popcnt", PREFIX_SIMD, 0x62, ImmFormat::None),
    prefix("i8x16.all_true", PREFIX_SIMD, 0x63, ImmFormat::None),
    prefix("i8x16.bitmask", PREFIX_SIMD, 0x64, ImmFormat::None),
    prefix("i8x16.narrow_i16x8_s", PREFIX_SIMD, 0x65, ImmFormat::None),
    prefix("i8x16.narrow_i16x8_u", PREFIX_SIMD, 0x66, ImmFormat::None),
    prefix("f32x4.ceil", PREFIX_SIMD, 0x67, ImmFormat::None),
    prefix("f32x4.floor", PREFIX_SIMD, 0x68, ImmFormat::None),
    prefix("f32x4.trunc", PREFIX_SIMD, 0x69, ImmFormat::None),
    prefix("f32x4.nearest", PREFIX_SIMD, 0x6a, ImmFormat::None),
    prefix("i8x16.shl", PREFIX_SIMD, 0x6b, ImmFormat::None),
    prefix("i8x16.shr_s", PREFIX_SIMD, 0x6c, ImmFormat::None),
    prefix("i8x16.shr_u", PREFIX_SIMD, 0x6d, ImmFormat::None),
    prefix("i8x16.add", PREFIX_SIMD, 0x6e, ImmFormat::None),
    prefix("i8x16.add_sat_s", PREFIX_SIMD, 0x6f, ImmFormat::None),
    prefix("i8x16.add_sat_u", PREFIX_SIMD, 0x70, ImmFormat::None),
    prefix("i8x16.sub", PREFIX_SIMD, 0x71, ImmFormat::None),
    prefix("i8x16.sub_sat_s", PREFIX_SIMD, 0x72, ImmFormat::None),
    prefix("i8x16.sub_sat_u", PREFIX_SIMD, 0x73, ImmFormat::None),
    prefix("f64x2.ceil", PREFIX_SIMD, 0x74, ImmFormat::None),
    prefix("f64x2.floor", PREFIX_SIMD, 0x75, ImmFormat::None),
    prefix("i8x16.min_s", PREFIX_SIMD, 0x76, ImmFormat::None),
    prefix("i8x16.min_u", PREFIX_SIMD, 0x77, ImmFormat::None),
    prefix("i8x16.max_s", PREFIX_SIMD, 0x78, ImmFormat::None),
    prefix("i8x16.max_u", PREFIX_SIMD, 0x79, ImmFormat::None),
    prefix("f64x2.trunc", PREFIX_SIMD, 0x7a, ImmFormat::None),
    prefix("i8x16.avgr_u", PREFIX_SIMD, 0x7b, ImmFormat::None),
    prefix(
        "i16x8.extadd_pairwise_i8x16_s",
        PREFIX_SIMD,
        0x7c,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extadd_pairwise_i8x16_u",
        PREFIX_SIMD,
        0x7d,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extadd_pairwise_i16x8_s",
        PREFIX_SIMD,
        0x7e,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extadd_pairwise_i16x8_u",
        PREFIX_SIMD,
        0x7f,
        ImmFormat::None,
    ),
    prefix("i16x8.abs", PREFIX_SIMD, 0x80, ImmFormat::None),
    prefix("i16x8.neg", PREFIX_SIMD, 0x81, ImmFormat::None),
    prefix("i16x8.q15mulr_sat_s", PREFIX_SIMD, 0x82, ImmFormat::None),
    prefix("i16x8.all_true", PREFIX_SIMD, 0x83, ImmFormat::None),
    prefix("i16x8.bitmask", PREFIX_SIMD, 0x84, ImmFormat::None),
    prefix("i16x8.narrow_i32x4_s", PREFIX_SIMD, 0x85, ImmFormat::None),
    prefix("i16x8.narrow_i32x4_u", PREFIX_SIMD, 0x86, ImmFormat::None),
    prefix(
        "i16x8.extend_low_i8x16_s",
        PREFIX_SIMD,
        0x87,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extend_high_i8x16_s",
        PREFIX_SIMD,
        0x88,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extend_low_i8x16_u",
        PREFIX_SIMD,
        0x89,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extend_high_i8x16_u",
        PREFIX_SIMD,
        0x8a,
        ImmFormat::None,
    ),
    prefix("i16x8.shl", PREFIX_SIMD, 0x8b, ImmFormat::None),
    prefix("i16x8.shr_s", PREFIX_SIMD, 0x8c, ImmFormat::None),
    prefix("i16x8.shr_u", PREFIX_SIMD, 0x8d, ImmFormat::None),
    prefix("i16x8.add", PREFIX_SIMD, 0x8e, ImmFormat::None),
    prefix("i16x8.add_sat_s", PREFIX_SIMD, 0x8f, ImmFormat::None),
    prefix("i16x8.add_sat_u", PREFIX_SIMD, 0x90, ImmFormat::None),
    prefix("i16x8.sub", PREFIX_SIMD, 0x91, ImmFormat::None),
    prefix("i16x8.sub_sat_s", PREFIX_SIMD, 0x92, ImmFormat::None),
    prefix("i16x8.sub_sat_u", PREFIX_SIMD, 0x93, ImmFormat::None),
    prefix("f64x2.nearest", PREFIX_SIMD, 0x94, ImmFormat::None),
    prefix("i16x8.mul", PREFIX_SIMD, 0x95, ImmFormat::None),
    prefix("i16x8.min_s", PREFIX_SIMD, 0x96, ImmFormat::None),
    prefix("i16x8.min_u", PREFIX_SIMD, 0x97, ImmFormat::None),
    prefix("i16x8.max_s", PREFIX_SIMD, 0x98, ImmFormat::None),
    prefix("i16x8.max_u", PREFIX_SIMD, 0x99, ImmFormat::None),
    prefix("i16x8.avgr_u", PREFIX_SIMD, 0x9b, ImmFormat::None),
    prefix(
        "i16x8.extmul_low_i8x16_s",
        PREFIX_SIMD,
        0x9c,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extmul_high_i8x16_s",
        PREFIX_SIMD,
        0x9d,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extmul_low_i8x16_u",
        PREFIX_SIMD,
        0x9e,
        ImmFormat::None,
    ),
    prefix(
        "i16x8.extmul_high_i8x16_u",
        PREFIX_SIMD,
        0x9f,
        ImmFormat::None,
    ),
    prefix("i32x4.abs", PREFIX_SIMD, 0xa0, ImmFormat::None),
    prefix("i32x4.neg", PREFIX_SIMD, 0xa1, ImmFormat::None),
    prefix("i32x4.all_true", PREFIX_SIMD, 0xa3, ImmFormat::None),
    prefix("i32x4.bitmask", PREFIX_SIMD, 0xa4, ImmFormat::None),
    prefix(
        "i32x4.extend_low_i16x8_s",
        PREFIX_SIMD,
        0xa7,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extend_high_i16x8_s",
        PREFIX_SIMD,
        0xa8,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extend_low_i16x8_u",
        PREFIX_SIMD,
        0xa9,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extend_high_i16x8_u",
        PREFIX_SIMD,
        0xaa,
        ImmFormat::None,
    ),
    prefix("i32x4.shl", PREFIX_SIMD, 0xab, ImmFormat::None),
    prefix("i32x4.shr_s", PREFIX_SIMD, 0xac, ImmFormat::None),
    prefix("i32x4.shr_u", PREFIX_SIMD, 0xad, ImmFormat::None),
    prefix("i32x4.add", PREFIX_SIMD, 0xae, ImmFormat::None),
    prefix("i32x4.sub", PREFIX_SIMD, 0xb1, ImmFormat::None),
    prefix("i32x4.mul", PREFIX_SIMD, 0xb5, ImmFormat::None),
    prefix("i32x4.min_s", PREFIX_SIMD, 0xb6, ImmFormat::None),
    prefix("i32x4.min_u", PREFIX_SIMD, 0xb7, ImmFormat::None),
    prefix("i32x4.max_s", PREFIX_SIMD, 0xb8, ImmFormat::None),
    prefix("i32x4.max_u", PREFIX_SIMD, 0xb9, ImmFormat::None),
    prefix("i32x4.dot_i16x8_s", PREFIX_SIMD, 0xba, ImmFormat::None),
    prefix(
        "i32x4.extmul_low_i16x8_s",
        PREFIX_SIMD,
        0xbc,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extmul_high_i16x8_s",
        PREFIX_SIMD,
        0xbd,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extmul_low_i16x8_u",
        PREFIX_SIMD,
        0xbe,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.extmul_high_i16x8_u",
        PREFIX_SIMD,
        0xbf,
        ImmFormat::None,
    ),
    prefix("i64x2.abs", PREFIX_SIMD, 0xc0, ImmFormat::None),
    prefix("i64x2.neg", PREFIX_SIMD, 0xc1, ImmFormat::None),
    prefix("i64x2.all_true", PREFIX_SIMD, 0xc3, ImmFormat::None),
    prefix("i64x2.bitmask", PREFIX_SIMD, 0xc4, ImmFormat::None),
    prefix(
        "i64x2.extend_low_i32x4_s",
        PREFIX_SIMD,
        0xc7,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extend_high_i32x4_s",
        PREFIX_SIMD,
        0xc8,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extend_low_i32x4_u",
        PREFIX_SIMD,
        0xc9,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extend_high_i32x4_u",
        PREFIX_SIMD,
        0xca,
        ImmFormat::None,
    ),
    prefix("i64x2.shl", PREFIX_SIMD, 0xcb, ImmFormat::None),
    prefix("i64x2.shr_s", PREFIX_SIMD, 0xcc, ImmFormat::None),
    prefix("i64x2.shr_u", PREFIX_SIMD, 0xcd, ImmFormat::None),
    prefix("i64x2.add", PREFIX_SIMD, 0xce, ImmFormat::None),
    prefix("i64x2.sub", PREFIX_SIMD, 0xd1, ImmFormat::None),
    prefix("i64x2.mul", PREFIX_SIMD, 0xd5, ImmFormat::None),
    prefix("i64x2.eq", PREFIX_SIMD, 0xd6, ImmFormat::None),
    prefix("i64x2.ne", PREFIX_SIMD, 0xd7, ImmFormat::None),
    prefix("i64x2.lt_s", PREFIX_SIMD, 0xd8, ImmFormat::None),
    prefix("i64x2.gt_s", PREFIX_SIMD, 0xd9, ImmFormat::None),
    prefix("i64x2.le_s", PREFIX_SIMD, 0xda, ImmFormat::None),
    prefix("i64x2.ge_s", PREFIX_SIMD, 0xdb, ImmFormat::None),
    prefix(
        "i64x2.extmul_low_i32x4_s",
        PREFIX_SIMD,
        0xdc,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extmul_high_i32x4_s",
        PREFIX_SIMD,
        0xdd,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extmul_low_i32x4_u",
        PREFIX_SIMD,
        0xde,
        ImmFormat::None,
    ),
    prefix(
        "i64x2.extmul_high_i32x4_u",
        PREFIX_SIMD,
        0xdf,
        ImmFormat::None,
    ),
    prefix("f32x4.abs", PREFIX_SIMD, 0xe0, ImmFormat::None),
    prefix("f32x4.neg", PREFIX_SIMD, 0xe1, ImmFormat::None),
    prefix("f32x4.sqrt", PREFIX_SIMD, 0xe3, ImmFormat::None),
    prefix("f32x4.add", PREFIX_SIMD, 0xe4, ImmFormat::None),
    prefix("f32x4.sub", PREFIX_SIMD, 0xe5, ImmFormat::None),
    prefix("f32x4.mul", PREFIX_SIMD, 0xe6, ImmFormat::None),
    prefix("f32x4.div", PREFIX_SIMD, 0xe7, ImmFormat::None),
    prefix("f32x4.min", PREFIX_SIMD, 0xe8, ImmFormat::None),
    prefix("f32x4.max", PREFIX_SIMD, 0xe9, ImmFormat::None),
    prefix("f32x4.pmin", PREFIX_SIMD, 0xea, ImmFormat::None),
    prefix("f32x4.pmax", PREFIX_SIMD, 0xeb, ImmFormat::None),
    prefix("f64x2.abs", PREFIX_SIMD, 0xec, ImmFormat::None),
    prefix("f64x2.neg", PREFIX_SIMD, 0xed, ImmFormat::None),
    prefix("f64x2.sqrt", PREFIX_SIMD, 0xef, ImmFormat::None),
    prefix("f64x2.add", PREFIX_SIMD, 0xf0, ImmFormat::None),
    prefix("f64x2.sub", PREFIX_SIMD, 0xf1, ImmFormat::None),
    prefix("f64x2.mul", PREFIX_SIMD, 0xf2, ImmFormat::None),
    prefix("f64x2.div", PREFIX_SIMD, 0xf3, ImmFormat::None),
    prefix("f64x2.min", PREFIX_SIMD, 0xf4, ImmFormat::None),
    prefix("f64x2.max", PREFIX_SIMD, 0xf5, ImmFormat::None),
    prefix("f64x2.pmin", PREFIX_SIMD, 0xf6, ImmFormat::None),
    prefix("f64x2.pmax", PREFIX_SIMD, 0xf7, ImmFormat::None),
    prefix(
        "i32x4.trunc_sat_f32x4_s",
        PREFIX_SIMD,
        0xf8,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.trunc_sat_f32x4_u",
        PREFIX_SIMD,
        0xf9,
        ImmFormat::None,
    ),
    prefix("f32x4.convert_i32x4_s", PREFIX_SIMD, 0xfa, ImmFormat::None),
    prefix("f32x4.convert_i32x4_u", PREFIX_SIMD, 0xfb, ImmFormat::None),
    prefix(
        "i32x4.trunc_sat_f64x2_s_zero",
        PREFIX_SIMD,
        0xfc,
        ImmFormat::None,
    ),
    prefix(
        "i32x4.trunc_sat_f64x2_u_zero",
        PREFIX_SIMD,
        0xfd,
        ImmFormat::None,
    ),
    prefix(
        "f64x2.convert_low_i32x4_s",
        PREFIX_SIMD,
        0xfe,
        ImmFormat::None,
    ),
    prefix(
        "f64x2.convert_low_i32x4_u",
        PREFIX_SIMD,
        0xff,
        ImmFormat::None,
    ),
];

const ATOMIC_PREFIX_DEFS: &[PrefixDef] = &[
    prefix(
        "memory.atomic.notify",
        PREFIX_ATOMIC,
        0x00,
        ImmFormat::MemArg,
    ),
    prefix(
        "memory.atomic.wait32",
        PREFIX_ATOMIC,
        0x01,
        ImmFormat::MemArg,
    ),
    prefix(
        "memory.atomic.wait64",
        PREFIX_ATOMIC,
        0x02,
        ImmFormat::MemArg,
    ),
    prefix("atomic.fence", PREFIX_ATOMIC, 0x03, ImmFormat::ZeroByte),
    prefix("i32.atomic.load", PREFIX_ATOMIC, 0x10, ImmFormat::MemArg),
    prefix("i64.atomic.load", PREFIX_ATOMIC, 0x11, ImmFormat::MemArg),
    prefix("i32.atomic.load8_u", PREFIX_ATOMIC, 0x12, ImmFormat::MemArg),
    prefix(
        "i32.atomic.load16_u",
        PREFIX_ATOMIC,
        0x13,
        ImmFormat::MemArg,
    ),
    prefix("i64.atomic.load8_u", PREFIX_ATOMIC, 0x14, ImmFormat::MemArg),
    prefix(
        "i64.atomic.load16_u",
        PREFIX_ATOMIC,
        0x15,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.load32_u",
        PREFIX_ATOMIC,
        0x16,
        ImmFormat::MemArg,
    ),
    prefix("i32.atomic.store", PREFIX_ATOMIC, 0x17, ImmFormat::MemArg),
    prefix("i64.atomic.store", PREFIX_ATOMIC, 0x18, ImmFormat::MemArg),
    prefix("i32.atomic.store8", PREFIX_ATOMIC, 0x19, ImmFormat::MemArg),
    prefix("i32.atomic.store16", PREFIX_ATOMIC, 0x1a, ImmFormat::MemArg),
    prefix("i64.atomic.store8", PREFIX_ATOMIC, 0x1b, ImmFormat::MemArg),
    prefix("i64.atomic.store16", PREFIX_ATOMIC, 0x1c, ImmFormat::MemArg),
    prefix("i64.atomic.store32", PREFIX_ATOMIC, 0x1d, ImmFormat::MemArg),
    prefix("i32.atomic.rmw.add", PREFIX_ATOMIC, 0x1e, ImmFormat::MemArg),
    prefix("i64.atomic.rmw.add", PREFIX_ATOMIC, 0x1f, ImmFormat::MemArg),
    prefix(
        "i32.atomic.rmw8.add_u",
        PREFIX_ATOMIC,
        0x20,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.add_u",
        PREFIX_ATOMIC,
        0x21,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.add_u",
        PREFIX_ATOMIC,
        0x22,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.add_u",
        PREFIX_ATOMIC,
        0x23,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.add_u",
        PREFIX_ATOMIC,
        0x24,
        ImmFormat::MemArg,
    ),
    prefix("i32.atomic.rmw.sub", PREFIX_ATOMIC, 0x25, ImmFormat::MemArg),
    prefix("i64.atomic.rmw.sub", PREFIX_ATOMIC, 0x26, ImmFormat::MemArg),
    prefix(
        "i32.atomic.rmw8.sub_u",
        PREFIX_ATOMIC,
        0x27,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.sub_u",
        PREFIX_ATOMIC,
        0x28,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.sub_u",
        PREFIX_ATOMIC,
        0x29,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.sub_u",
        PREFIX_ATOMIC,
        0x2a,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.sub_u",
        PREFIX_ATOMIC,
        0x2b,
        ImmFormat::MemArg,
    ),
    prefix("i32.atomic.rmw.and", PREFIX_ATOMIC, 0x2c, ImmFormat::MemArg),
    prefix("i64.atomic.rmw.and", PREFIX_ATOMIC, 0x2d, ImmFormat::MemArg),
    prefix(
        "i32.atomic.rmw8.and_u",
        PREFIX_ATOMIC,
        0x2e,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.and_u",
        PREFIX_ATOMIC,
        0x2f,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.and_u",
        PREFIX_ATOMIC,
        0x30,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.and_u",
        PREFIX_ATOMIC,
        0x31,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.and_u",
        PREFIX_ATOMIC,
        0x32,
        ImmFormat::MemArg,
    ),
    prefix("i32.atomic.rmw.or", PREFIX_ATOMIC, 0x33, ImmFormat::MemArg),
    prefix("i64.atomic.rmw.or", PREFIX_ATOMIC, 0x34, ImmFormat::MemArg),
    prefix(
        "i32.atomic.rmw8.or_u",
        PREFIX_ATOMIC,
        0x35,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.or_u",
        PREFIX_ATOMIC,
        0x36,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.or_u",
        PREFIX_ATOMIC,
        0x37,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.or_u",
        PREFIX_ATOMIC,
        0x38,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.or_u",
        PREFIX_ATOMIC,
        0x39,
        ImmFormat::MemArg,
    ),
    prefix("i32.atomic.rmw.xor", PREFIX_ATOMIC, 0x3a, ImmFormat::MemArg),
    prefix("i64.atomic.rmw.xor", PREFIX_ATOMIC, 0x3b, ImmFormat::MemArg),
    prefix(
        "i32.atomic.rmw8.xor_u",
        PREFIX_ATOMIC,
        0x3c,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.xor_u",
        PREFIX_ATOMIC,
        0x3d,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.xor_u",
        PREFIX_ATOMIC,
        0x3e,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.xor_u",
        PREFIX_ATOMIC,
        0x3f,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.xor_u",
        PREFIX_ATOMIC,
        0x40,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw.xchg",
        PREFIX_ATOMIC,
        0x41,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw.xchg",
        PREFIX_ATOMIC,
        0x42,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw8.xchg_u",
        PREFIX_ATOMIC,
        0x43,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.xchg_u",
        PREFIX_ATOMIC,
        0x44,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.xchg_u",
        PREFIX_ATOMIC,
        0x45,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.xchg_u",
        PREFIX_ATOMIC,
        0x46,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.xchg_u",
        PREFIX_ATOMIC,
        0x47,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw.cmpxchg",
        PREFIX_ATOMIC,
        0x48,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw.cmpxchg",
        PREFIX_ATOMIC,
        0x49,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw8.cmpxchg_u",
        PREFIX_ATOMIC,
        0x4a,
        ImmFormat::MemArg,
    ),
    prefix(
        "i32.atomic.rmw16.cmpxchg_u",
        PREFIX_ATOMIC,
        0x4b,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw8.cmpxchg_u",
        PREFIX_ATOMIC,
        0x4c,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw16.cmpxchg_u",
        PREFIX_ATOMIC,
        0x4d,
        ImmFormat::MemArg,
    ),
    prefix(
        "i64.atomic.rmw32.cmpxchg_u",
        PREFIX_ATOMIC,
        0x4e,
        ImmFormat::MemArg,
    ),
];

const fn prefix(mnemonic: &'static str, prefix_value: u8, code: u32, imm: ImmFormat) -> PrefixDef {
    PrefixDef {
        mnemonic,
        prefix: prefix_value,
        code,
        imm,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if matches!(mnemonic, "insn" | ".byte" | ".inst") {
        return raw_bytes(module, operands);
    }
    if let Some(def) = primary_def_by_mnemonic(mnemonic, operands) {
        validate_immediates(module, def.mnemonic, def.imm, operands)?;
        let mut writer = writer();
        writer.write_u8(def.opcode);
        encode_immediates(module, def.imm, operands, &mut writer)?;
        return Ok(writer.finish()?);
    }
    if let Some(def) = prefix_def_by_mnemonic(mnemonic) {
        validate_immediates(module, def.mnemonic, def.imm, operands)?;
        let mut writer = writer();
        writer.write_u8(def.prefix);
        writer.write_uleb128(u64::from(def.code));
        encode_immediates(module, def.imm, operands, &mut writer)?;
        return Ok(writer.finish()?);
    }
    Err(Error::Unsupported("wasm instruction encoding"))
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut reader = ByteReader::new(bytes, Endianness::Little);
    let opcode = reader.read_u8()?;
    let decoded = match opcode {
        PREFIX_MISC | PREFIX_SIMD | PREFIX_ATOMIC => {
            decode_prefixed(module, bytes, &mut reader, opcode)?
        }
        _ => {
            let Some(def) = primary_def_by_opcode(opcode) else {
                return decoded_raw_prefix(module, bytes, 1);
            };
            let decoded =
                decode_with_immediates(module, bytes, &mut reader, def.mnemonic, def.imm)?;
            validate_decoded(module, bytes, def.mnemonic, def.imm, decoded)?
        }
    };
    Ok(Some(decoded))
}

fn decode_prefixed(
    module: &mut AsmModule,
    bytes: &[u8],
    reader: &mut ByteReader<'_>,
    prefix_value: u8,
) -> Result<(Instruction, usize)> {
    let code = reader.read_uleb128()?;
    let Ok(code32) = u32::try_from(code) else {
        return decoded_raw(module, bytes, reader.position());
    };
    let Some(def) = prefix_def_by_opcode(prefix_value, code32) else {
        return decoded_raw(module, bytes, reader.position());
    };
    let decoded = decode_with_immediates(module, bytes, reader, def.mnemonic, def.imm)?;
    validate_decoded(module, bytes, def.mnemonic, def.imm, decoded)
}

fn validate_decoded(
    module: &mut AsmModule,
    bytes: &[u8],
    mnemonic: &'static str,
    format: ImmFormat,
    decoded: (Instruction, usize),
) -> Result<(Instruction, usize)> {
    if validate_immediates(module, mnemonic, format, &decoded.0.operands).is_ok() {
        Ok(decoded)
    } else {
        decoded_raw(module, bytes, decoded.1)
    }
}

fn decode_with_immediates(
    module: &mut AsmModule,
    bytes: &[u8],
    reader: &mut ByteReader<'_>,
    mnemonic: &'static str,
    imm: ImmFormat,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    decode_immediates(module, imm, reader, &mut instruction)?;
    let consumed = reader.position();
    let raw = bytes
        .get(..consumed)
        .ok_or(Error::Malformed("wasm instruction bytes"))?;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok((instruction, consumed))
}

fn validate_immediates(
    module: &AsmModule,
    mnemonic: &str,
    format: ImmFormat,
    operands: &[Operand],
) -> Result<()> {
    match format {
        ImmFormat::None | ImmFormat::I64 | ImmFormat::F32 | ImmFormat::F64 | ImmFormat::V128 => {}
        ImmFormat::BlockType => {
            if let Some(operand) = operands.first() {
                let value = immediate_value(module, operand, "wasm block type")?;
                if !valid_block_type(value) {
                    return Err(Error::ValueOutOfRange("wasm block type"));
                }
            }
        }
        ImmFormat::HeapType => {
            if let Some(operand) = operands.first() {
                let value = immediate_value(module, operand, "wasm heap type")?;
                if !valid_heap_type(value) {
                    return Err(Error::ValueOutOfRange("wasm heap type"));
                }
            }
        }
        ImmFormat::Label | ImmFormat::Index => validate_u32_operands(module, operands)?,
        ImmFormat::BrTable | ImmFormat::CallIndirect | ImmFormat::TwoIndexes => {
            validate_u32_operands(module, operands)?;
        }
        ImmFormat::MemArg => validate_memarg(module, mnemonic, operands)?,
        ImmFormat::ZeroByte => match operands {
            [] => {}
            [zero] if immediate_u64(module, zero, "wasm reserved zero byte")? == 0 => {}
            _ => return Err(Error::ValueOutOfRange("wasm reserved zero byte")),
        },
        ImmFormat::IndexZeroByte => match operands {
            [index] => validate_u32_operands(module, core::slice::from_ref(index))?,
            [index, zero] if immediate_u64(module, zero, "wasm reserved zero byte")? == 0 => {
                validate_u32_operands(module, core::slice::from_ref(index))?;
            }
            _ => return Err(Error::Malformed("wasm index and reserved zero byte")),
        },
        ImmFormat::TwoZeroBytes => match operands {
            [] => {}
            [first, second]
                if immediate_u64(module, first, "wasm reserved zero byte")? == 0
                    && immediate_u64(module, second, "wasm reserved zero byte")? == 0 => {}
            _ => return Err(Error::ValueOutOfRange("wasm reserved zero bytes")),
        },
        ImmFormat::I32 => {
            if let Some(operand) = operands.first() {
                let value = immediate_value(module, operand, "wasm i32 immediate")?;
                i32::try_from(value).map_err(|_| Error::ValueOutOfRange("wasm i32 immediate"))?;
            }
        }
        ImmFormat::SelectTypes => {
            expect_operands(operands, 1, "wasm typed select result")?;
            let value = immediate_u64(
                module,
                operand(operands, 0)?,
                "wasm typed select value type",
            )?;
            if !matches!(value, 0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f) {
                return Err(Error::ValueOutOfRange("wasm typed select value type"));
            }
        }
        ImmFormat::Shuffle => {
            for operand in operands {
                if immediate_u64(module, operand, "wasm shuffle lane")? >= 32 {
                    return Err(Error::ValueOutOfRange("wasm shuffle lane"));
                }
            }
        }
        ImmFormat::Lane => validate_lane(module, mnemonic, operands)?,
        ImmFormat::MemLane => {
            let (memargs, lane) = operands.split_at(operands.len().saturating_sub(1));
            validate_memarg(module, mnemonic, memargs)?;
            validate_lane(module, mnemonic, lane)?;
        }
    }

    Ok(())
}

fn valid_block_type(value: i128) -> bool {
    matches!(value, -0x40 | -0x11 | -0x10 | -5..=-1) || u32::try_from(value).is_ok()
}

fn valid_heap_type(value: i128) -> bool {
    matches!(value, -0x11 | -0x10 | -0x0e | -0x0d) || u32::try_from(value).is_ok()
}

fn validate_u32_operands(module: &AsmModule, operands: &[Operand]) -> Result<()> {
    for operand in operands {
        let value = immediate_u64(module, operand, "wasm u32 index")?;
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("wasm u32 index"))?;
    }
    Ok(())
}

fn validate_lane(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<()> {
    let lane = single_u64(module, operands, None, "wasm lane")?;
    let lanes = lane_count(mnemonic).ok_or(Error::Malformed("wasm lane instruction"))?;
    if lane < lanes {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange("wasm lane"))
    }
}

fn lane_count(mnemonic: &str) -> Option<u64> {
    if mnemonic.starts_with("i8x16.")
        || mnemonic.contains("load8_lane")
        || mnemonic.contains("store8_lane")
    {
        Some(16)
    } else if mnemonic.starts_with("i16x8.")
        || mnemonic.contains("load16_lane")
        || mnemonic.contains("store16_lane")
    {
        Some(8)
    } else if mnemonic.starts_with("i32x4.")
        || mnemonic.starts_with("f32x4.")
        || mnemonic.contains("load32_lane")
        || mnemonic.contains("store32_lane")
    {
        Some(4)
    } else if mnemonic.starts_with("i64x2.")
        || mnemonic.starts_with("f64x2.")
        || mnemonic.contains("load64_lane")
        || mnemonic.contains("store64_lane")
    {
        Some(2)
    } else {
        None
    }
}

fn validate_memarg(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<()> {
    let (align, offset) = memarg_operands(module, operands)?;
    u32::try_from(align).map_err(|_| Error::ValueOutOfRange("wasm memory alignment"))?;
    let natural = natural_alignment(mnemonic).ok_or(Error::Malformed("wasm memory instruction"))?;
    let valid_align = if mnemonic.contains("atomic") {
        align == natural
    } else {
        align <= natural
    };
    if !valid_align {
        return Err(Error::ValueOutOfRange("wasm memory alignment"));
    }
    let memory64 = module
        .target()
        .spec
        .is_some_and(|spec| spec.ptr_width.bytes() == 8);
    if !memory64 {
        u32::try_from(offset).map_err(|_| Error::ValueOutOfRange("wasm32 memory offset"))?;
    }
    Ok(())
}

fn natural_alignment(mnemonic: &str) -> Option<u64> {
    if mnemonic == "memory.atomic.notify" || mnemonic == "memory.atomic.wait32" {
        return Some(2);
    }
    if mnemonic == "memory.atomic.wait64" {
        return Some(3);
    }
    if mnemonic.contains("atomic") {
        if mnemonic.contains("load8") || mnemonic.contains("store8") || mnemonic.contains("rmw8.") {
            return Some(0);
        }
        if mnemonic.contains("load16")
            || mnemonic.contains("store16")
            || mnemonic.contains("rmw16.")
        {
            return Some(1);
        }
        if mnemonic.contains("load32")
            || mnemonic.contains("store32")
            || mnemonic.contains("rmw32.")
            || mnemonic.starts_with("i32.")
        {
            return Some(2);
        }
        if mnemonic.starts_with("i64.") {
            return Some(3);
        }
    }
    match mnemonic {
        "i32.load" | "f32.load" | "i32.store" | "f32.store" | "i64.load32_s" | "i64.load32_u"
        | "i64.store32" | "v128.load32_zero" | "v128.load32_splat" | "v128.load32_lane"
        | "v128.store32_lane" => Some(2),
        "i64.load" | "f64.load" | "i64.store" | "f64.store" | "v128.load8x8_s"
        | "v128.load8x8_u" | "v128.load16x4_s" | "v128.load16x4_u" | "v128.load32x2_s"
        | "v128.load32x2_u" | "v128.load64_splat" | "v128.load64_zero" | "v128.load64_lane"
        | "v128.store64_lane" => Some(3),
        "i32.load8_s" | "i32.load8_u" | "i64.load8_s" | "i64.load8_u" | "i32.store8"
        | "i64.store8" | "v128.load8_splat" | "v128.load8_lane" | "v128.store8_lane" => Some(0),
        "i32.load16_s" | "i32.load16_u" | "i64.load16_s" | "i64.load16_u" | "i32.store16"
        | "i64.store16" | "v128.load16_splat" | "v128.load16_lane" | "v128.store16_lane" => Some(1),
        "v128.load" | "v128.store" => Some(4),
        _ => None,
    }
}

fn encode_immediates(
    module: &AsmModule,
    format: ImmFormat,
    operands: &[Operand],
    writer: &mut ByteWriter,
) -> Result<()> {
    match format {
        ImmFormat::None => expect_operands(operands, 0, "wasm operands"),
        ImmFormat::BlockType | ImmFormat::HeapType => {
            let default = default_blocktype(format);
            let value = single_i64(module, operands, default, "wasm block type")?;
            writer.write_sleb128(value);
            Ok(())
        }
        ImmFormat::Label | ImmFormat::Index => {
            writer.write_uleb128(single_u64(module, operands, None, "wasm index")?);
            Ok(())
        }
        ImmFormat::BrTable => encode_br_table(module, operands, writer),
        ImmFormat::CallIndirect => encode_call_indirect(module, operands, writer),
        ImmFormat::TwoIndexes => {
            expect_operands(operands, 2, "wasm two-index immediate")?;
            writer.write_uleb128(immediate_u64(module, operand(operands, 0)?, "wasm index")?);
            writer.write_uleb128(immediate_u64(module, operand(operands, 1)?, "wasm index")?);
            Ok(())
        }
        ImmFormat::MemArg => {
            let (align, offset) = memarg_operands(module, operands)?;
            writer.write_uleb128(align);
            writer.write_uleb128(offset);
            Ok(())
        }
        ImmFormat::ZeroByte => {
            writer.write_u8(0);
            Ok(())
        }
        ImmFormat::IndexZeroByte => {
            writer.write_uleb128(immediate_u64(module, operand(operands, 0)?, "wasm index")?);
            writer.write_u8(0);
            Ok(())
        }
        ImmFormat::TwoZeroBytes => {
            writer.write_u8(0);
            writer.write_u8(0);
            Ok(())
        }
        ImmFormat::I32 => {
            let value = single_i64(module, operands, None, "wasm i32 immediate")?;
            if !i32_range(value) {
                return Err(Error::ValueOutOfRange("wasm i32 immediate"));
            }
            writer.write_sleb128(value);
            Ok(())
        }
        ImmFormat::I64 => {
            writer.write_sleb128(single_i64(module, operands, None, "wasm i64 immediate")?);
            Ok(())
        }
        ImmFormat::F32 => {
            let bits = single_u64(module, operands, None, "wasm f32 bits")?;
            let bits = u32::try_from(bits).map_err(|_| Error::ValueOutOfRange("wasm f32 bits"))?;
            writer.write_bytes(&bits.to_le_bytes());
            Ok(())
        }
        ImmFormat::F64 => {
            let bits = single_u64(module, operands, None, "wasm f64 bits")?;
            writer.write_bytes(&bits.to_le_bytes());
            Ok(())
        }
        ImmFormat::SelectTypes => encode_select_types(module, operands, writer),
        ImmFormat::V128 | ImmFormat::Shuffle => {
            encode_byte_immediates(module, operands, 16, writer)
        }
        ImmFormat::Lane => {
            let lane = single_u64(module, operands, None, "wasm lane")?;
            let lane = u8::try_from(lane).map_err(|_| Error::ValueOutOfRange("wasm lane"))?;
            writer.write_u8(lane);
            Ok(())
        }
        ImmFormat::MemLane => {
            let (memargs, lane) = operands.split_at(operands.len().saturating_sub(1));
            let (align, offset) = memarg_operands(module, memargs)?;
            writer.write_uleb128(align);
            writer.write_uleb128(offset);
            let lane = immediate_u64(module, operand(lane, 0)?, "wasm lane")?;
            let lane = u8::try_from(lane).map_err(|_| Error::ValueOutOfRange("wasm lane"))?;
            writer.write_u8(lane);
            Ok(())
        }
    }
}

fn decode_immediates(
    module: &mut AsmModule,
    format: ImmFormat,
    reader: &mut ByteReader<'_>,
    instruction: &mut Instruction,
) -> Result<()> {
    match format {
        ImmFormat::None => {}
        ImmFormat::BlockType | ImmFormat::HeapType | ImmFormat::I32 | ImmFormat::I64 => {
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(
                    reader.read_sleb128()?,
                ))));
        }
        ImmFormat::Label | ImmFormat::Index => {
            push_u64_immediate(instruction, reader.read_uleb128()?);
        }
        ImmFormat::ZeroByte => {
            let reserved = reader.read_u8()?;
            if reserved != 0 {
                push_u64_immediate(instruction, u64::from(reserved));
            }
        }
        ImmFormat::IndexZeroByte => {
            push_u64_immediate(instruction, reader.read_uleb128()?);
            let reserved = reader.read_u8()?;
            if reserved != 0 {
                push_u64_immediate(instruction, u64::from(reserved));
            }
        }
        ImmFormat::TwoZeroBytes => {
            let first = reader.read_u8()?;
            let second = reader.read_u8()?;
            if first != 0 || second != 0 {
                push_u64_immediate(instruction, u64::from(first));
                push_u64_immediate(instruction, u64::from(second));
            }
        }
        ImmFormat::BrTable => decode_br_table(reader, instruction)?,
        ImmFormat::CallIndirect | ImmFormat::TwoIndexes => {
            push_u64_immediate(instruction, reader.read_uleb128()?);
            push_u64_immediate(instruction, reader.read_uleb128()?);
        }
        ImmFormat::MemArg => decode_memarg(module, reader, instruction)?,
        ImmFormat::F32 => {
            let raw = reader.read_bytes(4)?;
            let bits = u32::from_le_bytes(
                raw.try_into()
                    .ok()
                    .ok_or(Error::Malformed("wasm f32 immediate"))?,
            );
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(bits))));
        }
        ImmFormat::F64 => {
            let raw = reader.read_bytes(8)?;
            let bits = u64::from_le_bytes(
                raw.try_into()
                    .ok()
                    .ok_or(Error::Malformed("wasm f64 immediate"))?,
            );
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(bits))));
        }
        ImmFormat::SelectTypes => {
            let count = reader.read_uleb128()?;
            for _ in 0..count {
                push_u64_immediate(instruction, u64::from(reader.read_u8()?));
            }
        }
        ImmFormat::V128 | ImmFormat::Shuffle => {
            for byte in reader.read_bytes(16)? {
                push_u64_immediate(instruction, u64::from(*byte));
            }
        }
        ImmFormat::Lane => {
            instruction
                .operands
                .push(Operand::VectorLane(reader.read_u8()?));
        }
        ImmFormat::MemLane => {
            decode_memarg(module, reader, instruction)?;
            instruction
                .operands
                .push(Operand::VectorLane(reader.read_u8()?));
        }
    }
    Ok(())
}

fn encode_br_table(
    module: &AsmModule,
    operands: &[Operand],
    writer: &mut ByteWriter,
) -> Result<()> {
    if operands.is_empty() {
        return Err(Error::Malformed("wasm br_table operands"));
    }
    let target_count = operands
        .len()
        .checked_sub(1)
        .ok_or(Error::Malformed("wasm br_table operands"))?;
    writer.write_uleb128(
        u64::try_from(target_count)
            .ok()
            .ok_or(Error::ValueOutOfRange("wasm br_table count"))?,
    );
    for operand in operands {
        writer.write_uleb128(immediate_u64(module, operand, "wasm br_table target")?);
    }
    Ok(())
}

fn decode_br_table(reader: &mut ByteReader<'_>, instruction: &mut Instruction) -> Result<()> {
    let count = reader.read_uleb128()?;
    for _ in 0..count {
        push_u64_immediate(instruction, reader.read_uleb128()?);
    }
    push_u64_immediate(instruction, reader.read_uleb128()?);
    Ok(())
}

fn encode_call_indirect(
    module: &AsmModule,
    operands: &[Operand],
    writer: &mut ByteWriter,
) -> Result<()> {
    match operands {
        [type_index] => {
            writer.write_uleb128(immediate_u64(module, type_index, "wasm type index")?);
            writer.write_uleb128(0);
            Ok(())
        }
        [type_index, table_index] => {
            writer.write_uleb128(immediate_u64(module, type_index, "wasm type index")?);
            writer.write_uleb128(immediate_u64(module, table_index, "wasm table index")?);
            Ok(())
        }
        _ => Err(Error::Malformed("wasm call_indirect operands")),
    }
}

fn encode_select_types(
    module: &AsmModule,
    operands: &[Operand],
    writer: &mut ByteWriter,
) -> Result<()> {
    writer.write_uleb128(
        u64::try_from(operands.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("wasm select types"))?,
    );
    for operand in operands {
        let value = immediate_u64(module, operand, "wasm value type")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("wasm value type"))?;
        writer.write_u8(byte);
    }
    Ok(())
}

fn encode_byte_immediates(
    module: &AsmModule,
    operands: &[Operand],
    count: usize,
    writer: &mut ByteWriter,
) -> Result<()> {
    expect_operands(operands, count, "wasm byte immediates")?;
    for operand in operands {
        let byte = immediate_u64(module, operand, "wasm byte immediate")?;
        let byte = u8::try_from(byte).map_err(|_| Error::ValueOutOfRange("wasm byte immediate"))?;
        writer.write_u8(byte);
    }
    Ok(())
}

fn memarg_operands(module: &AsmModule, operands: &[Operand]) -> Result<(u64, u64)> {
    match operands {
        [] => Ok((0, 0)),
        [Operand::Memory(memory)] => memory_arg_from_memory(module, memory),
        [first, second] => Ok((
            immediate_u64(module, first, "wasm memory alignment")?,
            immediate_u64(module, second, "wasm memory offset")?,
        )),
        [Operand::TargetSpecific { kind, fields }] if module.resolve(*kind)? == "memarg" => {
            memarg_operands(module, fields)
        }
        _ => Err(Error::Malformed("wasm memarg operands")),
    }
}

fn memory_arg_from_memory(module: &AsmModule, memory: &MemoryOperand) -> Result<(u64, u64)> {
    if memory.base.is_some() || memory.index.is_some() {
        return Err(Error::Unsupported("wasm register-based memory operand"));
    }
    let align = u64::from(memory.scale);
    let offset = match &memory.displacement {
        Some(expr) => {
            let value = expr_value(module, expr, "wasm memory offset")?;
            u64::try_from(value).map_err(|_| Error::ValueOutOfRange("wasm memory offset"))?
        }
        None => 0,
    };
    Ok((align, offset))
}

fn decode_memarg(
    module: &mut AsmModule,
    reader: &mut ByteReader<'_>,
    instruction: &mut Instruction,
) -> Result<()> {
    let align = reader.read_uleb128()?;
    let offset = reader.read_uleb128()?;
    let kind = module.intern("memarg")?;
    instruction.operands.push(Operand::TargetSpecific {
        kind,
        fields: alloc::vec![
            Operand::Immediate(Expr::Integer(i128::from(align))),
            Operand::Immediate(Expr::Integer(i128::from(offset))),
        ],
    });
    Ok(())
}

fn raw_bytes(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("wasm raw bytes"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let byte = immediate_u64(module, operand, "wasm raw byte")?;
        bytes.push(u8::try_from(byte).map_err(|_| Error::ValueOutOfRange("wasm raw byte"))?);
    }
    Ok(bytes)
}

fn decoded_raw_prefix(
    module: &mut AsmModule,
    bytes: &[u8],
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    decoded_raw(module, bytes, len).map(Some)
}

fn decoded_raw(module: &mut AsmModule, bytes: &[u8], len: usize) -> Result<(Instruction, usize)> {
    let raw = bytes
        .get(..len)
        .ok_or(Error::Malformed("wasm raw instruction"))?;
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    for byte in raw {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(*byte))));
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok((instruction, raw.len()))
}

fn push_u64_immediate(instruction: &mut Instruction, value: u64) {
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(value))));
}

fn primary_def_by_mnemonic(mnemonic: &str, operands: &[Operand]) -> Option<PrimaryDef> {
    PRIMARY_DEFS
        .iter()
        .chain(NUMERIC_DEFS)
        .copied()
        .find(|def| def.mnemonic == mnemonic && select_form_matches(*def, operands))
}

fn primary_def_by_opcode(opcode: u8) -> Option<PrimaryDef> {
    PRIMARY_DEFS
        .iter()
        .chain(NUMERIC_DEFS)
        .copied()
        .find(|def| def.opcode == opcode)
}

fn prefix_def_by_mnemonic(mnemonic: &str) -> Option<PrefixDef> {
    MISC_PREFIX_DEFS
        .iter()
        .chain(SIMD_PREFIX_DEFS)
        .chain(ATOMIC_PREFIX_DEFS)
        .copied()
        .find(|def| def.mnemonic == mnemonic)
}

fn prefix_def_by_opcode(prefix_value: u8, code: u32) -> Option<PrefixDef> {
    MISC_PREFIX_DEFS
        .iter()
        .chain(SIMD_PREFIX_DEFS)
        .chain(ATOMIC_PREFIX_DEFS)
        .copied()
        .find(|def| def.prefix == prefix_value && def.code == code)
}

fn select_form_matches(def: PrimaryDef, operands: &[Operand]) -> bool {
    if def.mnemonic != "select" {
        return true;
    }
    matches!(def.imm, ImmFormat::SelectTypes) != operands.is_empty()
}

fn single_u64(
    module: &AsmModule,
    operands: &[Operand],
    default: Option<u64>,
    what: &'static str,
) -> Result<u64> {
    match operands {
        [] => default.ok_or(Error::Malformed(what)),
        [operand] => immediate_u64(module, operand, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn single_i64(
    module: &AsmModule,
    operands: &[Operand],
    default: Option<i64>,
    what: &'static str,
) -> Result<i64> {
    match operands {
        [] => default.ok_or(Error::Malformed(what)),
        [operand] => {
            let value = immediate_value(module, operand, what)?;
            i64::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn default_blocktype(format: ImmFormat) -> Option<i64> {
    match format {
        ImmFormat::BlockType => Some(-0x40),
        _ => None,
    }
}

fn immediate_u64(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u64> {
    let value = immediate_value(module, operand, what)?;
    u64::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn immediate_value(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        Operand::VectorLane(lane) => Ok(i128::from(*lane)),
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
        .ok_or(Error::Malformed("wasm instruction operand"))
}

fn i32_range(value: i64) -> bool {
    (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&value)
}

fn writer() -> ByteWriter {
    ByteWriter::new(Endianness::Little)
}

#[cfg(test)]
mod tests {
    use super::{INSTRUCTION_FORMS, METADATA, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSection, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand,
        Register, TargetBackend,
    };
    use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

    const SIMD_RESERVED: &[u32] = &[
        0x9a, 0xa2, 0xa5, 0xa6, 0xaf, 0xb0, 0xb2, 0xb3, 0xb4, 0xbb, 0xc2, 0xc5, 0xc6, 0xcf, 0xd0,
        0xd2, 0xd3, 0xd4, 0xe2, 0xee,
    ];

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

    #[test]
    fn metadata_reports_raw_lossless_wasm_support() {
        let backend = core::hint::black_box(backend());
        assert!(INSTRUCTION_FORMS > super::INSTRUCTIONS.len());
        assert_eq!(backend.family(), METADATA.family);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
    }

    #[test]
    fn encodes_common_wasm32_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::wasm32());
        assert_eq!(encode(&mut module, "nop", vec![]), [0x01]);
        assert_eq!(
            encode(
                &mut module,
                "i32.const",
                vec![Operand::Immediate(Expr::Integer(42))]
            ),
            [0x41, 0x2a]
        );
        assert_eq!(
            encode(
                &mut module,
                "local.get",
                vec![Operand::Immediate(Expr::Integer(3))]
            ),
            [0x20, 0x03]
        );
        assert_eq!(encode(&mut module, "i32.add", vec![]), [0x6a]);
        assert_eq!(
            encode(
                &mut module,
                "i32.load",
                vec![
                    Operand::Immediate(Expr::Integer(2)),
                    Operand::Immediate(Expr::Integer(16)),
                ],
            ),
            [0x28, 0x02, 0x10]
        );
        assert_eq!(
            encode(
                &mut module,
                "memory.copy",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            [0xfc, 0x0a, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "i8x16.shuffle", shuffle_operands()),
            [
                0xfd, 0x0d, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                0x0c, 0x0d, 0x0e, 0x0f,
            ]
        );
    }

    #[test]
    fn decodes_known_and_raw_bytes() {
        let mut module = AsmModule::from_target_spec(TargetSpec::wasm64());
        for (bytes, mnemonic) in [
            (&[0x01][..], "nop"),
            (&[0x41, 0x2a][..], "i32.const"),
            (&[0x28, 0x02, 0x10][..], "i32.load"),
            (&[0xfc, 0x0a, 0x00, 0x00][..], "memory.copy"),
            (&[0xff][..], "insn"),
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
    fn table_forms_decode_and_structured_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::wasm32());

        for def in super::PRIMARY_DEFS.iter().chain(super::NUMERIC_DEFS) {
            for high in [false, true] {
                let bytes = encode(
                    &mut module,
                    def.mnemonic,
                    operands_for(def.mnemonic, def.imm, high),
                );
                structured_round_trip(&mut module, &bytes);
            }
        }
        for def in super::MISC_PREFIX_DEFS
            .iter()
            .chain(super::SIMD_PREFIX_DEFS)
            .chain(super::ATOMIC_PREFIX_DEFS)
        {
            for high in [false, true] {
                let bytes = encode(
                    &mut module,
                    def.mnemonic,
                    operands_for(def.mnemonic, def.imm, high),
                );
                structured_round_trip(&mut module, &bytes);
            }
        }
    }

    #[test]
    fn declared_opcode_inventories_are_exact_and_unique() {
        assert_eq!(super::PRIMARY_DEFS.len(), 62);
        assert_eq!(super::NUMERIC_DEFS.len(), 128);
        assert_eq!(super::MISC_PREFIX_DEFS.len(), 18);
        assert_eq!(super::SIMD_PREFIX_DEFS.len(), 236);
        assert_eq!(super::ATOMIC_PREFIX_DEFS.len(), 67);
        assert_eq!(INSTRUCTION_FORMS, 514);

        for table in [
            super::MISC_PREFIX_DEFS,
            super::SIMD_PREFIX_DEFS,
            super::ATOMIC_PREFIX_DEFS,
        ] {
            for (index, def) in table.iter().enumerate() {
                for other in table.iter().skip(index + 1) {
                    assert_ne!(def.mnemonic, other.mnemonic);
                    assert_ne!((def.prefix, def.code), (other.prefix, other.code));
                }
            }
        }

        for code in 0_u32..18 {
            assert!(super::prefix_def_by_opcode(super::PREFIX_MISC, code).is_some());
        }
        for code in 0_u32..=0x4e {
            let assigned = code <= 3 || code >= 0x10;
            assert_eq!(
                super::prefix_def_by_opcode(super::PREFIX_ATOMIC, code).is_some(),
                assigned,
                "atomic code {code:#x}"
            );
        }
        for code in 0_u32..=0xff {
            assert_eq!(
                super::prefix_def_by_opcode(super::PREFIX_SIMD, code).is_some(),
                !SIMD_RESERVED.contains(&code),
                "SIMD code {code:#x}"
            );
        }
    }

    #[test]
    fn wasm_immediate_validation_covers_declared_feature_boundaries() {
        let mut wasm32 = AsmModule::from_target_spec(TargetSpec::wasm32());
        assert!(
            super::encode_instruction(&wasm32, "local.get", &[imm(i128::from(u32::MAX) + 1)])
                .is_err()
        );
        assert!(super::encode_instruction(&wasm32, "block", &[imm(1_i128 << 32)]).is_err());
        assert!(
            super::encode_instruction(&wasm32, "ref.null", &[imm(-(1_i128 << 32) - 1)]).is_err()
        );
        assert!(super::encode_instruction(&wasm32, "block", &[imm(-6)]).is_err());
        assert!(super::encode_instruction(&wasm32, "ref.null", &[imm(-15)]).is_err());
        assert!(super::encode_instruction(&wasm32, "select", &[imm(0x7f), imm(0x7e)]).is_err());
        assert_eq!(
            must!(super::encode_instruction(&wasm32, "memory.size", &[imm(0)])),
            [0x3f, 0x00]
        );
        assert!(super::encode_instruction(&wasm32, "memory.size", &[imm(1)]).is_err());
        assert!(super::encode_instruction(&wasm32, "memory.init", &[imm(1), imm(1)]).is_err());
        assert!(super::encode_instruction(&wasm32, "memory.copy", &[imm(0), imm(1)]).is_err());
        assert!(super::encode_instruction(&wasm32, "memory.copy", &[imm(1), imm(0)]).is_err());
        assert!(super::encode_instruction(&wasm32, "atomic.fence", &[imm(1)]).is_err());

        assert!(super::encode_instruction(&wasm32, "i32.load", &[imm(3), imm(0)]).is_err());
        assert!(super::encode_instruction(&wasm32, "i32.atomic.load", &[imm(1), imm(0)]).is_err());
        assert_eq!(
            must!(super::encode_instruction(
                &wasm32,
                "i32.atomic.load",
                &[imm(2), imm(0)]
            )),
            [0xfe, 0x10, 0x02, 0x00]
        );
        assert!(
            super::encode_instruction(
                &wasm32,
                "i32.load",
                &[imm(2), imm(i128::from(u32::MAX) + 1)]
            )
            .is_err()
        );
        let wasm64 = AsmModule::from_target_spec(TargetSpec::wasm64());
        assert!(
            super::encode_instruction(
                &wasm64,
                "i32.load",
                &[imm(2), imm(i128::from(u32::MAX) + 1)]
            )
            .is_ok()
        );

        for (mnemonic, valid, invalid) in [
            ("i8x16.extract_lane_s", 15, 16),
            ("i16x8.extract_lane_s", 7, 8),
            ("i32x4.extract_lane", 3, 4),
            ("f64x2.extract_lane", 1, 2),
        ] {
            assert!(super::encode_instruction(&wasm32, mnemonic, &[imm(valid)]).is_ok());
            assert!(super::encode_instruction(&wasm32, mnemonic, &[imm(invalid)]).is_err());
        }
        assert!(
            super::encode_instruction(&wasm32, "v128.load8_lane", &[imm(0), imm(0), imm(15)])
                .is_ok()
        );
        assert!(
            super::encode_instruction(&wasm32, "v128.load8_lane", &[imm(0), imm(0), imm(16)])
                .is_err()
        );

        let mut shuffle = shuffle_operands();
        let last = some!(shuffle.last_mut());
        *last = imm(31);
        assert!(super::encode_instruction(&wasm32, "i8x16.shuffle", &shuffle).is_ok());
        let last = some!(shuffle.last_mut());
        *last = imm(32);
        assert!(super::encode_instruction(&wasm32, "i8x16.shuffle", &shuffle).is_err());

        for bytes in [
            &[0x3f, 0x01][..],
            &[0x3f, 0x80][..],
            &[0xd3][..],
            &[0xfd, 0x15, 0x10][..],
            &[0xfd, 0x9a, 0x01][..],
            &[0xfe, 0x10, 0x00, 0x00][..],
        ] {
            let (decoded, consumed) =
                some!(must!(backend().decode_instruction(&mut wasm32, bytes)));
            assert_eq!(consumed, bytes.len());
            assert_eq!(must!(wasm32.resolve(decoded.mnemonic)), "insn");
            assert_eq!(
                must!(backend().encode_instruction(&wasm32, &decoded)),
                bytes
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Wasm module round-trip coverage uses one broad fixture"
    )]
    fn direct_helper_edges_are_covered() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::wasm32());

        let mut preserved = Instruction::new(0, must!(module.intern("nop")));
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &preserved)),
            [0xaa, 0xbb]
        );
        assert!(must!(backend.decode_instruction(&mut module, &[])).is_none());

        let _ = super::prefix("cover", super::PREFIX_MISC, 0, super::ImmFormat::None);
        assert!(super::encode_instruction(&module, "bad", &[]).is_err());
        assert_eq!(
            must!(super::encode_instruction(
                &module,
                ".byte",
                &[imm(0), imm(255)]
            )),
            [0x00, 0xff]
        );
        assert!(super::encode_instruction(&module, ".byte", &[]).is_err());
        assert!(super::encode_instruction(&module, ".byte", &[imm(256)]).is_err());

        assert_eq!(encode(&mut module, "block", vec![]), [0x02, 0x40]);
        assert_eq!(
            encode(&mut module, "memory.fill", vec![]),
            [0xfc, 0x0b, 0x00]
        );
        assert_eq!(
            encode(&mut module, "call_indirect", vec![imm(1)]),
            [0x11, 0x01, 0x00]
        );
        assert!(
            super::encode_instruction(&module, "call_indirect", &[imm(1), imm(2), imm(3)]).is_err()
        );
        assert!(super::encode_instruction(&module, "br_table", &[]).is_err());
        assert!(super::encode_instruction(&module, "local.get", &[]).is_err());
        assert!(
            super::encode_instruction(&module, "i32.const", &[imm(i128::from(i32::MAX) + 1)])
                .is_err()
        );
        assert!(
            super::encode_instruction(&module, "f32.const", &[imm(i128::from(u32::MAX) + 1)])
                .is_err()
        );
        assert!(super::encode_instruction(&module, "select", &[imm(256)]).is_err());
        assert!(super::encode_instruction(&module, "v128.const", &[imm(0)]).is_err());
        let mut bad_v128 = shuffle_operands();
        let first_lane = some!(bad_v128.first_mut());
        *first_lane = imm(256);
        assert!(super::encode_instruction(&module, "v128.const", &bad_v128).is_err());
        assert!(super::encode_instruction(&module, "i8x16.extract_lane_s", &[imm(256)]).is_err());
        assert!(
            super::encode_instruction(&module, "v128.load8_lane", &[imm(2), imm(16)],).is_err()
        );
        assert!(
            super::validate_immediates(&module, "ref.null", super::ImmFormat::HeapType, &[])
                .is_ok()
        );
        assert!(
            super::validate_immediates(
                &module,
                "call_indirect",
                super::ImmFormat::IndexZeroByte,
                &[imm(1), imm(0)]
            )
            .is_ok()
        );
        assert!(
            super::validate_immediates(&module, "i32.const", super::ImmFormat::I32, &[]).is_ok()
        );
        let opaque = Operand::Opaque(must!(module.intern("opaque")));
        assert!(
            super::validate_immediates(&module, "select", super::ImmFormat::SelectTypes, &[opaque])
                .is_err()
        );
        assert_eq!(super::lane_count("unknown"), None);
        assert_eq!(
            super::natural_alignment(core::hint::black_box("i64.atomic.unknown")),
            Some(3)
        );
        assert_eq!(
            super::natural_alignment(core::hint::black_box("atomic.unknown")),
            None
        );
        assert_eq!(super::natural_alignment("unknown"), None);
        let mut invalid_i32 = super::writer();
        assert!(
            super::encode_immediates(
                &module,
                super::ImmFormat::I32,
                &[imm(i128::from(i32::MAX) + 1)],
                &mut invalid_i32
            )
            .is_err()
        );

        let mut memory = MemoryOperand::new();
        memory.scale = 2;
        memory.displacement = Some(Expr::Integer(9));
        assert_eq!(
            encode(&mut module, "i32.load", vec![Operand::Memory(memory)]),
            [0x28, 0x02, 0x09]
        );
        let mut zero_memory = MemoryOperand::new();
        zero_memory.scale = 1;
        assert_eq!(
            encode(&mut module, "i32.load", vec![Operand::Memory(zero_memory)]),
            [0x28, 0x01, 0x00]
        );
        let mut bad_memory = MemoryOperand::new();
        bad_memory.base = Some(Register {
            name: must!(module.intern("r0")),
            class: None,
            index: None,
        });
        assert!(super::memarg_operands(&module, &[Operand::Memory(bad_memory)]).is_err());
        let mut indexed_memory = MemoryOperand::new();
        indexed_memory.index = Some(Register {
            name: must!(module.intern("r1")),
            class: None,
            index: None,
        });
        assert!(super::memarg_operands(&module, &[Operand::Memory(indexed_memory)]).is_err());
        let mut negative_memory = MemoryOperand::new();
        negative_memory.displacement = Some(Expr::Integer(-1));
        assert!(super::memarg_operands(&module, &[Operand::Memory(negative_memory)]).is_err());
        assert!(super::memarg_operands(&module, &[imm(1)]).is_err());
        let kind = must!(module.intern("memarg"));
        let target_memarg = Operand::TargetSpecific {
            kind,
            fields: vec![imm(2), imm(5)],
        };
        assert_eq!(
            encode(&mut module, "i32.load", vec![target_memarg]),
            [0x28, 0x02, 0x05]
        );
        let non_memarg = Operand::TargetSpecific {
            kind: must!(module.intern("other")),
            fields: vec![imm(2), imm(5)],
        };
        assert!(super::memarg_operands(&module, &[non_memarg]).is_err());

        let mut unknown_prefix = super::writer();
        unknown_prefix.write_u8(super::PREFIX_MISC);
        unknown_prefix.write_uleb128(0x7f);
        let bytes = must!(unknown_prefix.finish());
        let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
        assert_eq!(len, bytes.len());
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");

        let mut wide_prefix = super::writer();
        wide_prefix.write_u8(super::PREFIX_MISC);
        wide_prefix.write_uleb128(u64::from(u32::MAX) + 1);
        let bytes = must!(wide_prefix.finish());
        let (decoded, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
        assert_eq!(len, bytes.len());
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
        assert!(super::decoded_raw(&mut module, &[0x01], 2).is_err());
        assert!(
            super::decoded_raw_prefix(&mut module, &[0x01], 1)
                .unwrap()
                .is_some()
        );
        let decoded_name = must!(module.intern("decoded-immediate"));
        let mut index_zero = Instruction::new(0, decoded_name);
        let mut index_zero_reader =
            stratum_oir::ByteReader::new(&[0x00, 0x01], stratum_oir::Endianness::Little);
        must!(super::decode_immediates(
            &mut module,
            super::ImmFormat::IndexZeroByte,
            &mut index_zero_reader,
            &mut index_zero
        ));
        assert_eq!(index_zero.operands.len(), 2);
        let mut two_zero = Instruction::new(0, decoded_name);
        let mut two_zero_reader =
            stratum_oir::ByteReader::new(&[0x01, 0x02], stratum_oir::Endianness::Little);
        must!(super::decode_immediates(
            &mut module,
            super::ImmFormat::TwoZeroBytes,
            &mut two_zero_reader,
            &mut two_zero
        ));
        assert_eq!(two_zero.operands.len(), 2);
        let mut second_nonzero = Instruction::new(0, decoded_name);
        let mut second_reader =
            stratum_oir::ByteReader::new(&[0x00, 0x02], stratum_oir::Endianness::Little);
        must!(super::decode_immediates(
            &mut module,
            super::ImmFormat::TwoZeroBytes,
            &mut second_reader,
            &mut second_nonzero
        ));
        assert_eq!(second_nonzero.operands.len(), 2);

        assert!(super::single_u64(&module, &[imm(1), imm(2)], None, "u64").is_err());
        assert!(super::immediate_u64(&module, &imm(-1), "u64").is_err());
        assert!(super::single_i64(&module, &[imm(1), imm(2)], None, "i64").is_err());
        assert!(super::single_i64(&module, &[imm(i128::from(i64::MAX) + 1)], None, "i64").is_err());
        assert!(
            super::immediate_value(
                &module,
                &Operand::TargetSpecific {
                    kind,
                    fields: Vec::new(),
                },
                "imm",
            )
            .is_err()
        );
        let text = must!(module.intern(".text"));
        let section = must!(module.add_section(AsmSection::new(
            text,
            SectionKind::Text,
            1,
            SectionFlags::code(),
        )));
        assert_eq!(
            super::expr_value(
                &module,
                &Expr::SectionOffset {
                    section,
                    offset: 11
                },
                "expr"
            )
            .unwrap(),
            11
        );
        let symbol = must!(module.intern("symbol"));
        assert!(super::expr_value(&module, &Expr::Symbol(symbol), "expr").is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
        assert_eq!(must!(super::memarg_operands(&module, &[])), (0, 0));
        assert!(
            super::validate_memarg(
                &module,
                "i32.load",
                &[imm(i128::from(u32::MAX) + 1), imm(0)]
            )
            .is_err()
        );
        let mut writer = stratum_oir::ByteWriter::new(stratum_oir::Endianness::Little);
        assert!(
            super::encode_immediates(&module, super::ImmFormat::Lane, &[imm(256)], &mut writer)
                .is_err()
        );
        assert!(
            super::encode_immediates(
                &module,
                super::ImmFormat::MemLane,
                &[imm(0), imm(0), imm(256)],
                &mut writer,
            )
            .is_err()
        );
        assert!(super::encode_select_types(&module, &[imm(256)], &mut writer).is_err());
        assert!(super::operand(&[], 0).is_err());
        assert_eq!(super::default_blocktype(super::ImmFormat::HeapType), None);
    }

    fn structured_round_trip(module: &mut AsmModule, bytes: &[u8]) {
        let (mut instruction, len) = some!(must!(backend().decode_instruction(module, bytes)));
        assert_eq!(len, bytes.len());
        instruction.encoding = None;
        let mnemonic = must!(module.resolve(instruction.mnemonic));
        assert_eq!(
            must!(backend().encode_instruction(module, &instruction)),
            bytes,
            "structured re-encode failed for {mnemonic}"
        );
    }

    fn operands_for(mnemonic: &str, format: super::ImmFormat, high: bool) -> Vec<Operand> {
        match format {
            super::ImmFormat::None
            | super::ImmFormat::ZeroByte
            | super::ImmFormat::TwoZeroBytes => vec![],
            super::ImmFormat::BlockType => {
                vec![imm(if high { i128::from(u32::MAX) } else { -0x40 })]
            }
            super::ImmFormat::HeapType => {
                vec![imm(if high { i128::from(u32::MAX) } else { -0x11 })]
            }
            super::ImmFormat::Label | super::ImmFormat::Index | super::ImmFormat::IndexZeroByte => {
                vec![imm(if high { i128::from(u32::MAX) } else { 0 })]
            }
            super::ImmFormat::BrTable
            | super::ImmFormat::CallIndirect
            | super::ImmFormat::TwoIndexes => vec![
                imm(if high { i128::from(u32::MAX) } else { 0 }),
                imm(if high { i128::from(u32::MAX) } else { 1 }),
            ],
            super::ImmFormat::MemArg => vec![
                imm(i128::from(if mnemonic.contains("atomic") || high {
                    super::natural_alignment(mnemonic).unwrap_or(0)
                } else {
                    0
                })),
                imm(if high { i128::from(u32::MAX) } else { 0 }),
            ],
            super::ImmFormat::I32 => vec![imm(if high {
                i128::from(i32::MAX)
            } else {
                i128::from(i32::MIN)
            })],
            super::ImmFormat::I64 => vec![imm(if high {
                i128::from(i64::MAX)
            } else {
                i128::from(i64::MIN)
            })],
            super::ImmFormat::F32 => vec![imm(if high { i128::from(u32::MAX) } else { 0 })],
            super::ImmFormat::F64 => vec![imm(if high { i128::from(u64::MAX) } else { 0 })],
            super::ImmFormat::SelectTypes => vec![imm(if high { 0x7f } else { 0x6f })],
            super::ImmFormat::V128 => {
                core::iter::repeat_with(|| imm(if high { i128::from(u8::MAX) } else { 0 }))
                    .take(16)
                    .collect()
            }
            super::ImmFormat::Shuffle => core::iter::repeat_with(|| imm(if high { 31 } else { 0 }))
                .take(16)
                .collect(),
            super::ImmFormat::Lane => vec![Operand::VectorLane(
                if high {
                    super::lane_count(mnemonic).unwrap_or(1) - 1
                } else {
                    0
                }
                .try_into()
                .unwrap_or(0),
            )],
            super::ImmFormat::MemLane => vec![
                imm(i128::from(if high {
                    super::natural_alignment(mnemonic).unwrap_or(0)
                } else {
                    0
                })),
                imm(if high { i128::from(u32::MAX) } else { 0 }),
                Operand::VectorLane(
                    if high {
                        super::lane_count(mnemonic).unwrap_or(1) - 1
                    } else {
                        0
                    }
                    .try_into()
                    .unwrap_or(0),
                ),
            ],
        }
    }

    fn shuffle_operands() -> Vec<Operand> {
        (0_i128..16)
            .map(|value| Operand::Immediate(Expr::Integer(value)))
            .collect()
    }

    const fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }
}

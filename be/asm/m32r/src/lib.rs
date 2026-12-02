#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, BitSlice, CodecEndianness, CodecInstructionDef, Error, FamilyMetadata, Instruction,
    IsaFamily, Operand, OperandCodec, OperandKind, Result, TableCodecBackend, TableProvenance,
    TargetBackend, ValueCodec,
};
use stratum_oir::Endianness;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "M32R Family Software Manual",
        license: "Official vendor-hosted software manual; copyright retained by Renesas. This record contains derived neutral ISA facts only.",
        baseline: "Renesas, Rev. 1.20, January 22, 2004",
    },
    TableProvenance {
        source: "Stratum first-party M32R backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Neutral source facts and validation evidence are maintained separately in docs/provenance",
    },
];

/// Static M32R backend metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M32r,
    aliases: &["m32r"],
    modes: &[],
    features: &["base", "dsp"],
    operand_kinds: &["register", "immediate", "branch", "memory"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTIONS.len(),
};

const BITS_3_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 4,
}];
const BITS_4_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 5,
}];
const BITS_7_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 8,
}];
const BITS_11_8: &[BitSlice] = &[BitSlice {
    instruction_lsb: 8,
    value_lsb: 0,
    width: 4,
}];
const BITS_15_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 16,
}];
const BITS_19_16: &[BitSlice] = &[BitSlice {
    instruction_lsb: 16,
    value_lsb: 0,
    width: 4,
}];
const BITS_23_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 24,
}];
const BITS_27_24: &[BitSlice] = &[BitSlice {
    instruction_lsb: 24,
    value_lsb: 0,
    width: 4,
}];

const CONTROL_ALLOWED: &[i128] = &[0, 1, 2, 3, 6];
const CONTROL_NAMES: &[&str] = &["cr0", "cr1", "cr2", "cr3", "reserved4", "reserved5", "cr6"];

const fn value_codec(
    slices: &'static [BitSlice],
    signed: bool,
    scale: i128,
    allowed: &'static [i128],
    names: &'static [&'static str],
    register_prefix: &'static str,
    register_class: Option<&'static str>,
) -> ValueCodec {
    ValueCodec {
        slices,
        signed,
        scale,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed,
        names,
        register_prefix,
        register_class,
    }
}

const GPR_3_0: ValueCodec = value_codec(BITS_3_0, false, 1, &[], &[], "r", Some("general"));
const GPR_11_8: ValueCodec = value_codec(BITS_11_8, false, 1, &[], &[], "r", Some("general"));
const GPR_19_16: ValueCodec = value_codec(BITS_19_16, false, 1, &[], &[], "r", Some("general"));
const GPR_27_24: ValueCodec = value_codec(BITS_27_24, false, 1, &[], &[], "r", Some("general"));
const CONTROL_3_0: ValueCodec = value_codec(
    BITS_3_0,
    false,
    1,
    CONTROL_ALLOWED,
    CONTROL_NAMES,
    "",
    Some("control"),
);
const CONTROL_11_8: ValueCodec = value_codec(
    BITS_11_8,
    false,
    1,
    CONTROL_ALLOWED,
    CONTROL_NAMES,
    "",
    Some("control"),
);
const IMM_3_0: ValueCodec = value_codec(BITS_3_0, false, 1, &[], &[], "", None);
const IMM_4_0: ValueCodec = value_codec(BITS_4_0, false, 1, &[], &[], "", None);
const IMM_7_0_SIGNED: ValueCodec = value_codec(BITS_7_0, true, 1, &[], &[], "", None);
const IMM_15_0_SIGNED: ValueCodec = value_codec(BITS_15_0, true, 1, &[], &[], "", None);
const IMM_15_0_UNSIGNED: ValueCodec = value_codec(BITS_15_0, false, 1, &[], &[], "", None);
const IMM_23_0_UNSIGNED: ValueCodec = value_codec(BITS_23_0, false, 1, &[], &[], "", None);
const BRANCH_7_0: ValueCodec = value_codec(BITS_7_0, true, 4, &[], &[], "", None);
const BRANCH_15_0: ValueCodec = value_codec(BITS_15_0, true, 4, &[], &[], "", None);
const BRANCH_23_0: ValueCodec = value_codec(BITS_23_0, true, 4, &[], &[], "", None);

const OP_GPR_3_0: OperandCodec = OperandCodec::scalar(OperandKind::Register, GPR_3_0);
const OP_GPR_11_8: OperandCodec = OperandCodec::scalar(OperandKind::Register, GPR_11_8);
const OP_GPR_19_16: OperandCodec = OperandCodec::scalar(OperandKind::Register, GPR_19_16);
const OP_GPR_27_24: OperandCodec = OperandCodec::scalar(OperandKind::Register, GPR_27_24);
const OP_CONTROL_3_0: OperandCodec = OperandCodec::scalar(OperandKind::Register, CONTROL_3_0);
const OP_CONTROL_11_8: OperandCodec = OperandCodec::scalar(OperandKind::Register, CONTROL_11_8);
const OP_IMM_3_0: OperandCodec = OperandCodec::scalar(OperandKind::Immediate, IMM_3_0);
const OP_IMM_4_0: OperandCodec = OperandCodec::scalar(OperandKind::Immediate, IMM_4_0);
const OP_IMM_7_0_SIGNED: OperandCodec =
    OperandCodec::scalar(OperandKind::Immediate, IMM_7_0_SIGNED);
const OP_IMM_15_0_SIGNED: OperandCodec =
    OperandCodec::scalar(OperandKind::Immediate, IMM_15_0_SIGNED);
const OP_IMM_15_0_UNSIGNED: OperandCodec =
    OperandCodec::scalar(OperandKind::Immediate, IMM_15_0_UNSIGNED);
const OP_IMM_23_0_UNSIGNED: OperandCodec =
    OperandCodec::scalar(OperandKind::Immediate, IMM_23_0_UNSIGNED);
const OP_BRANCH_7_0: OperandCodec = OperandCodec::scalar(OperandKind::Expression, BRANCH_7_0);
const OP_BRANCH_15_0: OperandCodec = OperandCodec::scalar(OperandKind::Expression, BRANCH_15_0);
const OP_BRANCH_23_0: OperandCodec = OperandCodec::scalar(OperandKind::Expression, BRANCH_23_0);
const OP_MEMORY_3_0: OperandCodec = OperandCodec {
    kind: OperandKind::Memory,
    value: None,
    memory_base: Some(GPR_3_0),
    memory_index: None,
    memory_displacement: None,
    memory_scale: 1,
};
const OP_MEMORY_19_16: OperandCodec = OperandCodec {
    kind: OperandKind::Memory,
    value: None,
    memory_base: Some(GPR_19_16),
    memory_index: None,
    memory_displacement: None,
    memory_scale: 1,
};

macro_rules! form {
    ($opcode:literal, $mnemonic:literal, $size:literal, $mask:literal, $value:literal, [$($operand:expr),* $(,)?]) => {
        CodecInstructionDef {
            opcode: $opcode,
            mnemonic: $mnemonic,
            size: $size,
            endian: CodecEndianness::Big,
            mask: $mask,
            value: $value,
            operands: &[$($operand),*],
            mode: None,
            features: &["base"],
        }
    };
}

macro_rules! dsp_form {
    ($opcode:literal, $mnemonic:literal, $size:literal, $mask:literal, $value:literal, [$($operand:expr),* $(,)?]) => {
        CodecInstructionDef {
            opcode: $opcode,
            mnemonic: $mnemonic,
            size: $size,
            endian: CodecEndianness::Big,
            mask: $mask,
            value: $value,
            operands: &[$($operand),*],
            mode: None,
            features: &["dsp"],
        }
    };
}

// Stable opcode ids follow the form order in the approved neutral specification.
const INSTRUCTIONS: &[CodecInstructionDef] = &[
    form!(1, "add", 2, 0xf0f0, 0x00a0, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        2,
        "add3",
        4,
        0xf0f0_0000,
        0x80a0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(
        3,
        "addi",
        2,
        0xf000,
        0x4000,
        [OP_GPR_11_8, OP_IMM_7_0_SIGNED]
    ),
    form!(4, "addv", 2, 0xf0f0, 0x0080, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        5,
        "addv3",
        4,
        0xf0f0_0000,
        0x8080_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(6, "addx", 2, 0xf0f0, 0x0090, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(7, "and", 2, 0xf0f0, 0x00c0, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        8,
        "and3",
        4,
        0xf0f0_0000,
        0x80c0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
    form!(9, "bc", 2, 0xff00, 0x7c00, [OP_BRANCH_7_0]),
    form!(10, "bc", 4, 0xff00_0000, 0xfc00_0000, [OP_BRANCH_23_0]),
    form!(
        11,
        "beq",
        4,
        0xf0f0_0000,
        0xb000_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(
        12,
        "beqz",
        4,
        0xfff0_0000,
        0xb080_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(
        13,
        "bgez",
        4,
        0xfff0_0000,
        0xb0b0_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(
        14,
        "bgtz",
        4,
        0xfff0_0000,
        0xb0d0_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(15, "bl", 2, 0xff00, 0x7e00, [OP_BRANCH_7_0]),
    form!(16, "bl", 4, 0xff00_0000, 0xfe00_0000, [OP_BRANCH_23_0]),
    form!(
        17,
        "blez",
        4,
        0xfff0_0000,
        0xb0c0_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(
        18,
        "bltz",
        4,
        0xfff0_0000,
        0xb0a0_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(19, "bnc", 2, 0xff00, 0x7d00, [OP_BRANCH_7_0]),
    form!(20, "bnc", 4, 0xff00_0000, 0xfd00_0000, [OP_BRANCH_23_0]),
    form!(
        21,
        "bne",
        4,
        0xf0f0_0000,
        0xb010_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(
        22,
        "bnez",
        4,
        0xfff0_0000,
        0xb090_0000,
        [OP_GPR_19_16, OP_BRANCH_15_0]
    ),
    form!(23, "bra", 2, 0xff00, 0x7f00, [OP_BRANCH_7_0]),
    form!(24, "bra", 4, 0xff00_0000, 0xff00_0000, [OP_BRANCH_23_0]),
    form!(25, "cmp", 2, 0xf0f0, 0x0040, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        26,
        "cmpi",
        4,
        0xfff0_0000,
        0x8040_0000,
        [OP_GPR_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(27, "cmpu", 2, 0xf0f0, 0x0050, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        28,
        "cmpui",
        4,
        0xfff0_0000,
        0x8050_0000,
        [OP_GPR_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(
        29,
        "div",
        4,
        0xf0f0_ffff,
        0x9000_0000,
        [OP_GPR_27_24, OP_GPR_19_16]
    ),
    form!(
        30,
        "divu",
        4,
        0xf0f0_ffff,
        0x9010_0000,
        [OP_GPR_27_24, OP_GPR_19_16]
    ),
    form!(31, "jl", 2, 0xfff0, 0x1ec0, [OP_GPR_3_0]),
    form!(32, "jmp", 2, 0xfff0, 0x1fc0, [OP_GPR_3_0]),
    form!(33, "ld", 2, 0xf0f0, 0x20c0, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(34, "ld", 2, 0xf0f0, 0x20e0, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        35,
        "ld",
        4,
        0xf0f0_0000,
        0xa0c0_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(
        36,
        "ld24",
        4,
        0xf000_0000,
        0xe000_0000,
        [OP_GPR_27_24, OP_IMM_23_0_UNSIGNED]
    ),
    form!(37, "ldb", 2, 0xf0f0, 0x2080, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        38,
        "ldb",
        4,
        0xf0f0_0000,
        0xa080_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(39, "ldh", 2, 0xf0f0, 0x20a0, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        40,
        "ldh",
        4,
        0xf0f0_0000,
        0xa0a0_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(
        41,
        "ldi",
        2,
        0xf000,
        0x6000,
        [OP_GPR_11_8, OP_IMM_7_0_SIGNED]
    ),
    form!(
        42,
        "ldi",
        4,
        0xf0ff_0000,
        0x90f0_0000,
        [OP_GPR_27_24, OP_IMM_15_0_SIGNED]
    ),
    form!(43, "ldub", 2, 0xf0f0, 0x2090, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        44,
        "ldub",
        4,
        0xf0f0_0000,
        0xa090_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(45, "lduh", 2, 0xf0f0, 0x20b0, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        46,
        "lduh",
        4,
        0xf0f0_0000,
        0xa0b0_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(47, "lock", 2, 0xf0f0, 0x20d0, [OP_GPR_11_8, OP_MEMORY_3_0]),
    dsp_form!(48, "machi", 2, 0xf0f0, 0x3040, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(49, "maclo", 2, 0xf0f0, 0x3050, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(50, "macwhi", 2, 0xf0f0, 0x3060, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(51, "macwlo", 2, 0xf0f0, 0x3070, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(52, "mul", 2, 0xf0f0, 0x1060, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(53, "mulhi", 2, 0xf0f0, 0x3000, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(54, "mullo", 2, 0xf0f0, 0x3010, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(55, "mulwhi", 2, 0xf0f0, 0x3020, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(56, "mulwlo", 2, 0xf0f0, 0x3030, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(57, "mv", 2, 0xf0f0, 0x1080, [OP_GPR_11_8, OP_GPR_3_0]),
    dsp_form!(58, "mvfachi", 2, 0xf0ff, 0x50f0, [OP_GPR_11_8]),
    dsp_form!(59, "mvfaclo", 2, 0xf0ff, 0x50f1, [OP_GPR_11_8]),
    dsp_form!(60, "mvfacmi", 2, 0xf0ff, 0x50f2, [OP_GPR_11_8]),
    form!(61, "mvfc", 2, 0xf0f0, 0x1090, [OP_GPR_11_8, OP_CONTROL_3_0]),
    dsp_form!(62, "mvtachi", 2, 0xf0ff, 0x5070, [OP_GPR_11_8]),
    dsp_form!(63, "mvtaclo", 2, 0xf0ff, 0x5071, [OP_GPR_11_8]),
    // The neutral spec's syntax is `mvtc <rs>,<crd>`; keep operands in syntax order.
    form!(64, "mvtc", 2, 0xf0f0, 0x10a0, [OP_GPR_3_0, OP_CONTROL_11_8]),
    form!(65, "neg", 2, 0xf0f0, 0x0030, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(66, "nop", 2, 0xffff, 0x7000, []),
    form!(67, "nop", 2, 0xffff, 0xf000, []),
    form!(68, "not", 2, 0xf0f0, 0x00b0, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(69, "or", 2, 0xf0f0, 0x00e0, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        70,
        "or3",
        4,
        0xf0f0_0000,
        0x80e0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
    dsp_form!(71, "rac", 2, 0xffff, 0x5090, []),
    dsp_form!(72, "rach", 2, 0xffff, 0x5080, []),
    form!(
        73,
        "rem",
        4,
        0xf0f0_ffff,
        0x9020_0000,
        [OP_GPR_27_24, OP_GPR_19_16]
    ),
    form!(
        74,
        "remu",
        4,
        0xf0f0_ffff,
        0x9030_0000,
        [OP_GPR_27_24, OP_GPR_19_16]
    ),
    form!(75, "rte", 2, 0xffff, 0x10d6, []),
    form!(
        76,
        "seth",
        4,
        0xf0ff_0000,
        0xd0c0_0000,
        [OP_GPR_27_24, OP_IMM_15_0_UNSIGNED]
    ),
    form!(77, "sll", 2, 0xf0f0, 0x1040, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        78,
        "sll3",
        4,
        0xf0f0_0000,
        0x90c0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
    form!(79, "slli", 2, 0xf0e0, 0x5040, [OP_GPR_11_8, OP_IMM_4_0]),
    form!(80, "sra", 2, 0xf0f0, 0x1020, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        81,
        "sra3",
        4,
        0xf0f0_0000,
        0x90a0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
    form!(82, "srai", 2, 0xf0e0, 0x5020, [OP_GPR_11_8, OP_IMM_4_0]),
    form!(83, "srl", 2, 0xf0f0, 0x1000, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        84,
        "srl3",
        4,
        0xf0f0_0000,
        0x9080_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
    form!(85, "srli", 2, 0xf0e0, 0x5000, [OP_GPR_11_8, OP_IMM_4_0]),
    form!(86, "st", 2, 0xf0f0, 0x2040, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(87, "st", 2, 0xf0f0, 0x2060, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(88, "st", 2, 0xf0f0, 0x2070, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        89,
        "st",
        4,
        0xf0f0_0000,
        0xa040_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(90, "stb", 2, 0xf0f0, 0x2000, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        91,
        "stb",
        4,
        0xf0f0_0000,
        0xa000_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(92, "sth", 2, 0xf0f0, 0x2020, [OP_GPR_11_8, OP_MEMORY_3_0]),
    form!(
        93,
        "sth",
        4,
        0xf0f0_0000,
        0xa020_0000,
        [OP_GPR_27_24, OP_MEMORY_19_16, OP_IMM_15_0_SIGNED]
    ),
    form!(94, "sub", 2, 0xf0f0, 0x0020, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(95, "subv", 2, 0xf0f0, 0x0000, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(96, "subx", 2, 0xf0f0, 0x0010, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(97, "trap", 2, 0xfff0, 0x10f0, [OP_IMM_3_0]),
    form!(
        98,
        "unlock",
        2,
        0xf0f0,
        0x2050,
        [OP_GPR_11_8, OP_MEMORY_3_0]
    ),
    form!(99, "xor", 2, 0xf0f0, 0x00d0, [OP_GPR_11_8, OP_GPR_3_0]),
    form!(
        100,
        "xor3",
        4,
        0xf0f0_0000,
        0x80d0_0000,
        [OP_GPR_27_24, OP_GPR_19_16, OP_IMM_15_0_UNSIGNED]
    ),
];

/// Clean-room M32R assembly backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend {
    inner: TableCodecBackend,
}

impl Backend {
    /// Creates a new M32R backend.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: TableCodecBackend::new(IsaFamily::M32r, INSTRUCTIONS),
        }
    }

    /// Returns the number of instruction forms in the clean-room table.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        self.inner.instruction_count()
    }

    /// Returns static metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        self.inner.family()
    }
}

impl Default for Backend {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        validate_target(module)?;
        validate_memory_operands(&instruction.operands)?;
        if let Some(bytes) = encode_control_alias(module, instruction)? {
            return Ok(bytes);
        }
        self.inner.encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        validate_target(module)?;
        self.inner.decode_instruction(module, bytes)
    }
}

fn validate_target(module: &AsmModule) -> Result<()> {
    if module
        .target()
        .spec
        .is_some_and(|spec| spec.endian == Endianness::Little)
    {
        return Err(Error::Unsupported(
            "M32R little-endian 32-bit instruction packing",
        ));
    }
    Ok(())
}

fn validate_memory_operands(operands: &[Operand]) -> Result<()> {
    for operand in operands {
        let Operand::Memory(memory) = operand else {
            continue;
        };
        if memory.base.is_none()
            || memory.index.is_some()
            || memory.displacement.is_some()
            || memory.scale != 1
        {
            return Err(Error::Unsupported("M32R register-indirect memory operand"));
        }
    }
    Ok(())
}

fn encode_control_alias(module: &AsmModule, instruction: &Instruction) -> Result<Option<Vec<u8>>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    if !matches!(mnemonic, "mvfc" | "mvtc") {
        return Ok(None);
    }
    let [Operand::Register(general), Operand::Register(control)] = instruction.operands.as_slice()
    else {
        return Ok(None);
    };
    let control_name = module.resolve(control.name)?;
    let Some(control_index) = (match control_name {
        "psw" => Some(0_u16),
        "cbr" => Some(1),
        "spi" => Some(2),
        "spu" => Some(3),
        "bpc" => Some(6),
        _ => None,
    }) else {
        return Ok(None);
    };
    validate_register_class(module, control, "control")?;
    if control.index.is_some_and(|index| index != control_index) {
        return Err(Error::Malformed("register name/index mismatch"));
    }
    let general_index = canonical_register_index(module, general, "r", "general")?;
    let word = if mnemonic == "mvfc" {
        0x1090 | (general_index << 8) | control_index
    } else {
        0x10a0 | (control_index << 8) | general_index
    };
    Ok(Some(word.to_be_bytes().to_vec()))
}

fn canonical_register_index(
    module: &AsmModule,
    register: &stratum_asm::Register,
    prefix: &str,
    class: &str,
) -> Result<u16> {
    validate_register_class(module, register, class)?;
    let name = module.resolve(register.name)?;
    let named_index = name
        .strip_prefix(prefix)
        .ok_or(Error::Unsupported("register name"))?
        .parse::<u16>()
        .map_err(|_| Error::Unsupported("register name"))?;
    if register.index.is_some_and(|index| index != named_index) {
        return Err(Error::Malformed("register name/index mismatch"));
    }
    if named_index >= 16 {
        return Err(Error::ValueOutOfRange("register index"));
    }
    Ok(named_index)
}

fn validate_register_class(
    module: &AsmModule,
    register: &stratum_asm::Register,
    expected: &str,
) -> Result<()> {
    if let Some(class) = register.class
        && module.resolve(class)? != expected
    {
        return Err(Error::Unsupported("register class"));
    }
    Ok(())
}

/// Creates a backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;
    use stratum_asm::{Expr, InstructionEncoding, MemoryOperand, Register};
    use stratum_oir::TargetSpec;

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::m32r())
    }

    fn register(module: &mut AsmModule, index: u16) -> Register {
        Register {
            name: module.intern(&format!("r{index}")).unwrap(),
            class: Some(module.intern("general").unwrap()),
            index: Some(index),
        }
    }

    fn named_register(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: Some(module.intern("control").unwrap()),
            index: None,
        }
    }

    fn memory(module: &mut AsmModule, base: u16) -> MemoryOperand {
        MemoryOperand {
            base: Some(register(module, base)),
            index: None,
            scale: 1,
            displacement: None,
        }
    }

    fn instruction(module: &mut AsmModule, opcode: u32, mnemonic: &str) -> Instruction {
        Instruction::new(opcode, module.intern(mnemonic).unwrap())
    }

    fn fixed_bytes(def: &CodecInstructionDef) -> Vec<u8> {
        (0..def.size)
            .map(|offset| {
                let shift = u32::from(def.size - 1 - offset) * 8;
                ((def.value >> shift) & 0xff) as u8
            })
            .collect()
    }

    #[test]
    fn all_approved_forms_decode_to_typed_operands_and_round_trip() {
        let mut module = module();
        let dsp = module.intern("dsp").unwrap();
        module.target_mut().features.push(dsp);
        let backend = backend();

        assert_eq!(INSTRUCTIONS.len(), 100);
        assert_eq!(METADATA.instruction_forms, 100);
        for def in INSTRUCTIONS {
            let bytes = fixed_bytes(def);
            let (decoded, used) = backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .unwrap();
            assert_eq!(decoded.opcode, def.opcode, "{}", def.mnemonic);
            assert_eq!(used, usize::from(def.size), "{}", def.mnemonic);
            assert_eq!(
                decoded.operands.len(),
                def.operands.len(),
                "{}",
                def.mnemonic
            );
            assert!(
                decoded
                    .encoding
                    .as_ref()
                    .is_some_and(|encoding| encoding.canonical)
            );
            assert_eq!(
                backend.encode_instruction(&module, &decoded).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn register_and_signed_immediate_fields_cover_boundaries() {
        let mut module = module();
        let rd = register(&mut module, 3);
        let rs = register(&mut module, 14);
        let mut add3 = instruction(&mut module, 2, "add3");
        add3.operands = vec![
            Operand::Register(rd),
            Operand::Register(rs),
            Operand::Immediate(Expr::Integer(-32_768)),
        ];
        let backend = backend();
        let bytes = backend.encode_instruction(&module, &add3).unwrap();
        assert_eq!(bytes, [0x83, 0xae, 0x80, 0x00]);

        let (decoded, used) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used, 4);
        assert_eq!(decoded.operands, add3.operands);
        assert_eq!(
            backend.encode_instruction(&module, &decoded).unwrap(),
            bytes
        );

        *add3.operands.get_mut(2).unwrap() = Operand::Immediate(Expr::Integer(32_767));
        assert_eq!(
            backend.encode_instruction(&module, &add3).unwrap(),
            [0x83, 0xae, 0x7f, 0xff]
        );
        *add3.operands.get_mut(2).unwrap() = Operand::Immediate(Expr::Integer(32_768));
        assert!(backend.encode_instruction(&module, &add3).is_err());
    }

    #[test]
    fn branch_displacements_are_signed_scaled_and_aligned() {
        let mut module = module();
        let mut branch = instruction(&mut module, 9, "bc");
        branch.operands = vec![Operand::Expression(Expr::Integer(-512))];
        let backend = backend();
        assert_eq!(
            backend.encode_instruction(&module, &branch).unwrap(),
            [0x7c, 0x80]
        );

        *branch.operands.first_mut().unwrap() = Operand::Expression(Expr::Integer(508));
        assert_eq!(
            backend.encode_instruction(&module, &branch).unwrap(),
            [0x7c, 0x7f]
        );
        *branch.operands.first_mut().unwrap() = Operand::Expression(Expr::Integer(2));
        assert!(backend.encode_instruction(&module, &branch).is_err());
        *branch.operands.first_mut().unwrap() = Operand::Expression(Expr::Integer(512));
        assert!(backend.encode_instruction(&module, &branch).is_err());
    }

    #[test]
    fn memory_forms_insert_base_and_displacement_fields() {
        let mut module = module();
        let rd = register(&mut module, 15);
        let address = memory(&mut module, 2);
        let mut load = instruction(&mut module, 35, "ld");
        load.operands = vec![
            Operand::Register(rd),
            Operand::Memory(address.clone()),
            Operand::Immediate(Expr::Integer(-1)),
        ];
        let backend = backend();
        let bytes = backend.encode_instruction(&module, &load).unwrap();
        assert_eq!(bytes, [0xaf, 0xc2, 0xff, 0xff]);
        let (decoded, _) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.operands, load.operands);

        let source = register(&mut module, 1);
        let mut update = instruction(&mut module, 34, "ld");
        update.operands = vec![Operand::Register(source), Operand::Memory(address)];
        assert_eq!(
            backend.encode_instruction(&module, &update).unwrap(),
            [0x21, 0xe2]
        );
        update.opcode = 0;
        assert_eq!(
            backend.encode_instruction(&module, &update).unwrap(),
            [0x21, 0xc2]
        );
    }

    #[test]
    fn control_register_aliases_encode_and_decode_canonically() {
        let mut module = module();
        let rd = register(&mut module, 1);
        let psw = named_register(&mut module, "psw");
        let mut read_control = instruction(&mut module, 61, "mvfc");
        read_control.operands = vec![Operand::Register(rd), Operand::Register(psw)];
        let backend = backend();
        assert_eq!(
            backend.encode_instruction(&module, &read_control).unwrap(),
            [0x11, 0x90]
        );

        let rs = register(&mut module, 3);
        let bpc = named_register(&mut module, "bpc");
        let mut write_control = instruction(&mut module, 64, "mvtc");
        write_control.operands = vec![Operand::Register(rs), Operand::Register(bpc)];
        let bytes = backend.encode_instruction(&module, &write_control).unwrap();
        assert_eq!(bytes, [0x16, 0xa3]);
        let (decoded, _) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(
            decoded.operands.get(1),
            Some(&Operand::Register(Register {
                name: module.intern("cr6").unwrap(),
                class: Some(module.intern("control").unwrap()),
                index: Some(6),
            }))
        );
    }

    #[test]
    fn control_register_aliases_reject_inconsistent_register_metadata() {
        let mut module = module();
        let backend = backend();
        let psw_name = module.intern("psw").unwrap();
        let control_class = module.intern("control").unwrap();
        let general_class = module.intern("general").unwrap();
        let mnemonic = module.intern("mvfc").unwrap();

        for general in [
            Register {
                name: module.intern("r1").unwrap(),
                class: Some(general_class),
                index: Some(2),
            },
            Register {
                name: module.intern("x1").unwrap(),
                class: None,
                index: None,
            },
            Register {
                name: module.intern("r16").unwrap(),
                class: Some(general_class),
                index: Some(16),
            },
            Register {
                name: module.intern("r65536").unwrap(),
                class: Some(general_class),
                index: None,
            },
        ] {
            let mut instruction = Instruction::new(61, mnemonic);
            instruction.operands = vec![
                Operand::Register(general),
                Operand::Register(Register {
                    name: psw_name,
                    class: None,
                    index: None,
                }),
            ];
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }

        for control in [
            Register {
                name: psw_name,
                class: Some(control_class),
                index: Some(1),
            },
            Register {
                name: psw_name,
                class: Some(general_class),
                index: None,
            },
        ] {
            let mut instruction = Instruction::new(61, mnemonic);
            instruction.operands = vec![
                Operand::Register(register(&mut module, 1)),
                Operand::Register(control),
            ];
            assert!(backend.encode_instruction(&module, &instruction).is_err());
        }

        let mut wrong_shape = Instruction::new(61, mnemonic);
        wrong_shape.operands = vec![
            Operand::Register(register(&mut module, 1)),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(backend.encode_instruction(&module, &wrong_shape).is_err());
    }

    #[test]
    fn metadata_constructors_and_control_alias_fallbacks_are_stable() {
        let backend = Backend::default();
        assert_eq!(backend.family(), IsaFamily::M32r);
        assert_eq!(backend.instruction_count(), INSTRUCTIONS.len());
        assert_eq!(backend.metadata(), METADATA);

        let codec = value_codec(
            BITS_3_0,
            core::hint::black_box(true),
            2,
            CONTROL_ALLOWED,
            CONTROL_NAMES,
            "cr",
            Some("control"),
        );
        assert!(codec.signed);
        assert_eq!(codec.scale, 2);
        assert_eq!(codec.allowed, CONTROL_ALLOWED);

        let mut module = module();
        let missing_control = instruction(&mut module, 61, "mvfc");
        assert!(
            backend
                .encode_instruction(&module, &missing_control)
                .is_err()
        );

        let destination = register(&mut module, 1);
        let unknown = named_register(&mut module, "unknown-control");
        let mut unknown_control = instruction(&mut module, 61, "mvfc");
        unknown_control.operands = vec![Operand::Register(destination), Operand::Register(unknown)];
        assert!(
            backend
                .encode_instruction(&module, &unknown_control)
                .is_err()
        );
    }

    #[test]
    fn dsp_forms_require_the_dsp_target_feature() {
        let mut module = module();
        let rs1 = register(&mut module, 1);
        let rs2 = register(&mut module, 2);
        let mut machi = instruction(&mut module, 48, "machi");
        machi.operands = vec![Operand::Register(rs1), Operand::Register(rs2)];
        let backend = backend();
        assert!(backend.encode_instruction(&module, &machi).is_err());
        assert!(
            backend
                .decode_instruction(&mut module, &[0x31, 0x42])
                .unwrap()
                .is_none()
        );

        let dsp = module.intern("dsp").unwrap();
        module.target_mut().features.push(dsp);
        assert_eq!(
            backend.encode_instruction(&module, &machi).unwrap(),
            [0x31, 0x42]
        );
        let (decoded, _) = backend
            .decode_instruction(&mut module, &[0x31, 0x42])
            .unwrap()
            .unwrap();
        assert_eq!(
            module.resolve(*decoded.features.first().unwrap()).unwrap(),
            "dsp"
        );
    }

    #[test]
    fn big_endian_encoding_is_supported_and_m32rle_is_rejected() {
        let mut big = AsmModule::from_target_spec(TargetSpec::m32r());
        let mut little = AsmModule::from_target_spec(TargetSpec::m32rle());
        let big_destination = register(&mut big, 2);
        let big_source = register(&mut big, 3);
        let little_destination = register(&mut little, 2);
        let little_source = register(&mut little, 3);
        let mut big_add = instruction(&mut big, 1, "add");
        big_add.operands = vec![
            Operand::Register(big_destination),
            Operand::Register(big_source),
        ];
        let mut little_add = instruction(&mut little, 1, "add");
        little_add.operands = vec![
            Operand::Register(little_destination),
            Operand::Register(little_source),
        ];
        let backend = backend();
        assert_eq!(
            backend.encode_instruction(&big, &big_add).unwrap(),
            [0x02, 0xa3]
        );
        assert!(backend.encode_instruction(&little, &little_add).is_err());
        assert!(
            backend
                .decode_instruction(&mut little, &[0xa3, 0x02])
                .is_err()
        );
    }

    #[test]
    fn invalid_register_immediate_memory_and_symbol_operands_are_rejected() {
        let mut module = module();
        let bad_register = register(&mut module, 16);
        let valid_register = register(&mut module, 0);
        let mut add = instruction(&mut module, 1, "add");
        add.operands = vec![
            Operand::Register(bad_register),
            Operand::Register(valid_register),
        ];
        let backend = backend();
        assert!(backend.encode_instruction(&module, &add).is_err());

        let rd = register(&mut module, 1);
        let mut shift = instruction(&mut module, 79, "slli");
        shift.operands = vec![Operand::Register(rd), Operand::Immediate(Expr::Integer(32))];
        assert!(backend.encode_instruction(&module, &shift).is_err());

        let rd = register(&mut module, 1);
        let base = register(&mut module, 2);
        let idx = register(&mut module, 3);
        let mut load = instruction(&mut module, 33, "ld");
        for memory in [
            MemoryOperand::new(),
            MemoryOperand {
                base: Some(base),
                index: Some(idx),
                scale: 1,
                displacement: None,
            },
            MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(4)),
            },
            MemoryOperand {
                base: Some(base),
                index: None,
                scale: 2,
                displacement: None,
            },
        ] {
            load.operands = vec![Operand::Register(rd), Operand::Memory(memory)];
            assert!(backend.encode_instruction(&module, &load).is_err());
        }

        let external = module.intern("external").unwrap();
        let mut branch = instruction(&mut module, 9, "bc");
        branch.operands = vec![Operand::Expression(Expr::Symbol(external))];
        assert!(backend.encode_instruction(&module, &branch).is_err());

        let rd = register(&mut module, 1);
        let invalid_control = Register {
            name: module.intern("cr4").unwrap(),
            class: Some(module.intern("control").unwrap()),
            index: Some(4),
        };
        let mut mvfc = instruction(&mut module, 61, "mvfc");
        mvfc.operands = vec![Operand::Register(rd), Operand::Register(invalid_control)];
        assert!(backend.encode_instruction(&module, &mvfc).is_err());

        for (alias, expected_index) in [("cbr", 1_u16), ("spi", 2), ("spu", 3)] {
            let control = Register {
                name: module.intern(alias).unwrap(),
                class: Some(module.intern("control").unwrap()),
                index: Some(expected_index),
            };
            let mut alias_mvfc = instruction(&mut module, 61, "mvfc");
            alias_mvfc.operands = vec![Operand::Register(rd), Operand::Register(control)];
            let bytes = backend.encode_instruction(&module, &alias_mvfc).unwrap();
            assert_eq!(bytes.len(), 2);
        }
    }

    #[test]
    fn decoded_encodings_are_recorded_as_canonical() {
        let mut module = module();
        let (instruction, used) = backend()
            .decode_instruction(&mut module, &[0x70, 0x00])
            .unwrap()
            .unwrap();
        assert_eq!(used, 2);
        assert_eq!(
            instruction.encoding,
            Some(InstructionEncoding {
                bytes: vec![0x70, 0x00],
                canonical: true,
            })
        );
    }
}

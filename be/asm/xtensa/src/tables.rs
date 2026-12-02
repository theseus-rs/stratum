//! Neutral Xtensa instruction tables derived from `docs/provenance/cleanroom/xtensa.toml`.

use stratum_asm::{BitSlice, OperandKind, StaticInstructionDef};

/// Number of structured instruction forms in the neutral Xtensa table.
pub const STRUCTURED_FORMS: usize = 197;
/// Number of raw lossless preservation forms (`insn24`, `insn16`, `insn8`).
pub const RAW_FORMS: usize = 3;
/// Total number of instruction forms exposed by this backend.
pub const INSTRUCTION_FORMS: usize = STRUCTURED_FORMS + RAW_FORMS;

/// Signed 4-bit branch-immediate lookup table (`b4const`).
pub const B4CONST: [i32; 16] = [-1, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256];

/// Unsigned 4-bit branch-immediate lookup table (`b4constu`).
pub const B4CONSTU: [i32; 16] = [
    32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256,
];

/// Canonical Xtensa special-register names and indices.
pub const SPECIAL_REGISTERS: &[(&str, u8)] = &[
    ("lbeg", 0),
    ("lend", 1),
    ("lcount", 2),
    ("sar", 3),
    ("br", 4),
    ("litbase", 5),
    ("scompare1", 12),
    ("acclo", 16),
    ("acchi", 17),
    ("m0", 32),
    ("m1", 33),
    ("m2", 34),
    ("m3", 35),
    ("windowbase", 72),
    ("windowstart", 73),
    ("ptevaddr", 83),
    ("rasid", 90),
    ("itlbcfg", 91),
    ("dtlbcfg", 92),
    ("ibreakenable", 96),
    ("ddr", 104),
    ("ibreaka0", 128),
    ("ibreaka1", 129),
    ("dbreaka0", 144),
    ("dbreaka1", 145),
    ("dbreakc0", 160),
    ("dbreakc1", 161),
    ("epc1", 177),
    ("epc2", 178),
    ("epc3", 179),
    ("epc4", 180),
    ("epc5", 181),
    ("epc6", 182),
    ("epc7", 183),
    ("depc", 192),
    ("eps2", 194),
    ("eps3", 195),
    ("eps4", 196),
    ("eps5", 197),
    ("eps6", 198),
    ("eps7", 199),
    ("excsave1", 209),
    ("excsave2", 210),
    ("excsave3", 211),
    ("excsave4", 212),
    ("excsave5", 213),
    ("excsave6", 214),
    ("excsave7", 215),
    ("cpenable", 224),
    ("interrupt", 226),
    ("intenable", 228),
    ("ps", 230),
    ("vecbase", 231),
    ("exccause", 232),
    ("debugcause", 233),
    ("ccount", 234),
    ("prid", 235),
    ("icount", 236),
    ("icountlevel", 237),
    ("excvaddr", 238),
    ("ccompare0", 240),
    ("ccompare1", 241),
    ("ccompare2", 242),
    ("misc0", 244),
    ("misc1", 245),
    ("misc2", 246),
    ("misc3", 247),
];

/// Canonical Xtensa user-register names and indices.
pub const USER_REGISTERS: &[(&str, u8)] = &[("threadptr", 231)];

/// Architectural register classes used by Xtensa instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegClass {
    /// General-purpose address registers (`a0`..`a15`, with `sp` = `a1`).
    Ar,
    /// Single-precision floating-point registers (`f0`..`f15`).
    Fr,
    /// Boolean registers (`b0`..`b15`).
    Br,
}

/// Encoding transformation applied to an immediate or offset field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldCodec {
    /// Unsigned scaled/biased integer field.
    Unsigned,
    /// Two's-complement signed scaled/biased integer field.
    Signed,
    /// `slli` shift amount encoding `(32 - sa)` in 5 bits (`1..=31`).
    SlliShift,
    /// `addi.n` immediate encoding (`0` for `-1`, `1..=15` for `1..=15`).
    AddiN,
    /// `movi.n` asymmetric 7-bit signed immediate (`-32..=95`).
    MoviN,
    /// 4-bit index into [`B4CONST`].
    B4Const,
    /// 4-bit index into [`B4CONSTU`].
    B4ConstU,
    /// `l32r` strictly negative 16-bit word offset (`-262_144..=-4`).
    L32rOffset,
}

/// Declarative specification for one Xtensa operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandSpec {
    /// Register operand.
    Reg {
        /// Required register class.
        class: RegClass,
        /// Bit slices encoding the register index.
        slices: &'static [BitSlice],
    },
    /// Immediate or branch-offset operand.
    Imm {
        /// Field transformation rule.
        codec: FieldCodec,
        /// Bit slices encoding the raw field.
        slices: &'static [BitSlice],
        /// Step multiplier.
        scale: i32,
        /// Additive offset applied after scaling.
        bias: i32,
        /// Inclusive minimum semantic value.
        min: i32,
        /// Inclusive maximum semantic value.
        max: i32,
        /// Whether the neutral operand kind is an expression/branch target.
        is_branch: bool,
    },
}

/// Structured Xtensa instruction encoding/decoding definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormDef {
    /// Unique 1-based opcode identifier.
    pub opcode: u32,
    /// Canonical lowercase mnemonic.
    pub mnemonic: &'static str,
    /// Encoded instruction byte length (`2` or `3`).
    pub size: u8,
    /// Fixed bit mask in canonical LSB-first word `W = b0 | (b1 << 8) | (b2 << 16)`.
    pub mask: u32,
    /// Fixed bit pattern under `mask`.
    pub value: u32,
    /// Ordered operand specifications.
    pub operands: &'static [OperandSpec],
}

const SLICES_0: &[BitSlice] = &[BitSlice {
    instruction_lsb: 8,
    value_lsb: 0,
    width: 4,
}];
const SLICES_1: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 8,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 4,
        width: 1,
    },
];
const SLICES_2: &[BitSlice] = &[BitSlice {
    instruction_lsb: 4,
    value_lsb: 0,
    width: 4,
}];
const SLICES_3: &[BitSlice] = &[BitSlice {
    instruction_lsb: 12,
    value_lsb: 0,
    width: 4,
}];
const SLICES_4: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 12,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 4,
        width: 3,
    },
];
const SLICES_5: &[BitSlice] = &[BitSlice {
    instruction_lsb: 16,
    value_lsb: 0,
    width: 8,
}];
const SLICES_6: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 20,
        value_lsb: 4,
        width: 1,
    },
];
const SLICES_7: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 8,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 20,
        value_lsb: 4,
        width: 1,
    },
];
const SLICES_8: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 16,
        value_lsb: 0,
        width: 8,
    },
    BitSlice {
        instruction_lsb: 8,
        value_lsb: 8,
        width: 4,
    },
];
const SLICES_9: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 8,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 16,
        value_lsb: 4,
        width: 1,
    },
];
const SLICES_10: &[BitSlice] = &[BitSlice {
    instruction_lsb: 20,
    value_lsb: 0,
    width: 4,
}];
const SLICES_11: &[BitSlice] = &[BitSlice {
    instruction_lsb: 12,
    value_lsb: 0,
    width: 12,
}];
const SLICES_12: &[BitSlice] = &[BitSlice {
    instruction_lsb: 8,
    value_lsb: 0,
    width: 8,
}];
const SLICES_13: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 8,
        value_lsb: 4,
        width: 4,
    },
];
const SLICES_14: &[BitSlice] = &[BitSlice {
    instruction_lsb: 6,
    value_lsb: 0,
    width: 18,
}];
const SLICES_15: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 12,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 4,
        width: 2,
    },
];
const SLICES_16: &[BitSlice] = &[
    BitSlice {
        instruction_lsb: 4,
        value_lsb: 0,
        width: 4,
    },
    BitSlice {
        instruction_lsb: 12,
        value_lsb: 4,
        width: 1,
    },
];
const SLICES_17: &[BitSlice] = &[BitSlice {
    instruction_lsb: 8,
    value_lsb: 0,
    width: 16,
}];
const SLICES_18: &[BitSlice] = &[BitSlice {
    instruction_lsb: 10,
    value_lsb: 2,
    width: 2,
}];
const SLICES_19: &[BitSlice] = &[BitSlice {
    instruction_lsb: 11,
    value_lsb: 3,
    width: 1,
}];

const KINDS_0: &[OperandKind] = &[];
const KINDS_1: &[OperandKind] = &[OperandKind::Immediate];
const KINDS_2: &[OperandKind] = &[OperandKind::Register];
const KINDS_3: &[OperandKind] = &[OperandKind::Immediate, OperandKind::Immediate];
const KINDS_4: &[OperandKind] = &[OperandKind::Register, OperandKind::Immediate];
const KINDS_5: &[OperandKind] = &[OperandKind::Register, OperandKind::Register];
const KINDS_6: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Immediate,
];
const KINDS_7: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Register,
];
const KINDS_8: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Immediate,
    OperandKind::Immediate,
];
const KINDS_9: &[OperandKind] = &[OperandKind::Expression];
const KINDS_10: &[OperandKind] = &[OperandKind::Register, OperandKind::Expression];
const KINDS_11: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Register,
    OperandKind::Expression,
];
const KINDS_12: &[OperandKind] = &[
    OperandKind::Register,
    OperandKind::Immediate,
    OperandKind::Expression,
];

const OPS_0: &[OperandSpec] = &[];
const OPS_1: &[OperandSpec] = &[OperandSpec::Imm {
    codec: FieldCodec::Unsigned,
    slices: SLICES_0,
    scale: 1,
    bias: 0,
    min: 0,
    max: 15,
    is_branch: false,
}];
const OPS_2: &[OperandSpec] = &[OperandSpec::Reg {
    class: RegClass::Ar,
    slices: SLICES_0,
}];
const OPS_3: &[OperandSpec] = &[OperandSpec::Imm {
    codec: FieldCodec::Unsigned,
    slices: SLICES_1,
    scale: 1,
    bias: 0,
    min: 0,
    max: 31,
    is_branch: false,
}];
const OPS_4: &[OperandSpec] = &[OperandSpec::Imm {
    codec: FieldCodec::Signed,
    slices: SLICES_2,
    scale: 1,
    bias: 0,
    min: -8,
    max: 7,
    is_branch: false,
}];
const OPS_5: &[OperandSpec] = &[
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_0,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_2,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
];
const OPS_6: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_0,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
];
const OPS_7: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
];
const OPS_8: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
];
const OPS_9: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_2,
        scale: 1,
        bias: 7,
        min: 7,
        max: 22,
        is_branch: false,
    },
];
const OPS_10: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
];
const OPS_11: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
];
const OPS_12: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::AddiN,
        slices: SLICES_2,
        scale: 1,
        bias: 0,
        min: -1,
        max: 15,
        is_branch: false,
    },
];
const OPS_13: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::MoviN,
        slices: SLICES_4,
        scale: 1,
        bias: 0,
        min: -32,
        max: 95,
        is_branch: false,
    },
];
const OPS_14: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 0,
        min: -128,
        max: 127,
        is_branch: false,
    },
];
const OPS_15: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 256,
        bias: 0,
        min: -32768,
        max: 32512,
        is_branch: false,
    },
];
const OPS_16: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::SlliShift,
        slices: SLICES_6,
        scale: 1,
        bias: 0,
        min: 1,
        max: 31,
        is_branch: false,
    },
];
const OPS_17: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_0,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
];
const OPS_18: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_7,
        scale: 1,
        bias: 0,
        min: 0,
        max: 31,
        is_branch: false,
    },
];
const OPS_19: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_8,
        scale: 1,
        bias: 0,
        min: -2048,
        max: 2047,
        is_branch: false,
    },
];
const OPS_20: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_9,
        scale: 1,
        bias: 0,
        min: 0,
        max: 31,
        is_branch: false,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_10,
        scale: 1,
        bias: 1,
        min: 1,
        max: 16,
        is_branch: false,
    },
];
const OPS_21: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_11,
        scale: 8,
        bias: 0,
        min: 0,
        max: 32760,
        is_branch: false,
    },
];
const OPS_22: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_12,
        scale: 1,
        bias: 0,
        min: 0,
        max: 255,
        is_branch: false,
    },
];
const OPS_23: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_13,
        scale: 1,
        bias: 0,
        min: 0,
        max: 255,
        is_branch: false,
    },
];
const OPS_24: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 1,
        bias: 0,
        min: 0,
        max: 255,
        is_branch: false,
    },
];
const OPS_25: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 2,
        bias: 0,
        min: 0,
        max: 510,
        is_branch: false,
    },
];
const OPS_26: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 4,
        bias: 0,
        min: 0,
        max: 1020,
        is_branch: false,
    },
];
const OPS_27: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_3,
        scale: 4,
        bias: 0,
        min: 0,
        max: 60,
        is_branch: false,
    },
];
const OPS_28: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 4,
        bias: 0,
        min: 0,
        max: 1020,
        is_branch: false,
    },
];
const OPS_29: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_10,
        scale: 16,
        bias: 0,
        min: 0,
        max: 240,
        is_branch: false,
    },
];
const OPS_30: &[OperandSpec] = &[OperandSpec::Imm {
    codec: FieldCodec::Signed,
    slices: SLICES_14,
    scale: 1,
    bias: 4,
    min: -131_068,
    max: 131_075,
    is_branch: true,
}];
const OPS_31: &[OperandSpec] = &[OperandSpec::Imm {
    codec: FieldCodec::Signed,
    slices: SLICES_14,
    scale: 4,
    bias: 4,
    min: -524_284,
    max: 524_288,
    is_branch: true,
}];
const OPS_32: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_11,
        scale: 1,
        bias: 4,
        min: -2044,
        max: 2051,
        is_branch: true,
    },
];
const OPS_33: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_15,
        scale: 1,
        bias: 4,
        min: 4,
        max: 67,
        is_branch: true,
    },
];
const OPS_34: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: -124,
        max: 131,
        is_branch: true,
    },
];
const OPS_35: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::B4Const,
        slices: SLICES_3,
        scale: 1,
        bias: 0,
        min: -1,
        max: 256,
        is_branch: false,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: -124,
        max: 131,
        is_branch: true,
    },
];
const OPS_36: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::B4ConstU,
        slices: SLICES_3,
        scale: 1,
        bias: 0,
        min: 2,
        max: 65536,
        is_branch: false,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: -124,
        max: 131,
        is_branch: true,
    },
];
const OPS_37: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_16,
        scale: 1,
        bias: 0,
        min: 0,
        max: 31,
        is_branch: false,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: -124,
        max: 131,
        is_branch: true,
    },
];
const OPS_38: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: 4,
        max: 259,
        is_branch: true,
    },
];
const OPS_39: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
    OperandSpec::Imm {
        codec: FieldCodec::L32rOffset,
        slices: SLICES_17,
        scale: 4,
        bias: 0,
        min: -262_144,
        max: -4,
        is_branch: false,
    },
];
const OPS_40: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_2,
    },
];
const OPS_41: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
];
const OPS_42: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
];
const OPS_43: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
];
const OPS_44: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_5,
        scale: 4,
        bias: 0,
        min: 0,
        max: 1020,
        is_branch: false,
    },
];
const OPS_45: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
];
const OPS_46: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_2,
    },
];
const OPS_47: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Signed,
        slices: SLICES_5,
        scale: 1,
        bias: 4,
        min: -124,
        max: 131,
        is_branch: true,
    },
];
const OPS_48: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_2,
    },
];
const OPS_49: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_18,
    },
];
const OPS_50: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_2,
    },
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_19,
    },
];
const OPS_51: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_2,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
];
const OPS_52: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
    OperandSpec::Imm {
        codec: FieldCodec::Unsigned,
        slices: SLICES_2,
        scale: 1,
        bias: 0,
        min: 0,
        max: 15,
        is_branch: false,
    },
];
const OPS_53: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Ar,
        slices: SLICES_2,
    },
];
const OPS_54: &[OperandSpec] = &[
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_3,
    },
    OperandSpec::Reg {
        class: RegClass::Fr,
        slices: SLICES_0,
    },
    OperandSpec::Reg {
        class: RegClass::Br,
        slices: SLICES_2,
    },
];

const BYTES_0: &[u8] = &[0xf0, 0x20, 0x00];
const BYTES_1: &[u8] = &[0x80, 0x00, 0x00];
const BYTES_2: &[u8] = &[0x90, 0x00, 0x00];
const BYTES_3: &[u8] = &[0x00, 0x00, 0x00];
const BYTES_4: &[u8] = &[0x00, 0x20, 0x00];
const BYTES_5: &[u8] = &[0x10, 0x20, 0x00];
const BYTES_6: &[u8] = &[0x20, 0x20, 0x00];
const BYTES_7: &[u8] = &[0x30, 0x20, 0x00];
const BYTES_8: &[u8] = &[0xc0, 0x20, 0x00];
const BYTES_9: &[u8] = &[0xd0, 0x20, 0x00];
const BYTES_10: &[u8] = &[0x00, 0x30, 0x00];
const BYTES_11: &[u8] = &[0x00, 0x32, 0x00];
const BYTES_12: &[u8] = &[0x00, 0x34, 0x00];
const BYTES_13: &[u8] = &[0x00, 0x35, 0x00];
const BYTES_14: &[u8] = &[0x00, 0x50, 0x00];
const BYTES_15: &[u8] = &[0x00, 0x51, 0x00];
const BYTES_16: &[u8] = &[0x00, 0x70, 0x00];
const BYTES_17: &[u8] = &[0x3d, 0xf0];
const BYTES_18: &[u8] = &[0x0d, 0xf0];
const BYTES_19: &[u8] = &[0x1d, 0xf0];
const BYTES_20: &[u8] = &[0x6d, 0xf0];
const BYTES_21: &[u8] = &[0xa0, 0x00, 0x00];
const BYTES_22: &[u8] = &[0xc0, 0x00, 0x00];
const BYTES_23: &[u8] = &[0xd0, 0x00, 0x00];
const BYTES_24: &[u8] = &[0xe0, 0x00, 0x00];
const BYTES_25: &[u8] = &[0xf0, 0x00, 0x00];
const BYTES_26: &[u8] = &[0x00, 0x10, 0x40];
const BYTES_27: &[u8] = &[0x00, 0x00, 0x40];
const BYTES_28: &[u8] = &[0x00, 0x20, 0x40];
const BYTES_29: &[u8] = &[0x00, 0x30, 0x40];
const BYTES_30: &[u8] = &[0x00, 0x40, 0x40];
const BYTES_31: &[u8] = &[0x00, 0x80, 0x40];
const BYTES_32: &[u8] = &[0x00, 0x40, 0x00];
const BYTES_33: &[u8] = &[0x2d, 0xf0];
const BYTES_34: &[u8] = &[0x00, 0x60, 0x00];
const BYTES_35: &[u8] = &[0x10, 0x30, 0x00];
const BYTES_36: &[u8] = &[0x00, 0x01, 0x60];
const BYTES_37: &[u8] = &[0x00, 0x00, 0x60];
const BYTES_38: &[u8] = &[0x00, 0xf0, 0x40];
const BYTES_39: &[u8] = &[0x00, 0x10, 0x00];
const BYTES_40: &[u8] = &[0x00, 0x00, 0x23];
const BYTES_41: &[u8] = &[0x0d, 0x00];
const BYTES_42: &[u8] = &[0x00, 0x00, 0xa1];
const BYTES_43: &[u8] = &[0x00, 0x00, 0x91];
const BYTES_44: &[u8] = &[0x00, 0x00, 0xb1];
const BYTES_45: &[u8] = &[0x00, 0x00, 0x80];
const BYTES_46: &[u8] = &[0x00, 0x00, 0xc0];
const BYTES_47: &[u8] = &[0x00, 0x00, 0x90];
const BYTES_48: &[u8] = &[0x00, 0x00, 0xa0];
const BYTES_49: &[u8] = &[0x00, 0x00, 0xb0];
const BYTES_50: &[u8] = &[0x00, 0x00, 0xd0];
const BYTES_51: &[u8] = &[0x00, 0x00, 0xe0];
const BYTES_52: &[u8] = &[0x00, 0x00, 0xf0];
const BYTES_53: &[u8] = &[0x00, 0x00, 0x10];
const BYTES_54: &[u8] = &[0x00, 0x00, 0x20];
const BYTES_55: &[u8] = &[0x00, 0x00, 0x30];
const BYTES_56: &[u8] = &[0x00, 0x00, 0x83];
const BYTES_57: &[u8] = &[0x00, 0x00, 0x93];
const BYTES_58: &[u8] = &[0x00, 0x00, 0xa3];
const BYTES_59: &[u8] = &[0x00, 0x00, 0xb3];
const BYTES_60: &[u8] = &[0x00, 0x00, 0x81];
const BYTES_61: &[u8] = &[0x00, 0x00, 0x82];
const BYTES_62: &[u8] = &[0x00, 0x00, 0xa2];
const BYTES_63: &[u8] = &[0x00, 0x00, 0xb2];
const BYTES_64: &[u8] = &[0x00, 0x00, 0xc2];
const BYTES_65: &[u8] = &[0x00, 0x00, 0xd2];
const BYTES_66: &[u8] = &[0x00, 0x00, 0xe2];
const BYTES_67: &[u8] = &[0x00, 0x00, 0xf2];
const BYTES_68: &[u8] = &[0x00, 0x00, 0x43];
const BYTES_69: &[u8] = &[0x00, 0x00, 0x53];
const BYTES_70: &[u8] = &[0x00, 0x00, 0x63];
const BYTES_71: &[u8] = &[0x00, 0x00, 0x73];
const BYTES_72: &[u8] = &[0x00, 0x00, 0x33];
const BYTES_73: &[u8] = &[0x0a, 0x00];
const BYTES_74: &[u8] = &[0x0b, 0x00];
const BYTES_75: &[u8] = &[0x0c, 0x00];
const BYTES_76: &[u8] = &[0x02, 0xc0, 0x00];
const BYTES_77: &[u8] = &[0x02, 0xd0, 0x00];
const BYTES_78: &[u8] = &[0x00, 0x00, 0x01];
const BYTES_79: &[u8] = &[0x00, 0x00, 0x41];
const BYTES_80: &[u8] = &[0x00, 0x00, 0x21];
const BYTES_81: &[u8] = &[0x02, 0xa0, 0x00];
const BYTES_82: &[u8] = &[0x00, 0x00, 0x04];
const BYTES_83: &[u8] = &[0x36, 0x00, 0x00];
const BYTES_84: &[u8] = &[0x00, 0x00, 0x03];
const BYTES_85: &[u8] = &[0x00, 0x00, 0x13];
const BYTES_86: &[u8] = &[0x00, 0x00, 0x61];
const BYTES_87: &[u8] = &[0x00, 0x00, 0xe3];
const BYTES_88: &[u8] = &[0x00, 0x00, 0xf3];
const BYTES_89: &[u8] = &[0x02, 0x00, 0x00];
const BYTES_90: &[u8] = &[0x02, 0x90, 0x00];
const BYTES_91: &[u8] = &[0x02, 0x10, 0x00];
const BYTES_92: &[u8] = &[0x02, 0x20, 0x00];
const BYTES_93: &[u8] = &[0x02, 0x40, 0x00];
const BYTES_94: &[u8] = &[0x02, 0x50, 0x00];
const BYTES_95: &[u8] = &[0x02, 0x60, 0x00];
const BYTES_96: &[u8] = &[0x02, 0xb0, 0x00];
const BYTES_97: &[u8] = &[0x02, 0xf0, 0x00];
const BYTES_98: &[u8] = &[0x02, 0xe0, 0x00];
const BYTES_99: &[u8] = &[0x08, 0x00];
const BYTES_100: &[u8] = &[0x09, 0x00];
const BYTES_101: &[u8] = &[0x02, 0x70, 0x00];
const BYTES_102: &[u8] = &[0x12, 0x70, 0x00];
const BYTES_103: &[u8] = &[0x22, 0x70, 0x00];
const BYTES_104: &[u8] = &[0x32, 0x70, 0x00];
const BYTES_105: &[u8] = &[0x42, 0x70, 0x00];
const BYTES_106: &[u8] = &[0x52, 0x70, 0x00];
const BYTES_107: &[u8] = &[0x62, 0x70, 0x00];
const BYTES_108: &[u8] = &[0x72, 0x70, 0x00];
const BYTES_109: &[u8] = &[0xc2, 0x70, 0x00];
const BYTES_110: &[u8] = &[0xe2, 0x70, 0x00];
const BYTES_111: &[u8] = &[0xf2, 0x70, 0x00];
const BYTES_112: &[u8] = &[0x82, 0x70, 0x00];
const BYTES_113: &[u8] = &[0x06, 0x00, 0x00];
const BYTES_114: &[u8] = &[0x05, 0x00, 0x00];
const BYTES_115: &[u8] = &[0x15, 0x00, 0x00];
const BYTES_116: &[u8] = &[0x25, 0x00, 0x00];
const BYTES_117: &[u8] = &[0x35, 0x00, 0x00];
const BYTES_118: &[u8] = &[0x16, 0x00, 0x00];
const BYTES_119: &[u8] = &[0x56, 0x00, 0x00];
const BYTES_120: &[u8] = &[0xd6, 0x00, 0x00];
const BYTES_121: &[u8] = &[0x96, 0x00, 0x00];
const BYTES_122: &[u8] = &[0x8c, 0x00];
const BYTES_123: &[u8] = &[0xcc, 0x00];
const BYTES_124: &[u8] = &[0x07, 0x10, 0x00];
const BYTES_125: &[u8] = &[0x07, 0x90, 0x00];
const BYTES_126: &[u8] = &[0x07, 0x20, 0x00];
const BYTES_127: &[u8] = &[0x07, 0xa0, 0x00];
const BYTES_128: &[u8] = &[0x07, 0x30, 0x00];
const BYTES_129: &[u8] = &[0x07, 0xb0, 0x00];
const BYTES_130: &[u8] = &[0x07, 0x40, 0x00];
const BYTES_131: &[u8] = &[0x07, 0xc0, 0x00];
const BYTES_132: &[u8] = &[0x07, 0x80, 0x00];
const BYTES_133: &[u8] = &[0x07, 0x00, 0x00];
const BYTES_134: &[u8] = &[0x07, 0x50, 0x00];
const BYTES_135: &[u8] = &[0x07, 0xd0, 0x00];
const BYTES_136: &[u8] = &[0x26, 0x00, 0x00];
const BYTES_137: &[u8] = &[0x66, 0x00, 0x00];
const BYTES_138: &[u8] = &[0xa6, 0x00, 0x00];
const BYTES_139: &[u8] = &[0xe6, 0x00, 0x00];
const BYTES_140: &[u8] = &[0xb6, 0x00, 0x00];
const BYTES_141: &[u8] = &[0xf6, 0x00, 0x00];
const BYTES_142: &[u8] = &[0x07, 0x60, 0x00];
const BYTES_143: &[u8] = &[0x07, 0xe0, 0x00];
const BYTES_144: &[u8] = &[0x76, 0x80, 0x00];
const BYTES_145: &[u8] = &[0x76, 0x90, 0x00];
const BYTES_146: &[u8] = &[0x76, 0xa0, 0x00];
const BYTES_147: &[u8] = &[0x01, 0x00, 0x00];
const BYTES_148: &[u8] = &[0x00, 0x00, 0x0a];
const BYTES_149: &[u8] = &[0x00, 0x00, 0x1a];
const BYTES_150: &[u8] = &[0x00, 0x00, 0x2a];
const BYTES_151: &[u8] = &[0x00, 0x00, 0x4a];
const BYTES_152: &[u8] = &[0x00, 0x00, 0x5a];
const BYTES_153: &[u8] = &[0x10, 0x00, 0xfa];
const BYTES_154: &[u8] = &[0x60, 0x00, 0xfa];
const BYTES_155: &[u8] = &[0x00, 0x00, 0xfa];
const BYTES_156: &[u8] = &[0x40, 0x00, 0xfa];
const BYTES_157: &[u8] = &[0x50, 0x00, 0xfa];
const BYTES_158: &[u8] = &[0x03, 0x00, 0x00];
const BYTES_159: &[u8] = &[0x03, 0x40, 0x00];
const BYTES_160: &[u8] = &[0x03, 0x80, 0x00];
const BYTES_161: &[u8] = &[0x03, 0xc0, 0x00];
const BYTES_162: &[u8] = &[0x00, 0x00, 0x08];
const BYTES_163: &[u8] = &[0x00, 0x00, 0x48];
const BYTES_164: &[u8] = &[0x00, 0x00, 0x18];
const BYTES_165: &[u8] = &[0x00, 0x00, 0x58];
const BYTES_166: &[u8] = &[0x00, 0x00, 0x1b];
const BYTES_167: &[u8] = &[0x00, 0x00, 0x2b];
const BYTES_168: &[u8] = &[0x00, 0x00, 0x3b];
const BYTES_169: &[u8] = &[0x00, 0x00, 0x4b];
const BYTES_170: &[u8] = &[0x00, 0x00, 0x5b];
const BYTES_171: &[u8] = &[0x00, 0x00, 0x6b];
const BYTES_172: &[u8] = &[0x00, 0x00, 0x7b];
const BYTES_173: &[u8] = &[0x76, 0x10, 0x00];
const BYTES_174: &[u8] = &[0x76, 0x00, 0x00];
const BYTES_175: &[u8] = &[0x00, 0x00, 0x02];
const BYTES_176: &[u8] = &[0x00, 0x00, 0x12];
const BYTES_177: &[u8] = &[0x00, 0x00, 0x22];
const BYTES_178: &[u8] = &[0x00, 0x00, 0x32];
const BYTES_179: &[u8] = &[0x00, 0x00, 0x42];
const BYTES_180: &[u8] = &[0x00, 0x90, 0x00];
const BYTES_181: &[u8] = &[0x00, 0xb0, 0x00];
const BYTES_182: &[u8] = &[0x00, 0x80, 0x00];
const BYTES_183: &[u8] = &[0x00, 0xa0, 0x00];
const BYTES_184: &[u8] = &[0x00, 0x00, 0xca];
const BYTES_185: &[u8] = &[0x00, 0x00, 0xda];
const BYTES_186: &[u8] = &[0x00, 0x00, 0x9a];
const BYTES_187: &[u8] = &[0x00, 0x00, 0xea];
const BYTES_188: &[u8] = &[0x00, 0x00, 0x8a];
const BYTES_189: &[u8] = &[0x00, 0x00, 0xba];
const BYTES_190: &[u8] = &[0x00, 0x00, 0xaa];
const BYTES_191: &[u8] = &[0x00, 0x00, 0x8b];
const BYTES_192: &[u8] = &[0x00, 0x00, 0x9b];
const BYTES_193: &[u8] = &[0x00, 0x00, 0xab];
const BYTES_194: &[u8] = &[0x00, 0x00, 0xbb];
const BYTES_195: &[u8] = &[0x00, 0x00, 0xcb];
const BYTES_196: &[u8] = &[0x00, 0x00, 0xdb];
const BYTES_197: &[u8] = &[0x00, 0x00];
const BYTES_198: &[u8] = &[0x00];

/// All 197 structured Xtensa instruction forms.
pub const FORMS: &[FormDef] = &[
    FormDef {
        opcode: 1,
        mnemonic: "nop",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_20f0,
        operands: OPS_0,
    },
    FormDef {
        opcode: 2,
        mnemonic: "ret",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_0080,
        operands: OPS_0,
    },
    FormDef {
        opcode: 3,
        mnemonic: "retw",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_0090,
        operands: OPS_0,
    },
    FormDef {
        opcode: 4,
        mnemonic: "ill",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_0000,
        operands: OPS_0,
    },
    FormDef {
        opcode: 5,
        mnemonic: "isync",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_2000,
        operands: OPS_0,
    },
    FormDef {
        opcode: 6,
        mnemonic: "rsync",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_2010,
        operands: OPS_0,
    },
    FormDef {
        opcode: 7,
        mnemonic: "esync",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_2020,
        operands: OPS_0,
    },
    FormDef {
        opcode: 8,
        mnemonic: "dsync",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_2030,
        operands: OPS_0,
    },
    FormDef {
        opcode: 9,
        mnemonic: "memw",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_20c0,
        operands: OPS_0,
    },
    FormDef {
        opcode: 10,
        mnemonic: "extw",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_20d0,
        operands: OPS_0,
    },
    FormDef {
        opcode: 11,
        mnemonic: "rfe",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_3000,
        operands: OPS_0,
    },
    FormDef {
        opcode: 12,
        mnemonic: "rfde",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_3200,
        operands: OPS_0,
    },
    FormDef {
        opcode: 13,
        mnemonic: "rfwo",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_3400,
        operands: OPS_0,
    },
    FormDef {
        opcode: 14,
        mnemonic: "rfwu",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_3500,
        operands: OPS_0,
    },
    FormDef {
        opcode: 15,
        mnemonic: "syscall",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_5000,
        operands: OPS_0,
    },
    FormDef {
        opcode: 16,
        mnemonic: "simcall",
        size: 3,
        mask: 0x00ff_ffff,
        value: 0x0000_5100,
        operands: OPS_0,
    },
    FormDef {
        opcode: 17,
        mnemonic: "waiti",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_7000,
        operands: OPS_1,
    },
    FormDef {
        opcode: 18,
        mnemonic: "nop.n",
        size: 2,
        mask: 0x0000_ffff,
        value: 0x0000_f03d,
        operands: OPS_0,
    },
    FormDef {
        opcode: 19,
        mnemonic: "ret.n",
        size: 2,
        mask: 0x0000_ffff,
        value: 0x0000_f00d,
        operands: OPS_0,
    },
    FormDef {
        opcode: 20,
        mnemonic: "retw.n",
        size: 2,
        mask: 0x0000_ffff,
        value: 0x0000_f01d,
        operands: OPS_0,
    },
    FormDef {
        opcode: 21,
        mnemonic: "ill.n",
        size: 2,
        mask: 0x0000_ffff,
        value: 0x0000_f06d,
        operands: OPS_0,
    },
    FormDef {
        opcode: 22,
        mnemonic: "jx",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_00a0,
        operands: OPS_2,
    },
    FormDef {
        opcode: 23,
        mnemonic: "callx0",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_00c0,
        operands: OPS_2,
    },
    FormDef {
        opcode: 24,
        mnemonic: "callx4",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_00d0,
        operands: OPS_2,
    },
    FormDef {
        opcode: 25,
        mnemonic: "callx8",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_00e0,
        operands: OPS_2,
    },
    FormDef {
        opcode: 26,
        mnemonic: "callx12",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_00f0,
        operands: OPS_2,
    },
    FormDef {
        opcode: 27,
        mnemonic: "ssl",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0040_1000,
        operands: OPS_2,
    },
    FormDef {
        opcode: 28,
        mnemonic: "ssr",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0040_0000,
        operands: OPS_2,
    },
    FormDef {
        opcode: 29,
        mnemonic: "ssa8l",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0040_2000,
        operands: OPS_2,
    },
    FormDef {
        opcode: 30,
        mnemonic: "ssa8b",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0040_3000,
        operands: OPS_2,
    },
    FormDef {
        opcode: 31,
        mnemonic: "ssai",
        size: 3,
        mask: 0x00ff_f0ef,
        value: 0x0040_4000,
        operands: OPS_3,
    },
    FormDef {
        opcode: 32,
        mnemonic: "rotw",
        size: 3,
        mask: 0x00ff_ff0f,
        value: 0x0040_8000,
        operands: OPS_4,
    },
    FormDef {
        opcode: 33,
        mnemonic: "break",
        size: 3,
        mask: 0x00ff_f00f,
        value: 0x0000_4000,
        operands: OPS_5,
    },
    FormDef {
        opcode: 34,
        mnemonic: "break.n",
        size: 2,
        mask: 0x0000_f0ff,
        value: 0x0000_f02d,
        operands: OPS_1,
    },
    FormDef {
        opcode: 35,
        mnemonic: "rsil",
        size: 3,
        mask: 0x00ff_f00f,
        value: 0x0000_6000,
        operands: OPS_6,
    },
    FormDef {
        opcode: 36,
        mnemonic: "rfi",
        size: 3,
        mask: 0x00ff_f0ff,
        value: 0x0000_3010,
        operands: OPS_1,
    },
    FormDef {
        opcode: 37,
        mnemonic: "abs",
        size: 3,
        mask: 0x00ff_0f0f,
        value: 0x0060_0100,
        operands: OPS_7,
    },
    FormDef {
        opcode: 38,
        mnemonic: "neg",
        size: 3,
        mask: 0x00ff_0f0f,
        value: 0x0060_0000,
        operands: OPS_7,
    },
    FormDef {
        opcode: 39,
        mnemonic: "nsau",
        size: 3,
        mask: 0x00ff_f00f,
        value: 0x0040_f000,
        operands: OPS_8,
    },
    FormDef {
        opcode: 40,
        mnemonic: "movsp",
        size: 3,
        mask: 0x00ff_f00f,
        value: 0x0000_1000,
        operands: OPS_8,
    },
    FormDef {
        opcode: 41,
        mnemonic: "sext",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0023_0000,
        operands: OPS_9,
    },
    FormDef {
        opcode: 42,
        mnemonic: "mov.n",
        size: 2,
        mask: 0x0000_f00f,
        value: 0x0000_000d,
        operands: OPS_8,
    },
    FormDef {
        opcode: 43,
        mnemonic: "sll",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00a1_0000,
        operands: OPS_10,
    },
    FormDef {
        opcode: 44,
        mnemonic: "srl",
        size: 3,
        mask: 0x00ff_0f0f,
        value: 0x0091_0000,
        operands: OPS_7,
    },
    FormDef {
        opcode: 45,
        mnemonic: "sra",
        size: 3,
        mask: 0x00ff_0f0f,
        value: 0x00b1_0000,
        operands: OPS_7,
    },
    FormDef {
        opcode: 46,
        mnemonic: "add",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0080_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 47,
        mnemonic: "sub",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00c0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 48,
        mnemonic: "addx2",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0090_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 49,
        mnemonic: "addx4",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00a0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 50,
        mnemonic: "addx8",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00b0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 51,
        mnemonic: "subx2",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00d0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 52,
        mnemonic: "subx4",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00e0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 53,
        mnemonic: "subx8",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00f0_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 54,
        mnemonic: "and",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0010_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 55,
        mnemonic: "or",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0020_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 56,
        mnemonic: "xor",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0030_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 57,
        mnemonic: "moveqz",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0083_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 58,
        mnemonic: "movnez",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0093_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 59,
        mnemonic: "movltz",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00a3_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 60,
        mnemonic: "movgez",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00b3_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 61,
        mnemonic: "src",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0081_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 62,
        mnemonic: "mull",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0082_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 63,
        mnemonic: "muluh",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00a2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 64,
        mnemonic: "mulsh",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00b2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 65,
        mnemonic: "quou",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00c2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 66,
        mnemonic: "quos",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00d2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 67,
        mnemonic: "remu",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00e2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 68,
        mnemonic: "rems",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00f2_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 69,
        mnemonic: "min",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0043_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 70,
        mnemonic: "max",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0053_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 71,
        mnemonic: "minu",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0063_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 72,
        mnemonic: "maxu",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0073_0000,
        operands: OPS_11,
    },
    FormDef {
        opcode: 73,
        mnemonic: "clamps",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0033_0000,
        operands: OPS_9,
    },
    FormDef {
        opcode: 74,
        mnemonic: "add.n",
        size: 2,
        mask: 0x0000_000f,
        value: 0x0000_000a,
        operands: OPS_11,
    },
    FormDef {
        opcode: 75,
        mnemonic: "addi.n",
        size: 2,
        mask: 0x0000_000f,
        value: 0x0000_000b,
        operands: OPS_12,
    },
    FormDef {
        opcode: 76,
        mnemonic: "movi.n",
        size: 2,
        mask: 0x0000_008f,
        value: 0x0000_000c,
        operands: OPS_13,
    },
    FormDef {
        opcode: 77,
        mnemonic: "addi",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_c002,
        operands: OPS_14,
    },
    FormDef {
        opcode: 78,
        mnemonic: "addmi",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_d002,
        operands: OPS_15,
    },
    FormDef {
        opcode: 79,
        mnemonic: "slli",
        size: 3,
        mask: 0x00ef_000f,
        value: 0x0001_0000,
        operands: OPS_16,
    },
    FormDef {
        opcode: 80,
        mnemonic: "srli",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0041_0000,
        operands: OPS_17,
    },
    FormDef {
        opcode: 81,
        mnemonic: "srai",
        size: 3,
        mask: 0x00ef_000f,
        value: 0x0021_0000,
        operands: OPS_18,
    },
    FormDef {
        opcode: 82,
        mnemonic: "movi",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_a002,
        operands: OPS_19,
    },
    FormDef {
        opcode: 83,
        mnemonic: "extui",
        size: 3,
        mask: 0x000e_000f,
        value: 0x0004_0000,
        operands: OPS_20,
    },
    FormDef {
        opcode: 84,
        mnemonic: "entry",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0036,
        operands: OPS_21,
    },
    FormDef {
        opcode: 85,
        mnemonic: "rsr",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0003_0000,
        operands: OPS_22,
    },
    FormDef {
        opcode: 86,
        mnemonic: "wsr",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0013_0000,
        operands: OPS_22,
    },
    FormDef {
        opcode: 87,
        mnemonic: "xsr",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0061_0000,
        operands: OPS_22,
    },
    FormDef {
        opcode: 88,
        mnemonic: "rur",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00e3_0000,
        operands: OPS_23,
    },
    FormDef {
        opcode: 89,
        mnemonic: "wur",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00f3_0000,
        operands: OPS_22,
    },
    FormDef {
        opcode: 90,
        mnemonic: "l8ui",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_0002,
        operands: OPS_24,
    },
    FormDef {
        opcode: 91,
        mnemonic: "l16si",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_9002,
        operands: OPS_25,
    },
    FormDef {
        opcode: 92,
        mnemonic: "l16ui",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_1002,
        operands: OPS_25,
    },
    FormDef {
        opcode: 93,
        mnemonic: "l32i",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_2002,
        operands: OPS_26,
    },
    FormDef {
        opcode: 94,
        mnemonic: "s8i",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_4002,
        operands: OPS_24,
    },
    FormDef {
        opcode: 95,
        mnemonic: "s16i",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_5002,
        operands: OPS_25,
    },
    FormDef {
        opcode: 96,
        mnemonic: "s32i",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_6002,
        operands: OPS_26,
    },
    FormDef {
        opcode: 97,
        mnemonic: "l32ai",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_b002,
        operands: OPS_26,
    },
    FormDef {
        opcode: 98,
        mnemonic: "s32ri",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_f002,
        operands: OPS_26,
    },
    FormDef {
        opcode: 99,
        mnemonic: "s32c1i",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_e002,
        operands: OPS_26,
    },
    FormDef {
        opcode: 100,
        mnemonic: "l32i.n",
        size: 2,
        mask: 0x0000_000f,
        value: 0x0000_0008,
        operands: OPS_27,
    },
    FormDef {
        opcode: 101,
        mnemonic: "s32i.n",
        size: 2,
        mask: 0x0000_000f,
        value: 0x0000_0009,
        operands: OPS_27,
    },
    FormDef {
        opcode: 102,
        mnemonic: "dpfr",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7002,
        operands: OPS_28,
    },
    FormDef {
        opcode: 103,
        mnemonic: "dpfw",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7012,
        operands: OPS_28,
    },
    FormDef {
        opcode: 104,
        mnemonic: "dpfro",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7022,
        operands: OPS_28,
    },
    FormDef {
        opcode: 105,
        mnemonic: "dpfwo",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7032,
        operands: OPS_28,
    },
    FormDef {
        opcode: 106,
        mnemonic: "dhwb",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7042,
        operands: OPS_28,
    },
    FormDef {
        opcode: 107,
        mnemonic: "dhwbi",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7052,
        operands: OPS_28,
    },
    FormDef {
        opcode: 108,
        mnemonic: "dhi",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7062,
        operands: OPS_28,
    },
    FormDef {
        opcode: 109,
        mnemonic: "dii",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_7072,
        operands: OPS_28,
    },
    FormDef {
        opcode: 110,
        mnemonic: "ipf",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_70c2,
        operands: OPS_28,
    },
    FormDef {
        opcode: 111,
        mnemonic: "ihi",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_70e2,
        operands: OPS_28,
    },
    FormDef {
        opcode: 112,
        mnemonic: "iii",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_70f2,
        operands: OPS_28,
    },
    FormDef {
        opcode: 113,
        mnemonic: "dpfl",
        size: 3,
        mask: 0x000f_f0ff,
        value: 0x0000_7082,
        operands: OPS_29,
    },
    FormDef {
        opcode: 114,
        mnemonic: "j",
        size: 3,
        mask: 0x0000_003f,
        value: 0x0000_0006,
        operands: OPS_30,
    },
    FormDef {
        opcode: 115,
        mnemonic: "call0",
        size: 3,
        mask: 0x0000_003f,
        value: 0x0000_0005,
        operands: OPS_31,
    },
    FormDef {
        opcode: 116,
        mnemonic: "call4",
        size: 3,
        mask: 0x0000_003f,
        value: 0x0000_0015,
        operands: OPS_31,
    },
    FormDef {
        opcode: 117,
        mnemonic: "call8",
        size: 3,
        mask: 0x0000_003f,
        value: 0x0000_0025,
        operands: OPS_31,
    },
    FormDef {
        opcode: 118,
        mnemonic: "call12",
        size: 3,
        mask: 0x0000_003f,
        value: 0x0000_0035,
        operands: OPS_31,
    },
    FormDef {
        opcode: 119,
        mnemonic: "beqz",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0016,
        operands: OPS_32,
    },
    FormDef {
        opcode: 120,
        mnemonic: "bnez",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0056,
        operands: OPS_32,
    },
    FormDef {
        opcode: 121,
        mnemonic: "bgez",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_00d6,
        operands: OPS_32,
    },
    FormDef {
        opcode: 122,
        mnemonic: "bltz",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0096,
        operands: OPS_32,
    },
    FormDef {
        opcode: 123,
        mnemonic: "beqz.n",
        size: 2,
        mask: 0x0000_00cf,
        value: 0x0000_008c,
        operands: OPS_33,
    },
    FormDef {
        opcode: 124,
        mnemonic: "bnez.n",
        size: 2,
        mask: 0x0000_00cf,
        value: 0x0000_00cc,
        operands: OPS_33,
    },
    FormDef {
        opcode: 125,
        mnemonic: "beq",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_1007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 126,
        mnemonic: "bne",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_9007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 127,
        mnemonic: "blt",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_2007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 128,
        mnemonic: "bge",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_a007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 129,
        mnemonic: "bltu",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_3007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 130,
        mnemonic: "bgeu",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_b007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 131,
        mnemonic: "ball",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_4007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 132,
        mnemonic: "bnall",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_c007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 133,
        mnemonic: "bany",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_8007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 134,
        mnemonic: "bnone",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_0007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 135,
        mnemonic: "bbc",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_5007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 136,
        mnemonic: "bbs",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_d007,
        operands: OPS_34,
    },
    FormDef {
        opcode: 137,
        mnemonic: "beqi",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0026,
        operands: OPS_35,
    },
    FormDef {
        opcode: 138,
        mnemonic: "bnei",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_0066,
        operands: OPS_35,
    },
    FormDef {
        opcode: 139,
        mnemonic: "blti",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_00a6,
        operands: OPS_35,
    },
    FormDef {
        opcode: 140,
        mnemonic: "bgei",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_00e6,
        operands: OPS_35,
    },
    FormDef {
        opcode: 141,
        mnemonic: "bltui",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_00b6,
        operands: OPS_36,
    },
    FormDef {
        opcode: 142,
        mnemonic: "bgeui",
        size: 3,
        mask: 0x0000_00ff,
        value: 0x0000_00f6,
        operands: OPS_36,
    },
    FormDef {
        opcode: 143,
        mnemonic: "bbci",
        size: 3,
        mask: 0x0000_e00f,
        value: 0x0000_6007,
        operands: OPS_37,
    },
    FormDef {
        opcode: 144,
        mnemonic: "bbsi",
        size: 3,
        mask: 0x0000_e00f,
        value: 0x0000_e007,
        operands: OPS_37,
    },
    FormDef {
        opcode: 145,
        mnemonic: "loop",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_8076,
        operands: OPS_38,
    },
    FormDef {
        opcode: 146,
        mnemonic: "loopnez",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_9076,
        operands: OPS_38,
    },
    FormDef {
        opcode: 147,
        mnemonic: "loopgtz",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_a076,
        operands: OPS_38,
    },
    FormDef {
        opcode: 148,
        mnemonic: "l32r",
        size: 3,
        mask: 0x0000_000f,
        value: 0x0000_0001,
        operands: OPS_39,
    },
    FormDef {
        opcode: 149,
        mnemonic: "add.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x000a_0000,
        operands: OPS_40,
    },
    FormDef {
        opcode: 150,
        mnemonic: "sub.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x001a_0000,
        operands: OPS_40,
    },
    FormDef {
        opcode: 151,
        mnemonic: "mul.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x002a_0000,
        operands: OPS_40,
    },
    FormDef {
        opcode: 152,
        mnemonic: "madd.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x004a_0000,
        operands: OPS_40,
    },
    FormDef {
        opcode: 153,
        mnemonic: "msub.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x005a_0000,
        operands: OPS_40,
    },
    FormDef {
        opcode: 154,
        mnemonic: "abs.s",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00fa_0010,
        operands: OPS_41,
    },
    FormDef {
        opcode: 155,
        mnemonic: "neg.s",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00fa_0060,
        operands: OPS_41,
    },
    FormDef {
        opcode: 156,
        mnemonic: "mov.s",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00fa_0000,
        operands: OPS_41,
    },
    FormDef {
        opcode: 157,
        mnemonic: "rfr",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00fa_0040,
        operands: OPS_42,
    },
    FormDef {
        opcode: 158,
        mnemonic: "wfr",
        size: 3,
        mask: 0x00ff_00ff,
        value: 0x00fa_0050,
        operands: OPS_43,
    },
    FormDef {
        opcode: 159,
        mnemonic: "lsi",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_0003,
        operands: OPS_44,
    },
    FormDef {
        opcode: 160,
        mnemonic: "ssi",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_4003,
        operands: OPS_44,
    },
    FormDef {
        opcode: 161,
        mnemonic: "lsiu",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_8003,
        operands: OPS_44,
    },
    FormDef {
        opcode: 162,
        mnemonic: "ssiu",
        size: 3,
        mask: 0x0000_f00f,
        value: 0x0000_c003,
        operands: OPS_44,
    },
    FormDef {
        opcode: 163,
        mnemonic: "lsx",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0008_0000,
        operands: OPS_45,
    },
    FormDef {
        opcode: 164,
        mnemonic: "ssx",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0048_0000,
        operands: OPS_45,
    },
    FormDef {
        opcode: 165,
        mnemonic: "lsxu",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0018_0000,
        operands: OPS_45,
    },
    FormDef {
        opcode: 166,
        mnemonic: "ssxu",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0058_0000,
        operands: OPS_45,
    },
    FormDef {
        opcode: 167,
        mnemonic: "un.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x001b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 168,
        mnemonic: "oeq.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x002b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 169,
        mnemonic: "ueq.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x003b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 170,
        mnemonic: "olt.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x004b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 171,
        mnemonic: "ult.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x005b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 172,
        mnemonic: "ole.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x006b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 173,
        mnemonic: "ule.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x007b_0000,
        operands: OPS_46,
    },
    FormDef {
        opcode: 174,
        mnemonic: "bt",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_1076,
        operands: OPS_47,
    },
    FormDef {
        opcode: 175,
        mnemonic: "bf",
        size: 3,
        mask: 0x0000_f0ff,
        value: 0x0000_0076,
        operands: OPS_47,
    },
    FormDef {
        opcode: 176,
        mnemonic: "andb",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0002_0000,
        operands: OPS_48,
    },
    FormDef {
        opcode: 177,
        mnemonic: "andbc",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0012_0000,
        operands: OPS_48,
    },
    FormDef {
        opcode: 178,
        mnemonic: "orb",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0022_0000,
        operands: OPS_48,
    },
    FormDef {
        opcode: 179,
        mnemonic: "orbc",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0032_0000,
        operands: OPS_48,
    },
    FormDef {
        opcode: 180,
        mnemonic: "xorb",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x0042_0000,
        operands: OPS_48,
    },
    FormDef {
        opcode: 181,
        mnemonic: "all4",
        size: 3,
        mask: 0x00ff_f30f,
        value: 0x0000_9000,
        operands: OPS_49,
    },
    FormDef {
        opcode: 182,
        mnemonic: "all8",
        size: 3,
        mask: 0x00ff_f70f,
        value: 0x0000_b000,
        operands: OPS_50,
    },
    FormDef {
        opcode: 183,
        mnemonic: "any4",
        size: 3,
        mask: 0x00ff_f30f,
        value: 0x0000_8000,
        operands: OPS_49,
    },
    FormDef {
        opcode: 184,
        mnemonic: "any8",
        size: 3,
        mask: 0x00ff_f70f,
        value: 0x0000_a000,
        operands: OPS_50,
    },
    FormDef {
        opcode: 185,
        mnemonic: "float.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00ca_0000,
        operands: OPS_51,
    },
    FormDef {
        opcode: 186,
        mnemonic: "ufloat.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00da_0000,
        operands: OPS_51,
    },
    FormDef {
        opcode: 187,
        mnemonic: "trunc.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x009a_0000,
        operands: OPS_52,
    },
    FormDef {
        opcode: 188,
        mnemonic: "utrunc.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00ea_0000,
        operands: OPS_52,
    },
    FormDef {
        opcode: 189,
        mnemonic: "round.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x008a_0000,
        operands: OPS_52,
    },
    FormDef {
        opcode: 190,
        mnemonic: "ceil.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00ba_0000,
        operands: OPS_52,
    },
    FormDef {
        opcode: 191,
        mnemonic: "floor.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00aa_0000,
        operands: OPS_52,
    },
    FormDef {
        opcode: 192,
        mnemonic: "moveqz.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x008b_0000,
        operands: OPS_53,
    },
    FormDef {
        opcode: 193,
        mnemonic: "movnez.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x009b_0000,
        operands: OPS_53,
    },
    FormDef {
        opcode: 194,
        mnemonic: "movltz.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00ab_0000,
        operands: OPS_53,
    },
    FormDef {
        opcode: 195,
        mnemonic: "movgez.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00bb_0000,
        operands: OPS_53,
    },
    FormDef {
        opcode: 196,
        mnemonic: "movf.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00cb_0000,
        operands: OPS_54,
    },
    FormDef {
        opcode: 197,
        mnemonic: "movt.s",
        size: 3,
        mask: 0x00ff_000f,
        value: 0x00db_0000,
        operands: OPS_54,
    },
];

/// Static seed-table definitions for all 200 Xtensa forms (197 structured + 3 raw).
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: KINDS_0,
        little: BYTES_0,
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "ret",
        operands: KINDS_0,
        little: BYTES_1,
        big: None,
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "retw",
        operands: KINDS_0,
        little: BYTES_2,
        big: None,
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "ill",
        operands: KINDS_0,
        little: BYTES_3,
        big: None,
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "isync",
        operands: KINDS_0,
        little: BYTES_4,
        big: None,
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "rsync",
        operands: KINDS_0,
        little: BYTES_5,
        big: None,
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "esync",
        operands: KINDS_0,
        little: BYTES_6,
        big: None,
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "dsync",
        operands: KINDS_0,
        little: BYTES_7,
        big: None,
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "memw",
        operands: KINDS_0,
        little: BYTES_8,
        big: None,
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "extw",
        operands: KINDS_0,
        little: BYTES_9,
        big: None,
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "rfe",
        operands: KINDS_0,
        little: BYTES_10,
        big: None,
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "rfde",
        operands: KINDS_0,
        little: BYTES_11,
        big: None,
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "rfwo",
        operands: KINDS_0,
        little: BYTES_12,
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "rfwu",
        operands: KINDS_0,
        little: BYTES_13,
        big: None,
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "syscall",
        operands: KINDS_0,
        little: BYTES_14,
        big: None,
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "simcall",
        operands: KINDS_0,
        little: BYTES_15,
        big: None,
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "waiti",
        operands: KINDS_1,
        little: BYTES_16,
        big: None,
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "nop.n",
        operands: KINDS_0,
        little: BYTES_17,
        big: None,
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "ret.n",
        operands: KINDS_0,
        little: BYTES_18,
        big: None,
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "retw.n",
        operands: KINDS_0,
        little: BYTES_19,
        big: None,
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "ill.n",
        operands: KINDS_0,
        little: BYTES_20,
        big: None,
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "jx",
        operands: KINDS_2,
        little: BYTES_21,
        big: None,
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "callx0",
        operands: KINDS_2,
        little: BYTES_22,
        big: None,
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "callx4",
        operands: KINDS_2,
        little: BYTES_23,
        big: None,
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "callx8",
        operands: KINDS_2,
        little: BYTES_24,
        big: None,
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "callx12",
        operands: KINDS_2,
        little: BYTES_25,
        big: None,
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "ssl",
        operands: KINDS_2,
        little: BYTES_26,
        big: None,
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "ssr",
        operands: KINDS_2,
        little: BYTES_27,
        big: None,
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "ssa8l",
        operands: KINDS_2,
        little: BYTES_28,
        big: None,
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "ssa8b",
        operands: KINDS_2,
        little: BYTES_29,
        big: None,
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "ssai",
        operands: KINDS_1,
        little: BYTES_30,
        big: None,
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "rotw",
        operands: KINDS_1,
        little: BYTES_31,
        big: None,
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "break",
        operands: KINDS_3,
        little: BYTES_32,
        big: None,
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "break.n",
        operands: KINDS_1,
        little: BYTES_33,
        big: None,
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "rsil",
        operands: KINDS_4,
        little: BYTES_34,
        big: None,
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "rfi",
        operands: KINDS_1,
        little: BYTES_35,
        big: None,
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "abs",
        operands: KINDS_5,
        little: BYTES_36,
        big: None,
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "neg",
        operands: KINDS_5,
        little: BYTES_37,
        big: None,
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "nsau",
        operands: KINDS_5,
        little: BYTES_38,
        big: None,
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "movsp",
        operands: KINDS_5,
        little: BYTES_39,
        big: None,
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "sext",
        operands: KINDS_6,
        little: BYTES_40,
        big: None,
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "mov.n",
        operands: KINDS_5,
        little: BYTES_41,
        big: None,
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "sll",
        operands: KINDS_5,
        little: BYTES_42,
        big: None,
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "srl",
        operands: KINDS_5,
        little: BYTES_43,
        big: None,
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "sra",
        operands: KINDS_5,
        little: BYTES_44,
        big: None,
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "add",
        operands: KINDS_7,
        little: BYTES_45,
        big: None,
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "sub",
        operands: KINDS_7,
        little: BYTES_46,
        big: None,
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "addx2",
        operands: KINDS_7,
        little: BYTES_47,
        big: None,
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "addx4",
        operands: KINDS_7,
        little: BYTES_48,
        big: None,
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "addx8",
        operands: KINDS_7,
        little: BYTES_49,
        big: None,
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "subx2",
        operands: KINDS_7,
        little: BYTES_50,
        big: None,
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "subx4",
        operands: KINDS_7,
        little: BYTES_51,
        big: None,
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "subx8",
        operands: KINDS_7,
        little: BYTES_52,
        big: None,
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "and",
        operands: KINDS_7,
        little: BYTES_53,
        big: None,
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "or",
        operands: KINDS_7,
        little: BYTES_54,
        big: None,
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "xor",
        operands: KINDS_7,
        little: BYTES_55,
        big: None,
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "moveqz",
        operands: KINDS_7,
        little: BYTES_56,
        big: None,
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "movnez",
        operands: KINDS_7,
        little: BYTES_57,
        big: None,
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "movltz",
        operands: KINDS_7,
        little: BYTES_58,
        big: None,
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "movgez",
        operands: KINDS_7,
        little: BYTES_59,
        big: None,
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "src",
        operands: KINDS_7,
        little: BYTES_60,
        big: None,
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "mull",
        operands: KINDS_7,
        little: BYTES_61,
        big: None,
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "muluh",
        operands: KINDS_7,
        little: BYTES_62,
        big: None,
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "mulsh",
        operands: KINDS_7,
        little: BYTES_63,
        big: None,
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "quou",
        operands: KINDS_7,
        little: BYTES_64,
        big: None,
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "quos",
        operands: KINDS_7,
        little: BYTES_65,
        big: None,
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "remu",
        operands: KINDS_7,
        little: BYTES_66,
        big: None,
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "rems",
        operands: KINDS_7,
        little: BYTES_67,
        big: None,
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "min",
        operands: KINDS_7,
        little: BYTES_68,
        big: None,
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "max",
        operands: KINDS_7,
        little: BYTES_69,
        big: None,
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "minu",
        operands: KINDS_7,
        little: BYTES_70,
        big: None,
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "maxu",
        operands: KINDS_7,
        little: BYTES_71,
        big: None,
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "clamps",
        operands: KINDS_6,
        little: BYTES_72,
        big: None,
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "add.n",
        operands: KINDS_7,
        little: BYTES_73,
        big: None,
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "addi.n",
        operands: KINDS_6,
        little: BYTES_74,
        big: None,
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "movi.n",
        operands: KINDS_4,
        little: BYTES_75,
        big: None,
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "addi",
        operands: KINDS_6,
        little: BYTES_76,
        big: None,
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "addmi",
        operands: KINDS_6,
        little: BYTES_77,
        big: None,
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "slli",
        operands: KINDS_6,
        little: BYTES_78,
        big: None,
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "srli",
        operands: KINDS_6,
        little: BYTES_79,
        big: None,
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "srai",
        operands: KINDS_6,
        little: BYTES_80,
        big: None,
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "movi",
        operands: KINDS_4,
        little: BYTES_81,
        big: None,
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "extui",
        operands: KINDS_8,
        little: BYTES_82,
        big: None,
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "entry",
        operands: KINDS_4,
        little: BYTES_83,
        big: None,
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "rsr",
        operands: KINDS_4,
        little: BYTES_84,
        big: None,
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "wsr",
        operands: KINDS_4,
        little: BYTES_85,
        big: None,
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "xsr",
        operands: KINDS_4,
        little: BYTES_86,
        big: None,
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "rur",
        operands: KINDS_4,
        little: BYTES_87,
        big: None,
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "wur",
        operands: KINDS_4,
        little: BYTES_88,
        big: None,
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "l8ui",
        operands: KINDS_6,
        little: BYTES_89,
        big: None,
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "l16si",
        operands: KINDS_6,
        little: BYTES_90,
        big: None,
    },
    StaticInstructionDef {
        opcode: 92,
        mnemonic: "l16ui",
        operands: KINDS_6,
        little: BYTES_91,
        big: None,
    },
    StaticInstructionDef {
        opcode: 93,
        mnemonic: "l32i",
        operands: KINDS_6,
        little: BYTES_92,
        big: None,
    },
    StaticInstructionDef {
        opcode: 94,
        mnemonic: "s8i",
        operands: KINDS_6,
        little: BYTES_93,
        big: None,
    },
    StaticInstructionDef {
        opcode: 95,
        mnemonic: "s16i",
        operands: KINDS_6,
        little: BYTES_94,
        big: None,
    },
    StaticInstructionDef {
        opcode: 96,
        mnemonic: "s32i",
        operands: KINDS_6,
        little: BYTES_95,
        big: None,
    },
    StaticInstructionDef {
        opcode: 97,
        mnemonic: "l32ai",
        operands: KINDS_6,
        little: BYTES_96,
        big: None,
    },
    StaticInstructionDef {
        opcode: 98,
        mnemonic: "s32ri",
        operands: KINDS_6,
        little: BYTES_97,
        big: None,
    },
    StaticInstructionDef {
        opcode: 99,
        mnemonic: "s32c1i",
        operands: KINDS_6,
        little: BYTES_98,
        big: None,
    },
    StaticInstructionDef {
        opcode: 100,
        mnemonic: "l32i.n",
        operands: KINDS_6,
        little: BYTES_99,
        big: None,
    },
    StaticInstructionDef {
        opcode: 101,
        mnemonic: "s32i.n",
        operands: KINDS_6,
        little: BYTES_100,
        big: None,
    },
    StaticInstructionDef {
        opcode: 102,
        mnemonic: "dpfr",
        operands: KINDS_4,
        little: BYTES_101,
        big: None,
    },
    StaticInstructionDef {
        opcode: 103,
        mnemonic: "dpfw",
        operands: KINDS_4,
        little: BYTES_102,
        big: None,
    },
    StaticInstructionDef {
        opcode: 104,
        mnemonic: "dpfro",
        operands: KINDS_4,
        little: BYTES_103,
        big: None,
    },
    StaticInstructionDef {
        opcode: 105,
        mnemonic: "dpfwo",
        operands: KINDS_4,
        little: BYTES_104,
        big: None,
    },
    StaticInstructionDef {
        opcode: 106,
        mnemonic: "dhwb",
        operands: KINDS_4,
        little: BYTES_105,
        big: None,
    },
    StaticInstructionDef {
        opcode: 107,
        mnemonic: "dhwbi",
        operands: KINDS_4,
        little: BYTES_106,
        big: None,
    },
    StaticInstructionDef {
        opcode: 108,
        mnemonic: "dhi",
        operands: KINDS_4,
        little: BYTES_107,
        big: None,
    },
    StaticInstructionDef {
        opcode: 109,
        mnemonic: "dii",
        operands: KINDS_4,
        little: BYTES_108,
        big: None,
    },
    StaticInstructionDef {
        opcode: 110,
        mnemonic: "ipf",
        operands: KINDS_4,
        little: BYTES_109,
        big: None,
    },
    StaticInstructionDef {
        opcode: 111,
        mnemonic: "ihi",
        operands: KINDS_4,
        little: BYTES_110,
        big: None,
    },
    StaticInstructionDef {
        opcode: 112,
        mnemonic: "iii",
        operands: KINDS_4,
        little: BYTES_111,
        big: None,
    },
    StaticInstructionDef {
        opcode: 113,
        mnemonic: "dpfl",
        operands: KINDS_4,
        little: BYTES_112,
        big: None,
    },
    StaticInstructionDef {
        opcode: 114,
        mnemonic: "j",
        operands: KINDS_9,
        little: BYTES_113,
        big: None,
    },
    StaticInstructionDef {
        opcode: 115,
        mnemonic: "call0",
        operands: KINDS_9,
        little: BYTES_114,
        big: None,
    },
    StaticInstructionDef {
        opcode: 116,
        mnemonic: "call4",
        operands: KINDS_9,
        little: BYTES_115,
        big: None,
    },
    StaticInstructionDef {
        opcode: 117,
        mnemonic: "call8",
        operands: KINDS_9,
        little: BYTES_116,
        big: None,
    },
    StaticInstructionDef {
        opcode: 118,
        mnemonic: "call12",
        operands: KINDS_9,
        little: BYTES_117,
        big: None,
    },
    StaticInstructionDef {
        opcode: 119,
        mnemonic: "beqz",
        operands: KINDS_10,
        little: BYTES_118,
        big: None,
    },
    StaticInstructionDef {
        opcode: 120,
        mnemonic: "bnez",
        operands: KINDS_10,
        little: BYTES_119,
        big: None,
    },
    StaticInstructionDef {
        opcode: 121,
        mnemonic: "bgez",
        operands: KINDS_10,
        little: BYTES_120,
        big: None,
    },
    StaticInstructionDef {
        opcode: 122,
        mnemonic: "bltz",
        operands: KINDS_10,
        little: BYTES_121,
        big: None,
    },
    StaticInstructionDef {
        opcode: 123,
        mnemonic: "beqz.n",
        operands: KINDS_10,
        little: BYTES_122,
        big: None,
    },
    StaticInstructionDef {
        opcode: 124,
        mnemonic: "bnez.n",
        operands: KINDS_10,
        little: BYTES_123,
        big: None,
    },
    StaticInstructionDef {
        opcode: 125,
        mnemonic: "beq",
        operands: KINDS_11,
        little: BYTES_124,
        big: None,
    },
    StaticInstructionDef {
        opcode: 126,
        mnemonic: "bne",
        operands: KINDS_11,
        little: BYTES_125,
        big: None,
    },
    StaticInstructionDef {
        opcode: 127,
        mnemonic: "blt",
        operands: KINDS_11,
        little: BYTES_126,
        big: None,
    },
    StaticInstructionDef {
        opcode: 128,
        mnemonic: "bge",
        operands: KINDS_11,
        little: BYTES_127,
        big: None,
    },
    StaticInstructionDef {
        opcode: 129,
        mnemonic: "bltu",
        operands: KINDS_11,
        little: BYTES_128,
        big: None,
    },
    StaticInstructionDef {
        opcode: 130,
        mnemonic: "bgeu",
        operands: KINDS_11,
        little: BYTES_129,
        big: None,
    },
    StaticInstructionDef {
        opcode: 131,
        mnemonic: "ball",
        operands: KINDS_11,
        little: BYTES_130,
        big: None,
    },
    StaticInstructionDef {
        opcode: 132,
        mnemonic: "bnall",
        operands: KINDS_11,
        little: BYTES_131,
        big: None,
    },
    StaticInstructionDef {
        opcode: 133,
        mnemonic: "bany",
        operands: KINDS_11,
        little: BYTES_132,
        big: None,
    },
    StaticInstructionDef {
        opcode: 134,
        mnemonic: "bnone",
        operands: KINDS_11,
        little: BYTES_133,
        big: None,
    },
    StaticInstructionDef {
        opcode: 135,
        mnemonic: "bbc",
        operands: KINDS_11,
        little: BYTES_134,
        big: None,
    },
    StaticInstructionDef {
        opcode: 136,
        mnemonic: "bbs",
        operands: KINDS_11,
        little: BYTES_135,
        big: None,
    },
    StaticInstructionDef {
        opcode: 137,
        mnemonic: "beqi",
        operands: KINDS_12,
        little: BYTES_136,
        big: None,
    },
    StaticInstructionDef {
        opcode: 138,
        mnemonic: "bnei",
        operands: KINDS_12,
        little: BYTES_137,
        big: None,
    },
    StaticInstructionDef {
        opcode: 139,
        mnemonic: "blti",
        operands: KINDS_12,
        little: BYTES_138,
        big: None,
    },
    StaticInstructionDef {
        opcode: 140,
        mnemonic: "bgei",
        operands: KINDS_12,
        little: BYTES_139,
        big: None,
    },
    StaticInstructionDef {
        opcode: 141,
        mnemonic: "bltui",
        operands: KINDS_12,
        little: BYTES_140,
        big: None,
    },
    StaticInstructionDef {
        opcode: 142,
        mnemonic: "bgeui",
        operands: KINDS_12,
        little: BYTES_141,
        big: None,
    },
    StaticInstructionDef {
        opcode: 143,
        mnemonic: "bbci",
        operands: KINDS_12,
        little: BYTES_142,
        big: None,
    },
    StaticInstructionDef {
        opcode: 144,
        mnemonic: "bbsi",
        operands: KINDS_12,
        little: BYTES_143,
        big: None,
    },
    StaticInstructionDef {
        opcode: 145,
        mnemonic: "loop",
        operands: KINDS_10,
        little: BYTES_144,
        big: None,
    },
    StaticInstructionDef {
        opcode: 146,
        mnemonic: "loopnez",
        operands: KINDS_10,
        little: BYTES_145,
        big: None,
    },
    StaticInstructionDef {
        opcode: 147,
        mnemonic: "loopgtz",
        operands: KINDS_10,
        little: BYTES_146,
        big: None,
    },
    StaticInstructionDef {
        opcode: 148,
        mnemonic: "l32r",
        operands: KINDS_4,
        little: BYTES_147,
        big: None,
    },
    StaticInstructionDef {
        opcode: 149,
        mnemonic: "add.s",
        operands: KINDS_7,
        little: BYTES_148,
        big: None,
    },
    StaticInstructionDef {
        opcode: 150,
        mnemonic: "sub.s",
        operands: KINDS_7,
        little: BYTES_149,
        big: None,
    },
    StaticInstructionDef {
        opcode: 151,
        mnemonic: "mul.s",
        operands: KINDS_7,
        little: BYTES_150,
        big: None,
    },
    StaticInstructionDef {
        opcode: 152,
        mnemonic: "madd.s",
        operands: KINDS_7,
        little: BYTES_151,
        big: None,
    },
    StaticInstructionDef {
        opcode: 153,
        mnemonic: "msub.s",
        operands: KINDS_7,
        little: BYTES_152,
        big: None,
    },
    StaticInstructionDef {
        opcode: 154,
        mnemonic: "abs.s",
        operands: KINDS_5,
        little: BYTES_153,
        big: None,
    },
    StaticInstructionDef {
        opcode: 155,
        mnemonic: "neg.s",
        operands: KINDS_5,
        little: BYTES_154,
        big: None,
    },
    StaticInstructionDef {
        opcode: 156,
        mnemonic: "mov.s",
        operands: KINDS_5,
        little: BYTES_155,
        big: None,
    },
    StaticInstructionDef {
        opcode: 157,
        mnemonic: "rfr",
        operands: KINDS_5,
        little: BYTES_156,
        big: None,
    },
    StaticInstructionDef {
        opcode: 158,
        mnemonic: "wfr",
        operands: KINDS_5,
        little: BYTES_157,
        big: None,
    },
    StaticInstructionDef {
        opcode: 159,
        mnemonic: "lsi",
        operands: KINDS_6,
        little: BYTES_158,
        big: None,
    },
    StaticInstructionDef {
        opcode: 160,
        mnemonic: "ssi",
        operands: KINDS_6,
        little: BYTES_159,
        big: None,
    },
    StaticInstructionDef {
        opcode: 161,
        mnemonic: "lsiu",
        operands: KINDS_6,
        little: BYTES_160,
        big: None,
    },
    StaticInstructionDef {
        opcode: 162,
        mnemonic: "ssiu",
        operands: KINDS_6,
        little: BYTES_161,
        big: None,
    },
    StaticInstructionDef {
        opcode: 163,
        mnemonic: "lsx",
        operands: KINDS_7,
        little: BYTES_162,
        big: None,
    },
    StaticInstructionDef {
        opcode: 164,
        mnemonic: "ssx",
        operands: KINDS_7,
        little: BYTES_163,
        big: None,
    },
    StaticInstructionDef {
        opcode: 165,
        mnemonic: "lsxu",
        operands: KINDS_7,
        little: BYTES_164,
        big: None,
    },
    StaticInstructionDef {
        opcode: 166,
        mnemonic: "ssxu",
        operands: KINDS_7,
        little: BYTES_165,
        big: None,
    },
    StaticInstructionDef {
        opcode: 167,
        mnemonic: "un.s",
        operands: KINDS_7,
        little: BYTES_166,
        big: None,
    },
    StaticInstructionDef {
        opcode: 168,
        mnemonic: "oeq.s",
        operands: KINDS_7,
        little: BYTES_167,
        big: None,
    },
    StaticInstructionDef {
        opcode: 169,
        mnemonic: "ueq.s",
        operands: KINDS_7,
        little: BYTES_168,
        big: None,
    },
    StaticInstructionDef {
        opcode: 170,
        mnemonic: "olt.s",
        operands: KINDS_7,
        little: BYTES_169,
        big: None,
    },
    StaticInstructionDef {
        opcode: 171,
        mnemonic: "ult.s",
        operands: KINDS_7,
        little: BYTES_170,
        big: None,
    },
    StaticInstructionDef {
        opcode: 172,
        mnemonic: "ole.s",
        operands: KINDS_7,
        little: BYTES_171,
        big: None,
    },
    StaticInstructionDef {
        opcode: 173,
        mnemonic: "ule.s",
        operands: KINDS_7,
        little: BYTES_172,
        big: None,
    },
    StaticInstructionDef {
        opcode: 174,
        mnemonic: "bt",
        operands: KINDS_10,
        little: BYTES_173,
        big: None,
    },
    StaticInstructionDef {
        opcode: 175,
        mnemonic: "bf",
        operands: KINDS_10,
        little: BYTES_174,
        big: None,
    },
    StaticInstructionDef {
        opcode: 176,
        mnemonic: "andb",
        operands: KINDS_7,
        little: BYTES_175,
        big: None,
    },
    StaticInstructionDef {
        opcode: 177,
        mnemonic: "andbc",
        operands: KINDS_7,
        little: BYTES_176,
        big: None,
    },
    StaticInstructionDef {
        opcode: 178,
        mnemonic: "orb",
        operands: KINDS_7,
        little: BYTES_177,
        big: None,
    },
    StaticInstructionDef {
        opcode: 179,
        mnemonic: "orbc",
        operands: KINDS_7,
        little: BYTES_178,
        big: None,
    },
    StaticInstructionDef {
        opcode: 180,
        mnemonic: "xorb",
        operands: KINDS_7,
        little: BYTES_179,
        big: None,
    },
    StaticInstructionDef {
        opcode: 181,
        mnemonic: "all4",
        operands: KINDS_5,
        little: BYTES_180,
        big: None,
    },
    StaticInstructionDef {
        opcode: 182,
        mnemonic: "all8",
        operands: KINDS_5,
        little: BYTES_181,
        big: None,
    },
    StaticInstructionDef {
        opcode: 183,
        mnemonic: "any4",
        operands: KINDS_5,
        little: BYTES_182,
        big: None,
    },
    StaticInstructionDef {
        opcode: 184,
        mnemonic: "any8",
        operands: KINDS_5,
        little: BYTES_183,
        big: None,
    },
    StaticInstructionDef {
        opcode: 185,
        mnemonic: "float.s",
        operands: KINDS_6,
        little: BYTES_184,
        big: None,
    },
    StaticInstructionDef {
        opcode: 186,
        mnemonic: "ufloat.s",
        operands: KINDS_6,
        little: BYTES_185,
        big: None,
    },
    StaticInstructionDef {
        opcode: 187,
        mnemonic: "trunc.s",
        operands: KINDS_6,
        little: BYTES_186,
        big: None,
    },
    StaticInstructionDef {
        opcode: 188,
        mnemonic: "utrunc.s",
        operands: KINDS_6,
        little: BYTES_187,
        big: None,
    },
    StaticInstructionDef {
        opcode: 189,
        mnemonic: "round.s",
        operands: KINDS_6,
        little: BYTES_188,
        big: None,
    },
    StaticInstructionDef {
        opcode: 190,
        mnemonic: "ceil.s",
        operands: KINDS_6,
        little: BYTES_189,
        big: None,
    },
    StaticInstructionDef {
        opcode: 191,
        mnemonic: "floor.s",
        operands: KINDS_6,
        little: BYTES_190,
        big: None,
    },
    StaticInstructionDef {
        opcode: 192,
        mnemonic: "moveqz.s",
        operands: KINDS_7,
        little: BYTES_191,
        big: None,
    },
    StaticInstructionDef {
        opcode: 193,
        mnemonic: "movnez.s",
        operands: KINDS_7,
        little: BYTES_192,
        big: None,
    },
    StaticInstructionDef {
        opcode: 194,
        mnemonic: "movltz.s",
        operands: KINDS_7,
        little: BYTES_193,
        big: None,
    },
    StaticInstructionDef {
        opcode: 195,
        mnemonic: "movgez.s",
        operands: KINDS_7,
        little: BYTES_194,
        big: None,
    },
    StaticInstructionDef {
        opcode: 196,
        mnemonic: "movf.s",
        operands: KINDS_7,
        little: BYTES_195,
        big: None,
    },
    StaticInstructionDef {
        opcode: 197,
        mnemonic: "movt.s",
        operands: KINDS_7,
        little: BYTES_196,
        big: None,
    },
    StaticInstructionDef {
        opcode: 198,
        mnemonic: "insn24",
        operands: KINDS_1,
        little: BYTES_3,
        big: None,
    },
    StaticInstructionDef {
        opcode: 199,
        mnemonic: "insn16",
        operands: KINDS_1,
        little: BYTES_197,
        big: None,
    },
    StaticInstructionDef {
        opcode: 200,
        mnemonic: "insn8",
        operands: KINDS_1,
        little: BYTES_198,
        big: None,
    },
];

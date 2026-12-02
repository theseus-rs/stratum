//! Generated neutral M32C/80 form inventory; do not edit by hand.
//!
//! Source: docs/provenance/cleanroom/m32c.toml
//! Source SHA-256: deb06e412185f21d7c302851c4e569e5e26804ed7a010c35ff268b98f1d36359

#![expect(
    clippy::unreadable_literal,
    reason = "generated masks preserve the reviewed hexadecimal values"
)]

use super::{FormData, OperandData};

const FORM_1_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_2_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_3_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_4_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_5_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_6_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_7_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_8_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_9_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "a0_a1",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_10_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_11_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_12_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM3",
    },
    OperandData {
        name: "sp",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_13_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM16",
    },
    OperandData {
        name: "sp",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_14_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_15_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM8",
    },
    OperandData {
        name: "sp",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_16_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_17_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
    OperandData {
        name: "label",
        kind: "branch",
        bits: "label displacement or absolute target field",
    },
];

const FORM_18_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_19_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_20_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_21_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_22_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_23_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_24_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "cond",
        kind: "modifier",
        bits: "condition-code subfield",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_25_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "cond",
        kind: "modifier",
        bits: "condition-code subfield",
    },
    OperandData {
        name: "c",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_26_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_27_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_28_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_29_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_30_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_31_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_32_OPERANDS: &[OperandData] = &[];

const FORM_33_OPERANDS: &[OperandData] = &[];

const FORM_34_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_35_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_36_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_37_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_38_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_39_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_40_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm1",
        kind: "immediate",
        bits: "IMM1",
    },
    OperandData {
        name: "imm2",
        kind: "immediate",
        bits: "IMM2",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_41_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM32",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_42_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_43_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_44_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_45_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_46_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_47_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r0_r0l",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_48_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_49_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_50_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_51_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_52_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_53_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
];

const FORM_54_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_55_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_56_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_57_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
];

const FORM_58_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_59_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
];

const FORM_60_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_61_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_62_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_63_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_64_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_65_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_66_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_67_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM field or immediate extension bytes",
}];

const FORM_68_OPERANDS: &[OperandData] = &[];

const FORM_69_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_70_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_71_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_72_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_73_OPERANDS: &[OperandData] = &[];

const FORM_74_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_75_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_76_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_77_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_78_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_79_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_80_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_81_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_82_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_83_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_84_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_85_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM field or immediate extension bytes",
}];

const FORM_86_OPERANDS: &[OperandData] = &[];

const FORM_87_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "cond",
        kind: "modifier",
        bits: "condition-code subfield",
    },
    OperandData {
        name: "label",
        kind: "branch",
        bits: "label displacement or absolute target field",
    },
];

const FORM_88_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_89_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_90_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_91_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_92_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_93_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM8",
}];

const FORM_94_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_95_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_96_OPERANDS: &[OperandData] = &[OperandData {
    name: "label",
    kind: "branch",
    bits: "label displacement or absolute target field",
}];

const FORM_97_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_98_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_99_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM8",
}];

const FORM_100_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM16",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_101_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM24",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_102_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM24",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_103_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_104_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_105_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_106_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "abs16",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
    OperandData {
        name: "abs24",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
];

const FORM_107_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM field or immediate extension bytes",
}];

const FORM_108_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_109_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_110_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_111_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_112_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_113_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_114_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM4",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_115_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_116_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "a0_a1",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_117_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "0",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_118_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_119_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_120_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r0l_r0",
        kind: "register",
        bits: "operand field shown in cited table",
    },
];

const FORM_121_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r1l_r1",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_122_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "a0_a1",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_123_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "r0l_r0",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_124_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "dsp_8_sp",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_125_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dsp_8_sp",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
];

const FORM_126_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_127_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "r0l",
        kind: "register",
        bits: "fixed register selector bits",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_128_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r0l",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_129_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_130_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_131_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_132_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r2r0",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_133_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_134_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_135_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_136_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "r2r0",
        kind: "register",
        bits: "fixed register selector bits",
    },
];

const FORM_137_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_138_OPERANDS: &[OperandData] = &[];

const FORM_139_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_140_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_141_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_142_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_143_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_144_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register",
    bits: "d4..d0 destination field and optional extension bytes",
}];

const FORM_145_OPERANDS: &[OperandData] = &[OperandData {
    name: "dest",
    kind: "register-list",
    bits: "DEST register-list byte",
}];

const FORM_146_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
];

const FORM_147_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
];

const FORM_148_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_149_OPERANDS: &[OperandData] = &[OperandData {
    name: "imm",
    kind: "immediate",
    bits: "IMM32",
}];

const FORM_150_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_151_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_152_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register",
    bits: "s4..s0 source field and optional extension bytes",
}];

const FORM_153_OPERANDS: &[OperandData] = &[OperandData {
    name: "src",
    kind: "register-list",
    bits: "SRC register-list byte",
}];

const FORM_154_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_155_OPERANDS: &[OperandData] = &[];

const FORM_156_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_157_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_158_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_159_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "r1h",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_160_OPERANDS: &[OperandData] = &[];

const FORM_161_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_162_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_163_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
    OperandData {
        name: "label",
        kind: "branch",
        bits: "label displacement or absolute target field",
    },
];

const FORM_164_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "cond",
        kind: "modifier",
        bits: "condition-code subfield",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_165_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_166_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_167_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "r1h",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_168_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_169_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "r1h",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_170_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_171_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_172_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_173_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "r1h",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_174_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "r1h",
        kind: "register",
        bits: "operand field shown in cited table",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_175_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_176_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_177_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_178_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_179_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_180_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_181_OPERANDS: &[OperandData] = &[OperandData {
    name: "size",
    kind: "modifier",
    bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
}];

const FORM_182_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_183_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_184_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_185_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "abs16",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
    OperandData {
        name: "abs24",
        kind: "memory",
        bits: "address/displacement extension bytes",
    },
];

const FORM_186_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_187_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm1",
        kind: "immediate",
        bits: "IMM1",
    },
    OperandData {
        name: "imm2",
        kind: "immediate",
        bits: "IMM2",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_188_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_189_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_190_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_191_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_192_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_193_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_194_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_195_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_196_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_197_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM field or immediate extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_198_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE/SIZE1/SIZE2 bits in opcode table",
    },
    OperandData {
        name: "format",
        kind: "modifier",
        bits: "fixed format bits in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_199_OPERANDS: &[OperandData] = &[];

const FORM_200_OPERANDS: &[OperandData] = &[];

const FORM_201_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE bit in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "three-bit SRC selector",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_202_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE bit in opcode table",
    },
    OperandData {
        name: "imm",
        kind: "immediate",
        bits: "IMM8 for .B or IMM16 for .W",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

const FORM_203_OPERANDS: &[OperandData] = &[
    OperandData {
        name: "size",
        kind: "modifier",
        bits: "SIZE bit in opcode table",
    },
    OperandData {
        name: "src",
        kind: "register",
        bits: "s4..s0 source field and optional extension bytes",
    },
    OperandData {
        name: "dest",
        kind: "register",
        bits: "d4..d0 destination field and optional extension bytes",
    },
];

pub(super) const FORMS: &[FormData] = &[
    FormData {
        opcode: 1,
        mnemonic: "adc",
        syntax: "adc.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x2e8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 174 (PDF p. 192), table (1)",
        operands: FORM_1_OPERANDS,
    },
    FormData {
        opcode: 2,
        mnemonic: "abs",
        syntax: "abs.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x1fa0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 174 (PDF p. 192), table (1)",
        operands: FORM_2_OPERANDS,
    },
    FormData {
        opcode: 3,
        mnemonic: "adc",
        syntax: "adc.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x48001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 1 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 175 (PDF p. 193), table (2)",
        operands: FORM_3_OPERANDS,
    },
    FormData {
        opcode: 4,
        mnemonic: "adcf",
        syntax: "adcf.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x1eb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 176 (PDF p. 194), table (1)",
        operands: FORM_4_OPERANDS,
    },
    FormData {
        opcode: 5,
        mnemonic: "add",
        syntax: "add.<size>:g <imm>,<dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x2e80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 176 (PDF p. 194), table (1)",
        operands: FORM_5_OPERANDS,
    },
    FormData {
        opcode: 6,
        mnemonic: "add",
        syntax: "add.l:g <imm>,<dest>",
        minimum_size: 6,
        mask: 0x3ff1,
        value: 0x3180,
        encoding_bits: "1 0 0 0 d4 d3 d2 0 d1 d0 1 1 0 0 0 1 dsp8 #IMM32 dsp16/abs16",
        source: "Chapter 4.2, manual p. 177 (PDF p. 195), table (2)",
        operands: FORM_6_OPERANDS,
    },
    FormData {
        opcode: 7,
        mnemonic: "add",
        syntax: "add.<size>:q <imm>, <dest>",
        minimum_size: 2,
        mask: 0x30e0,
        value: 0x30e0,
        encoding_bits: "1 1 1 SIZE1 d4 d3 d2 SIZE2 d1 d0 1 1 IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 178 (PDF p. 196), table (3)",
        operands: FORM_7_OPERANDS,
    },
    FormData {
        opcode: 8,
        mnemonic: "add",
        syntax: "add.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x6,
        encoding_bits: "0 0 d1 d0 0 1 1 SIZE dsp8 #IMM8 abs16 #IMM16",
        source: "Chapter 4.2, manual p. 179 (PDF p. 197), table (4)",
        operands: FORM_8_OPERANDS,
    },
    FormData {
        opcode: 9,
        mnemonic: "add",
        syntax: "add.l:s <imm>, A0/A1",
        minimum_size: 1,
        mask: 0xde,
        value: 0x8c,
        encoding_bits: "1 0 IMM 0 1 1 0 d0",
        source: "Chapter 4.2, manual p. 179 (PDF p. 197), table (5)",
        operands: FORM_9_OPERANDS,
    },
    FormData {
        opcode: 10,
        mnemonic: "add",
        syntax: "add.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0x880,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 180 (PDF p. 198), table (6)",
        operands: FORM_10_OPERANDS,
    },
    FormData {
        opcode: 11,
        mnemonic: "add",
        syntax: "add.l:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x281,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 1 d1 d0 s1 s0 0 0 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 181 (PDF p. 199), table (7)",
        operands: FORM_11_OPERANDS,
    },
    FormData {
        opcode: 12,
        mnemonic: "add",
        syntax: "add.l:q <imm3>, SP",
        minimum_size: 1,
        mask: 0xce,
        value: 0x42,
        encoding_bits: "0 1 i2 i1 0 0 1 i0",
        source: "Chapter 4.2, manual p. 182 (PDF p. 200), table (9)",
        operands: FORM_12_OPERANDS,
    },
    FormData {
        opcode: 13,
        mnemonic: "add",
        syntax: "add.l:g <imm16>, SP",
        minimum_size: 4,
        mask: 0xffff,
        value: 0x13b6,
        encoding_bits: "1 0 1 1 0 1 1 0 0 0 0 1 0 0 1 1 #IMM16",
        source: "Chapter 4.2, manual p. 182 (PDF p. 200), table (8)",
        operands: FORM_13_OPERANDS,
    },
    FormData {
        opcode: 14,
        mnemonic: "addx",
        syntax: "addx <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x1180,
        encoding_bits: "1 0 0 0 d4 d3 d2 0 d1 d0 0 1 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 183 (PDF p. 201), table (1)",
        operands: FORM_14_OPERANDS,
    },
    FormData {
        opcode: 15,
        mnemonic: "add",
        syntax: "add.l:s <imm8>, SP",
        minimum_size: 3,
        mask: 0xffff,
        value: 0x3b6,
        encoding_bits: "1 0 1 1 0 1 1 0 0 0 0 0 0 0 1 1 #IMM8",
        source: "Chapter 4.2, manual p. 183 (PDF p. 201), table (10)",
        operands: FORM_15_OPERANDS,
    },
    FormData {
        opcode: 16,
        mnemonic: "addx",
        syntax: "addx <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x280,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 0 d1 d0 s1 s0 0 0 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 184 (PDF p. 202), table (2)",
        operands: FORM_16_OPERANDS,
    },
    FormData {
        opcode: 17,
        mnemonic: "adjnz",
        syntax: "adjnz.<size> <imm>, <dest>, <label>",
        minimum_size: 3,
        mask: 0x30f0,
        value: 0x10f0,
        encoding_bits: "1 1 1 1 d4 d3 d2 SIZE d1 d0 0 1 IMM4 dsp8 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 185 (PDF p. 203), table (1)",
        operands: FORM_17_OPERANDS,
    },
    FormData {
        opcode: 18,
        mnemonic: "and",
        syntax: "and.<size>:g <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x3f80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 186 (PDF p. 204), table (1)",
        operands: FORM_18_OPERANDS,
    },
    FormData {
        opcode: 19,
        mnemonic: "and",
        syntax: "and.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x4c,
        encoding_bits: "0 1 d1 d0 1 1 0 SIZE dsp8 #IMM8",
        source: "Chapter 4.2, manual p. 186 (PDF p. 204), table (2)",
        operands: FORM_19_OPERANDS,
    },
    FormData {
        opcode: 20,
        mnemonic: "and",
        syntax: "and.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0xd80,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 1 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 187 (PDF p. 205), table (3)",
        operands: FORM_20_OPERANDS,
    },
    FormData {
        opcode: 21,
        mnemonic: "band",
        syntax: "band <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x8d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 0 0 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 188 (PDF p. 206), table (1)",
        operands: FORM_21_OPERANDS,
    },
    FormData {
        opcode: 22,
        mnemonic: "bclr",
        syntax: "bclr <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x30d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 1 1 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 188 (PDF p. 206), table (1)",
        operands: FORM_22_OPERANDS,
    },
    FormData {
        opcode: 23,
        mnemonic: "bitindex",
        syntax: "bitindex.<size> <src>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x2ec0,
        encoding_bits: "1 1 0 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 189 (PDF p. 207), table (1)",
        operands: FORM_23_OPERANDS,
    },
    FormData {
        opcode: 24,
        mnemonic: "bmcnd",
        syntax: "bm<cond> <dest>",
        minimum_size: 3,
        mask: 0xf00038f1,
        value: 0x10d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 0 1 0 BIT dsp8 0 0 0 0 CND dsp16/abs16 dsp24/abs24",
        source: "Chapter 4.2, manual p. 190 (PDF p. 208), table (1)",
        operands: FORM_24_OPERANDS,
    },
    FormData {
        opcode: 25,
        mnemonic: "bmcnd",
        syntax: "bm<cond> C",
        minimum_size: 2,
        mask: 0xb8ff,
        value: 0x28d9,
        encoding_bits: "1 1 0 1 1 0 0 1 0 C 1 0 1 CND",
        source: "Chapter 4.2, manual p. 191 (PDF p. 209), table (2)",
        operands: FORM_25_OPERANDS,
    },
    FormData {
        opcode: 26,
        mnemonic: "bnor",
        syntax: "bnor <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x30d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 1 1 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 192 (PDF p. 210), table (1)",
        operands: FORM_26_OPERANDS,
    },
    FormData {
        opcode: 27,
        mnemonic: "bnand",
        syntax: "bnand <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x18d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 0 1 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 192 (PDF p. 210), table (1)",
        operands: FORM_27_OPERANDS,
    },
    FormData {
        opcode: 28,
        mnemonic: "bnot",
        syntax: "bnot <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x18d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 0 1 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 193 (PDF p. 211), table (1)",
        operands: FORM_28_OPERANDS,
    },
    FormData {
        opcode: 29,
        mnemonic: "bntst",
        syntax: "bntst <src>",
        minimum_size: 2,
        mask: 0x38f1ff,
        value: 0xd001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 0 0 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 193 (PDF p. 211), table (1)",
        operands: FORM_29_OPERANDS,
    },
    FormData {
        opcode: 30,
        mnemonic: "bor",
        syntax: "bor <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x20d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 1 0 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 194 (PDF p. 212), table (1)",
        operands: FORM_30_OPERANDS,
    },
    FormData {
        opcode: 31,
        mnemonic: "bnxor",
        syntax: "bnxor <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x38d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 1 1 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 194 (PDF p. 212), table (1)",
        operands: FORM_31_OPERANDS,
    },
    FormData {
        opcode: 32,
        mnemonic: "brk",
        syntax: "brk",
        minimum_size: 1,
        mask: 0xff,
        value: 0x0,
        encoding_bits: "0 0 0 0 0 0 0 0",
        source: "Chapter 4.2, manual p. 195 (PDF p. 213), table (1)",
        operands: FORM_32_OPERANDS,
    },
    FormData {
        opcode: 33,
        mnemonic: "brk2",
        syntax: "brk2",
        minimum_size: 1,
        mask: 0xff,
        value: 0x8,
        encoding_bits: "0 0 0 0 1 0 0 0",
        source: "Chapter 4.2, manual p. 195 (PDF p. 213), table (1)",
        operands: FORM_33_OPERANDS,
    },
    FormData {
        opcode: 34,
        mnemonic: "btst",
        syntax: "btst:g <src>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0xd0,
        encoding_bits: "1 1 0 1 s4 s3 s2 0 s1 s0 0 0 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 196 (PDF p. 214), table (1)",
        operands: FORM_34_OPERANDS,
    },
    FormData {
        opcode: 35,
        mnemonic: "bset",
        syntax: "bset <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x38d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 1 1 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 196 (PDF p. 214), table (1)",
        operands: FORM_35_OPERANDS,
    },
    FormData {
        opcode: 36,
        mnemonic: "btstc",
        syntax: "btstc <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x20d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 1 0 0 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 197 (PDF p. 215), table (1)",
        operands: FORM_36_OPERANDS,
    },
    FormData {
        opcode: 37,
        mnemonic: "btst",
        syntax: "btst:s <src>",
        minimum_size: 3,
        mask: 0xce,
        value: 0xa,
        encoding_bits: "0 0 b2 b1 1 0 1 b0 abs16",
        source: "Chapter 4.2, manual p. 197 (PDF p. 215), table (2)",
        operands: FORM_37_OPERANDS,
    },
    FormData {
        opcode: 38,
        mnemonic: "bxor",
        syntax: "bxor <src>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x28d001,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 0 s1 s0 1 0 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 198 (PDF p. 216), table (1)",
        operands: FORM_38_OPERANDS,
    },
    FormData {
        opcode: 39,
        mnemonic: "btsts",
        syntax: "btsts <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x28d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 0 d1 d0 1 0 1 BIT dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 198 (PDF p. 216), table (1)",
        operands: FORM_39_OPERANDS,
    },
    FormData {
        opcode: 40,
        mnemonic: "clip",
        syntax: "clip.<size> <imm1>, <imm2>, <dest>",
        minimum_size: 5,
        mask: 0x3ff0ff,
        value: 0x3e8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 0",
        source: "Chapter 4.2, manual p. 199 (PDF p. 217), table (1)",
        operands: FORM_40_OPERANDS,
    },
    FormData {
        opcode: 41,
        mnemonic: "cmp",
        syntax: "cmp.l:g <imm32>, <dest>",
        minimum_size: 6,
        mask: 0x3ff1,
        value: 0x31a0,
        encoding_bits: "1 0 1 0 d4 d3 d2 0 d1 d0 1 1 0 0 0 1 dsp8 #IMM32 dsp16/abs16",
        source: "Chapter 4.2, manual p. 200 (PDF p. 218), table (2)",
        operands: FORM_41_OPERANDS,
    },
    FormData {
        opcode: 42,
        mnemonic: "cmp",
        syntax: "cmp.<size>:g <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x2e90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 200 (PDF p. 218), table (1)",
        operands: FORM_42_OPERANDS,
    },
    FormData {
        opcode: 43,
        mnemonic: "cmp",
        syntax: "cmp.<size>:q <imm>, <dest>",
        minimum_size: 2,
        mask: 0x30f0,
        value: 0x10e0,
        encoding_bits: "1 1 1 0 d4 d3 d2 SIZE d1 d0 0 1 IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 201 (PDF p. 219), table (3)",
        operands: FORM_43_OPERANDS,
    },
    FormData {
        opcode: 44,
        mnemonic: "cmp",
        syntax: "cmp.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x46,
        encoding_bits: "0 1 d1 d0 0 1 1 SIZE dsp8 #IMM8",
        source: "Chapter 4.2, manual p. 202 (PDF p. 220), table (4)",
        operands: FORM_44_OPERANDS,
    },
    FormData {
        opcode: 45,
        mnemonic: "cmp",
        syntax: "cmp.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0x680,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 1 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 203 (PDF p. 221), table (5)",
        operands: FORM_45_OPERANDS,
    },
    FormData {
        opcode: 46,
        mnemonic: "cmp",
        syntax: "cmp.l:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x181,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 1 d1 d0 s1 s0 0 0 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 204 (PDF p. 222), table (6)",
        operands: FORM_46_OPERANDS,
    },
    FormData {
        opcode: 47,
        mnemonic: "cmp",
        syntax: "cmp.<size>:s <src>, R0/R0L",
        minimum_size: 2,
        mask: 0xce,
        value: 0x40,
        encoding_bits: "0 1 d1 d0 0 0 0 SIZE dsp8 abs16",
        source: "Chapter 4.2, manual p. 205 (PDF p. 223), table (7)",
        operands: FORM_47_OPERANDS,
    },
    FormData {
        opcode: 48,
        mnemonic: "dadc",
        syntax: "dadc.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0xe8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 206 (PDF p. 224), table (1)",
        operands: FORM_48_OPERANDS,
    },
    FormData {
        opcode: 49,
        mnemonic: "cmpx",
        syntax: "cmpx <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x11a0,
        encoding_bits: "1 0 1 0 d4 d3 d2 0 d1 d0 0 1 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 206 (PDF p. 224), table (1)",
        operands: FORM_49_OPERANDS,
    },
    FormData {
        opcode: 50,
        mnemonic: "dadc",
        syntax: "dadc.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x88001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 207 (PDF p. 225), table (2)",
        operands: FORM_50_OPERANDS,
    },
    FormData {
        opcode: 51,
        mnemonic: "dadd",
        syntax: "dadd.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x1e8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 208 (PDF p. 226), table (1)",
        operands: FORM_51_OPERANDS,
    },
    FormData {
        opcode: 52,
        mnemonic: "dadd",
        syntax: "dadd.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x8001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 0 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 209 (PDF p. 227), table (2)",
        operands: FORM_52_OPERANDS,
    },
    FormData {
        opcode: 53,
        mnemonic: "divu",
        syntax: "div.<size> <imm>",
        minimum_size: 3,
        mask: 0xefff,
        value: 0x43b0,
        encoding_bits: "1 0 1 1 0 0 0 0 0 1 0 SIZE 0 0 1 1 #IMM8 #IMM16",
        source: "Chapter 4.2, manual p. 210 (PDF p. 228), table (1)",
        operands: FORM_53_OPERANDS,
    },
    FormData {
        opcode: 54,
        mnemonic: "dec",
        syntax: "dec.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0xeb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 210 (PDF p. 228), table (1)",
        operands: FORM_54_OPERANDS,
    },
    FormData {
        opcode: 55,
        mnemonic: "div",
        syntax: "div.<size> <src>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x1e80,
        encoding_bits: "1 0 0 0 s4 s3 s2 SIZE s1 s0 0 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 211 (PDF p. 229), table (2)",
        operands: FORM_55_OPERANDS,
    },
    FormData {
        opcode: 56,
        mnemonic: "div",
        syntax: "div.l <src>",
        minimum_size: 3,
        mask: 0x3ff1ff,
        value: 0x1fa101,
        encoding_bits: "0000 0001 1 0 1 0 s4 s3 s2 1 s1 s0 0 1 1 1 1 1 dsp16/abs16 dsp24/abs24",
        source: "Chapter 4.2, manual p. 211 (PDF p. 229), table (3)",
        operands: FORM_56_OPERANDS,
    },
    FormData {
        opcode: 57,
        mnemonic: "divu",
        syntax: "divu.<size> <imm>",
        minimum_size: 3,
        mask: 0xefff,
        value: 0x3b0,
        encoding_bits: "1 0 1 1 0 0 0 0 0 0 0 SIZE 0 0 1 1 #IMM8 #IMM16",
        source: "Chapter 4.2, manual p. 212 (PDF p. 230), table (1)",
        operands: FORM_57_OPERANDS,
    },
    FormData {
        opcode: 58,
        mnemonic: "divu",
        syntax: "divu.<size> <src>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0xe80,
        encoding_bits: "1 0 0 0 s4 s3 s2 SIZE s1 s0 0 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 212 (PDF p. 230), table (2)",
        operands: FORM_58_OPERANDS,
    },
    FormData {
        opcode: 59,
        mnemonic: "divx",
        syntax: "divx.<size> <imm>",
        minimum_size: 3,
        mask: 0xefff,
        value: 0x43b2,
        encoding_bits: "1 0 1 1 0 0 1 0 0 1 0 SIZE 0 0 1 1 #IMM8 #IMM16",
        source: "Chapter 4.2, manual p. 213 (PDF p. 231), table (1)",
        operands: FORM_59_OPERANDS,
    },
    FormData {
        opcode: 60,
        mnemonic: "divu",
        syntax: "divu.l <src>",
        minimum_size: 3,
        mask: 0x3ff1ff,
        value: 0xfa101,
        encoding_bits: "0000 0001 1 0 1 0 s4 s3 s2 1 s1 s0 0 0 1 1 1 1 dsp16/abs16 dsp24/abs24",
        source: "Chapter 4.2, manual p. 213 (PDF p. 231), table (3)",
        operands: FORM_60_OPERANDS,
    },
    FormData {
        opcode: 61,
        mnemonic: "divx",
        syntax: "divx.<size> <src>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x1e90,
        encoding_bits: "1 0 0 1 s4 s3 s2 SIZE s1 s0 0 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 214 (PDF p. 232), table (2)",
        operands: FORM_61_OPERANDS,
    },
    FormData {
        opcode: 62,
        mnemonic: "divx",
        syntax: "divx.l <src>",
        minimum_size: 3,
        mask: 0x3ff1ff,
        value: 0x2fa101,
        encoding_bits: "0000 0001 1 0 1 0 s4 s3 s2 1 s1 s0 1 0 1 1 1 1 dsp16/abs16 dsp24/abs24",
        source: "Chapter 4.2, manual p. 214 (PDF p. 232), table (3)",
        operands: FORM_62_OPERANDS,
    },
    FormData {
        opcode: 63,
        mnemonic: "dsbb",
        syntax: "dsbb.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0xe9001,
        encoding_bits: "0000 0001 1 0 0 1 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 215 (PDF p. 233), table (1)",
        operands: FORM_63_OPERANDS,
    },
    FormData {
        opcode: 64,
        mnemonic: "dsbb",
        syntax: "dsbb.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0xa8001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 216 (PDF p. 234), table (2)",
        operands: FORM_64_OPERANDS,
    },
    FormData {
        opcode: 65,
        mnemonic: "dsub",
        syntax: "dsub.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x1e9001,
        encoding_bits: "0000 0001 1 0 0 1 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 217 (PDF p. 235), table (1)",
        operands: FORM_65_OPERANDS,
    },
    FormData {
        opcode: 66,
        mnemonic: "dsub",
        syntax: "dsub.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x28001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 0 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 218 (PDF p. 236), table (2)",
        operands: FORM_66_OPERANDS,
    },
    FormData {
        opcode: 67,
        mnemonic: "enter",
        syntax: "enter <imm>",
        minimum_size: 2,
        mask: 0xff,
        value: 0xec,
        encoding_bits: "1 1 1 0 1 1 0 0 #IMM8",
        source: "Chapter 4.2, manual p. 219 (PDF p. 237), table (1)",
        operands: FORM_67_OPERANDS,
    },
    FormData {
        opcode: 68,
        mnemonic: "exitd",
        syntax: "exitd",
        minimum_size: 1,
        mask: 0xff,
        value: 0xfc,
        encoding_bits: "1 1 1 1 1 1 0 0",
        source: "Chapter 4.2, manual p. 219 (PDF p. 237), table (1)",
        operands: FORM_68_OPERANDS,
    },
    FormData {
        opcode: 69,
        mnemonic: "exts",
        syntax: "exts.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x1ec0,
        encoding_bits: "1 1 0 0 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 220 (PDF p. 238), table (1)",
        operands: FORM_69_OPERANDS,
    },
    FormData {
        opcode: 70,
        mnemonic: "exts",
        syntax: "exts.b <src>,<dest>",
        minimum_size: 3,
        mask: 0xf81ff,
        value: 0x78001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 0 d1 d0 s1 s0 0 1 1 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 221 (PDF p. 239), table (2)",
        operands: FORM_70_OPERANDS,
    },
    FormData {
        opcode: 71,
        mnemonic: "extz",
        syntax: "extz <src>,<dest>",
        minimum_size: 3,
        mask: 0xf81ff,
        value: 0xb8001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 0 d1 d0 s1 s0 1 0 1 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 222 (PDF p. 240), table (1)",
        operands: FORM_71_OPERANDS,
    },
    FormData {
        opcode: 72,
        mnemonic: "fclr",
        syntax: "fclr <dest>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0xe8d3,
        encoding_bits: "1 1 0 1 0 0 1 1 1 1 1 0 1 DEST",
        source: "Chapter 4.2, manual p. 223 (PDF p. 241), table (1)",
        operands: FORM_72_OPERANDS,
    },
    FormData {
        opcode: 73,
        mnemonic: "freit",
        syntax: "freit",
        minimum_size: 1,
        mask: 0xff,
        value: 0x9f,
        encoding_bits: "1 0 0 1 1 1 1 1",
        source: "Chapter 4.2, manual p. 223 (PDF p. 241), table (1)",
        operands: FORM_73_OPERANDS,
    },
    FormData {
        opcode: 74,
        mnemonic: "fset",
        syntax: "fset <dest>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0xe8d1,
        encoding_bits: "1 1 0 1 0 0 0 1 1 1 1 0 1 DEST",
        source: "Chapter 4.2, manual p. 224 (PDF p. 242), table (1)",
        operands: FORM_74_OPERANDS,
    },
    FormData {
        opcode: 75,
        mnemonic: "inc",
        syntax: "inc.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0xea0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 225 (PDF p. 243), table (1)",
        operands: FORM_75_OPERANDS,
    },
    FormData {
        opcode: 76,
        mnemonic: "indexb",
        syntax: "indexb.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x380,
        encoding_bits: "1 0 0 0 s4 s3 s2 0 s1 s0 0 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 225 (PDF p. 243), table (1)",
        operands: FORM_76_OPERANDS,
    },
    FormData {
        opcode: 77,
        mnemonic: "indexbd",
        syntax: "indexbd.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x3a0,
        encoding_bits: "1 0 1 0 s4 s3 s2 0 s1 s0 0 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 226 (PDF p. 244), table (1)",
        operands: FORM_77_OPERANDS,
    },
    FormData {
        opcode: 78,
        mnemonic: "indexbs",
        syntax: "indexbs.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x3c0,
        encoding_bits: "1 1 0 0 s4 s3 s2 0 s1 s0 0 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 226 (PDF p. 244), table (1)",
        operands: FORM_78_OPERANDS,
    },
    FormData {
        opcode: 79,
        mnemonic: "indexl",
        syntax: "indexl.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x2390,
        encoding_bits: "1 0 0 1 s4 s3 s2 0 s1 s0 1 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 227 (PDF p. 245), table (1)",
        operands: FORM_79_OPERANDS,
    },
    FormData {
        opcode: 80,
        mnemonic: "indexld",
        syntax: "indexld.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x23b0,
        encoding_bits: "1 0 1 1 s4 s3 s2 0 s1 s0 1 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 227 (PDF p. 245), table (1)",
        operands: FORM_80_OPERANDS,
    },
    FormData {
        opcode: 81,
        mnemonic: "indexls",
        syntax: "indexls.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x390,
        encoding_bits: "1 0 0 1 s4 s3 s2 0 s1 s0 0 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 228 (PDF p. 246), table (1)",
        operands: FORM_81_OPERANDS,
    },
    FormData {
        opcode: 82,
        mnemonic: "indexw",
        syntax: "indexw.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x2380,
        encoding_bits: "1 0 0 0 s4 s3 s2 0 s1 s0 1 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 228 (PDF p. 246), table (1)",
        operands: FORM_82_OPERANDS,
    },
    FormData {
        opcode: 83,
        mnemonic: "indexwd",
        syntax: "indexwd.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x23a0,
        encoding_bits: "1 0 1 0 s4 s3 s2 0 s1 s0 1 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 229 (PDF p. 247), table (1)",
        operands: FORM_83_OPERANDS,
    },
    FormData {
        opcode: 84,
        mnemonic: "indexws",
        syntax: "indexws.<size> <src>",
        minimum_size: 2,
        mask: 0x2ff1,
        value: 0x23c0,
        encoding_bits: "1 1 0 0 s4 s3 s2 0 s1 s0 1 SIZE 0 0 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 229 (PDF p. 247), table (1)",
        operands: FORM_84_OPERANDS,
    },
    FormData {
        opcode: 85,
        mnemonic: "int",
        syntax: "int <imm>",
        minimum_size: 2,
        mask: 0x3ff,
        value: 0xbe,
        encoding_bits: "1 0 1 1 1 1 1 0 IMM6 0 0",
        source: "Chapter 4.2, manual p. 230 (PDF p. 248), table (1)",
        operands: FORM_85_OPERANDS,
    },
    FormData {
        opcode: 86,
        mnemonic: "into",
        syntax: "into",
        minimum_size: 1,
        mask: 0xff,
        value: 0xbf,
        encoding_bits: "1 0 1 1 1 1 1 1",
        source: "Chapter 4.2, manual p. 230 (PDF p. 248), table (1)",
        operands: FORM_86_OPERANDS,
    },
    FormData {
        opcode: 87,
        mnemonic: "jcnd",
        syntax: "j<cond> <label>",
        minimum_size: 2,
        mask: 0x8e,
        value: 0x8a,
        encoding_bits: "1 c3 c2 c1 1 0 1 c0 dsp8 dsp8 = address indicated by label - (start address of instruction +1 )",
        source: "Chapter 4.2, manual p. 231 (PDF p. 249), table (1)",
        operands: FORM_87_OPERANDS,
    },
    FormData {
        opcode: 88,
        mnemonic: "jmp",
        syntax: "jmp.s <label>",
        minimum_size: 1,
        mask: 0xce,
        value: 0x4a,
        encoding_bits: "0 1 d2 d1 1 0 1 d0",
        source: "Chapter 4.2, manual p. 231 (PDF p. 249), table (1)",
        operands: FORM_88_OPERANDS,
    },
    FormData {
        opcode: 89,
        mnemonic: "jmp",
        syntax: "jmp.b <label>",
        minimum_size: 2,
        mask: 0xff,
        value: 0xbb,
        encoding_bits: "1 0 1 1 1 0 1 1 dsp8 dsp8 = address indicated by label - (start address of instruction +1 )",
        source: "Chapter 4.2, manual p. 232 (PDF p. 250), table (2)",
        operands: FORM_89_OPERANDS,
    },
    FormData {
        opcode: 90,
        mnemonic: "jmp",
        syntax: "jmp.w <label>",
        minimum_size: 3,
        mask: 0xff,
        value: 0xce,
        encoding_bits: "1 1 0 0 1 1 1 0 dsp16 dsp16 = address indicated by label - (start address of instruction +1 )",
        source: "Chapter 4.2, manual p. 232 (PDF p. 250), table (3)",
        operands: FORM_90_OPERANDS,
    },
    FormData {
        opcode: 91,
        mnemonic: "jmp",
        syntax: "jmp.a <label>",
        minimum_size: 4,
        mask: 0xff,
        value: 0xcc,
        encoding_bits: "1 1 0 0 1 1 0 0 abs24",
        source: "Chapter 4.2, manual p. 233 (PDF p. 251), table (4)",
        operands: FORM_91_OPERANDS,
    },
    FormData {
        opcode: 92,
        mnemonic: "jmpi",
        syntax: "jmpi.w <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0xfc1,
        encoding_bits: "1 1 0 0 s4 s3 s2 1 s1 s0 0 0 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 233 (PDF p. 251), table (1)",
        operands: FORM_92_OPERANDS,
    },
    FormData {
        opcode: 93,
        mnemonic: "jmps",
        syntax: "jmps <imm8>",
        minimum_size: 2,
        mask: 0xff,
        value: 0xdc,
        encoding_bits: "1 1 0 1 1 1 0 0 #IMM8",
        source: "Chapter 4.2, manual p. 234 (PDF p. 252), table (1)",
        operands: FORM_93_OPERANDS,
    },
    FormData {
        opcode: 94,
        mnemonic: "jmpi",
        syntax: "jmpi.a <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x180,
        encoding_bits: "1 0 0 0 s4 s3 s2 0 s1 s0 0 0 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 234 (PDF p. 252), table (2)",
        operands: FORM_94_OPERANDS,
    },
    FormData {
        opcode: 95,
        mnemonic: "jsr",
        syntax: "jsr.a <label>",
        minimum_size: 4,
        mask: 0xff,
        value: 0xcd,
        encoding_bits: "1 1 0 0 1 1 0 1 abs24",
        source: "Chapter 4.2, manual p. 235 (PDF p. 253), table (2)",
        operands: FORM_95_OPERANDS,
    },
    FormData {
        opcode: 96,
        mnemonic: "jsr",
        syntax: "jsr.w <label>",
        minimum_size: 3,
        mask: 0xff,
        value: 0xcf,
        encoding_bits: "1 1 0 0 1 1 1 1 dsp16 dsp16 = address indicated by label - (start address of instruction +1 )",
        source: "Chapter 4.2, manual p. 235 (PDF p. 253), table (1)",
        operands: FORM_96_OPERANDS,
    },
    FormData {
        opcode: 97,
        mnemonic: "jsri",
        syntax: "jsri.a <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x190,
        encoding_bits: "1 0 0 1 s4 s3 s2 0 s1 s0 0 0 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 236 (PDF p. 254), table (2)",
        operands: FORM_97_OPERANDS,
    },
    FormData {
        opcode: 98,
        mnemonic: "jsri",
        syntax: "jsri.w <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x1fc1,
        encoding_bits: "1 1 0 0 s4 s3 s2 1 s1 s0 0 1 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 236 (PDF p. 254), table (1)",
        operands: FORM_98_OPERANDS,
    },
    FormData {
        opcode: 99,
        mnemonic: "jsrs",
        syntax: "jsrs <imm8>",
        minimum_size: 2,
        mask: 0xff,
        value: 0xdd,
        encoding_bits: "1 1 0 1 1 1 0 1 #IMM8",
        source: "Chapter 4.2, manual p. 237 (PDF p. 255), table (1)",
        operands: FORM_99_OPERANDS,
    },
    FormData {
        opcode: 100,
        mnemonic: "ldc",
        syntax: "ldc <imm16>, <dest>",
        minimum_size: 4,
        mask: 0xf8ff,
        value: 0xa8d5,
        encoding_bits: "1 1 0 1 0 1 0 1 1 0 1 0 1 DEST #IMM16",
        source: "Chapter 4.2, manual p. 237 (PDF p. 255), table (1)",
        operands: FORM_100_OPERANDS,
    },
    FormData {
        opcode: 101,
        mnemonic: "ldc",
        syntax: "ldc <imm24>, <dest>",
        minimum_size: 5,
        mask: 0xf8ff,
        value: 0x28d5,
        encoding_bits: "1 1 0 1 0 1 0 1 0 0 1 0 1 DEST #IMM24",
        source: "Chapter 4.2, manual p. 238 (PDF p. 256), table (2)",
        operands: FORM_101_OPERANDS,
    },
    FormData {
        opcode: 102,
        mnemonic: "ldc",
        syntax: "ldc <imm24>, <dest>",
        minimum_size: 5,
        mask: 0xf8ff,
        value: 0x68d5,
        encoding_bits: "1 1 0 1 0 1 0 1 0 1 1 0 1 DEST #IMM24",
        source: "Chapter 4.2, manual p. 238 (PDF p. 256), table (3)",
        operands: FORM_102_OPERANDS,
    },
    FormData {
        opcode: 103,
        mnemonic: "ldc",
        syntax: "ldc <src>, <dest>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x8d101,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 1 s1 s0 0 0 1 DEST dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 239 (PDF p. 257), table (4)",
        operands: FORM_103_OPERANDS,
    },
    FormData {
        opcode: 104,
        mnemonic: "ldc",
        syntax: "ldc <src>, <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0xd1,
        encoding_bits: "1 1 0 1 s4 s3 s2 1 s1 s0 0 0 0 DEST dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 239 (PDF p. 257), table (5)",
        operands: FORM_104_OPERANDS,
    },
    FormData {
        opcode: 105,
        mnemonic: "ldc",
        syntax: "ldc <src>, <dest>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0xd101,
        encoding_bits: "0000 0001 1 1 0 1 s4 s3 s2 1 s1 s0 0 0 0 DEST dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 240 (PDF p. 258), table (6)",
        operands: FORM_105_OPERANDS,
    },
    FormData {
        opcode: 106,
        mnemonic: "ldctx",
        syntax: "ldctx abs16,abs24",
        minimum_size: 7,
        mask: 0xffff,
        value: 0xc3b6,
        encoding_bits: "1 0 1 1 0 1 1 0 1 1 0 0 0 0 1 1 abs16 abs24",
        source: "Chapter 4.2, manual p. 240 (PDF p. 258), table (1)",
        operands: FORM_106_OPERANDS,
    },
    FormData {
        opcode: 107,
        mnemonic: "ldipl",
        syntax: "ldipl <imm>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0xe8d5,
        encoding_bits: "1 1 0 1 0 1 0 1 1 1 1 0 1 IMM3",
        source: "Chapter 4.2, manual p. 241 (PDF p. 259), table (1)",
        operands: FORM_107_OPERANDS,
    },
    FormData {
        opcode: 108,
        mnemonic: "max",
        syntax: "max.<size> <imm>,<dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x3f8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16 dsp24/abs24",
        source: "Chapter 4.2, manual p. 241 (PDF p. 259), table (1)",
        operands: FORM_108_OPERANDS,
    },
    FormData {
        opcode: 109,
        mnemonic: "max",
        syntax: "max.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0xd8001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 1 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 242 (PDF p. 260), table (2)",
        operands: FORM_109_OPERANDS,
    },
    FormData {
        opcode: 110,
        mnemonic: "min",
        syntax: "min.<size> <imm>,<dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x2f8001,
        encoding_bits: "0000 0001 1 0 0 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 243 (PDF p. 261), table (1)",
        operands: FORM_110_OPERANDS,
    },
    FormData {
        opcode: 111,
        mnemonic: "min",
        syntax: "min.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0xc8001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 1 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 244 (PDF p. 262), table (2)",
        operands: FORM_111_OPERANDS,
    },
    FormData {
        opcode: 112,
        mnemonic: "mov",
        syntax: "mov.<size>:g <imm>,<dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x2f90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 245 (PDF p. 263), table (1)",
        operands: FORM_112_OPERANDS,
    },
    FormData {
        opcode: 113,
        mnemonic: "mov",
        syntax: "mov.l:g <imm>,<dest>",
        minimum_size: 6,
        mask: 0x3ff1,
        value: 0x31b0,
        encoding_bits: "1 0 1 1 d4 d3 d2 0 d1 d0 1 1 0 0 0 1 dsp8 #IMM32 dsp16/abs16",
        source: "Chapter 4.2, manual p. 245 (PDF p. 263), table (2)",
        operands: FORM_113_OPERANDS,
    },
    FormData {
        opcode: 114,
        mnemonic: "mov",
        syntax: "mov.<size>:q <imm4>, <dest>",
        minimum_size: 2,
        mask: 0x30f0,
        value: 0x20f0,
        encoding_bits: "1 1 1 1 d4 d3 d2 SIZE d1 d0 1 0 IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 246 (PDF p. 264), table (3)",
        operands: FORM_114_OPERANDS,
    },
    FormData {
        opcode: 115,
        mnemonic: "mov",
        syntax: "mov.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x4,
        encoding_bits: "0 0 d1 d0 0 1 0 SIZE dsp8 #IMM8 abs16 #IMM16",
        source: "Chapter 4.2, manual p. 247 (PDF p. 265), table (4)",
        operands: FORM_115_OPERANDS,
    },
    FormData {
        opcode: 116,
        mnemonic: "mov",
        syntax: "mov.<size>:s <imm>,A0/A1",
        minimum_size: 3,
        mask: 0xde,
        value: 0x9c,
        encoding_bits: "1 0 SIZE 1 1 1 0 d0 #IMM16 #IMM24",
        source: "Chapter 4.2, manual p. 247 (PDF p. 265), table (5)",
        operands: FORM_116_OPERANDS,
    },
    FormData {
        opcode: 117,
        mnemonic: "mov",
        syntax: "mov.<size>:z #0, <dest>",
        minimum_size: 1,
        mask: 0xce,
        value: 0x2,
        encoding_bits: "0 0 d1 d0 0 0 1 SIZE dsp8 abs16",
        source: "Chapter 4.2, manual p. 248 (PDF p. 266), table (6)",
        operands: FORM_117_OPERANDS,
    },
    FormData {
        opcode: 118,
        mnemonic: "mov",
        syntax: "mov.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0xb80,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 1 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 249 (PDF p. 267), table (7)",
        operands: FORM_118_OPERANDS,
    },
    FormData {
        opcode: 119,
        mnemonic: "mov",
        syntax: "mov.l:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x381,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 1 d1 d0 s1 s0 0 0 1 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 250 (PDF p. 268), table (8)",
        operands: FORM_119_OPERANDS,
    },
    FormData {
        opcode: 120,
        mnemonic: "mov",
        syntax: "mov.<size>:s <src>, R0L/R0",
        minimum_size: 2,
        mask: 0xce,
        value: 0x8,
        encoding_bits: "0 0 s1 s0 1 0 0 SIZE dsp8 abs16",
        source: "Chapter 4.2, manual p. 251 (PDF p. 269), table (9)",
        operands: FORM_120_OPERANDS,
    },
    FormData {
        opcode: 121,
        mnemonic: "mov",
        syntax: "mov.<size>:s <src>, R1L/R1",
        minimum_size: 1,
        mask: 0xce,
        value: 0x4e,
        encoding_bits: "0 1 s1 s0 1 1 1 SIZE dsp8 abs16",
        source: "Chapter 4.2, manual p. 251 (PDF p. 269), table (10)",
        operands: FORM_121_OPERANDS,
    },
    FormData {
        opcode: 122,
        mnemonic: "mov",
        syntax: "mov.l:s <src>, A0/A1",
        minimum_size: 2,
        mask: 0xce,
        value: 0x48,
        encoding_bits: "0 1 s1 s0 1 0 0 d0 dsp8 abs16",
        source: "Chapter 4.2, manual p. 252 (PDF p. 270), table (12)",
        operands: FORM_122_OPERANDS,
    },
    FormData {
        opcode: 123,
        mnemonic: "mov",
        syntax: "mov.<size>:s R0L/R0, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x0,
        encoding_bits: "0 0 d1 d0 0 0 0 SIZE dsp8 abs16",
        source: "Chapter 4.2, manual p. 252 (PDF p. 270), table (11)",
        operands: FORM_123_OPERANDS,
    },
    FormData {
        opcode: 124,
        mnemonic: "mov",
        syntax: "mov.<size>:g dsp:8[SP], <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0xfb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 1 dsp8 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 253 (PDF p. 271), table (13)",
        operands: FORM_124_OPERANDS,
    },
    FormData {
        opcode: 125,
        mnemonic: "mov",
        syntax: "mov.<size>:g <src>, dsp:8[SP]",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0xfa0,
        encoding_bits: "1 0 1 0 s4 s3 s2 SIZE s1 s0 0 0 1 1 1 1 dsp8 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 253 (PDF p. 271), table (14)",
        operands: FORM_125_OPERANDS,
    },
    FormData {
        opcode: 126,
        mnemonic: "mova",
        syntax: "mova <src>, <dest>",
        minimum_size: 3,
        mask: 0x38f1,
        value: 0x18d1,
        encoding_bits: "1 1 0 1 s4 s3 s2 1 s1 s0 0 1 1 DEST dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 254 (PDF p. 272), table (1)",
        operands: FORM_126_OPERANDS,
    },
    FormData {
        opcode: 127,
        mnemonic: "movdir",
        syntax: "movdir R0L, <dest>",
        minimum_size: 3,
        mask: 0xee1ff,
        value: 0xea001,
        encoding_bits: "0000 0001 1 0 1 o2 d4 d3 d2 0 d1 d0 o1 o0 1 1 1 o3 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 255 (PDF p. 273), table (1)",
        operands: FORM_127_OPERANDS,
    },
    FormData {
        opcode: 128,
        mnemonic: "movdir",
        syntax: "movdir <src>, R0L",
        minimum_size: 3,
        mask: 0xee1ff,
        value: 0xea001,
        encoding_bits: "0000 0001 1 0 1 o2 s4 s3 s2 0 s1 s0 o1 o0 1 1 1 o3 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 256 (PDF p. 274), table (2)",
        operands: FORM_128_OPERANDS,
    },
    FormData {
        opcode: 129,
        mnemonic: "movx",
        syntax: "movx <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x11b0,
        encoding_bits: "1 0 1 1 d4 d3 d2 0 d1 d0 0 1 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 257 (PDF p. 275), table (1)",
        operands: FORM_129_OPERANDS,
    },
    FormData {
        opcode: 130,
        mnemonic: "mul",
        syntax: "mul.<size> <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x1f80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 257 (PDF p. 275), table (1)",
        operands: FORM_130_OPERANDS,
    },
    FormData {
        opcode: 131,
        mnemonic: "mul",
        syntax: "mul.<size> <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0xc80,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 1 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 258 (PDF p. 276), table (2)",
        operands: FORM_131_OPERANDS,
    },
    FormData {
        opcode: 132,
        mnemonic: "mul",
        syntax: "mul.l <src>, R2R0",
        minimum_size: 3,
        mask: 0x3ff1ff,
        value: 0x1f8101,
        encoding_bits: "0000 0001 1 0 0 0 s4 s3 s2 1 s1 s0 0 1 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 259 (PDF p. 277), table (3)",
        operands: FORM_132_OPERANDS,
    },
    FormData {
        opcode: 133,
        mnemonic: "mulex",
        syntax: "mulex <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x3ec1,
        encoding_bits: "1 1 0 0 s4 s3 s2 1 s1 s0 1 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 260 (PDF p. 278), table (1)",
        operands: FORM_133_OPERANDS,
    },
    FormData {
        opcode: 134,
        mnemonic: "mulu",
        syntax: "mulu.<size> <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0xf80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 260 (PDF p. 278), table (1)",
        operands: FORM_134_OPERANDS,
    },
    FormData {
        opcode: 135,
        mnemonic: "mulu",
        syntax: "mulu.<size> <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0x480,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 1 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 261 (PDF p. 279), table (2)",
        operands: FORM_135_OPERANDS,
    },
    FormData {
        opcode: 136,
        mnemonic: "mulu",
        syntax: "mulu.l <src>, R2R0",
        minimum_size: 3,
        mask: 0x3ff1ff,
        value: 0xf8101,
        encoding_bits: "0000 0001 1 0 0 0 s4 s3 s2 1 s1 s0 0 0 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 262 (PDF p. 280), table (3)",
        operands: FORM_136_OPERANDS,
    },
    FormData {
        opcode: 137,
        mnemonic: "neg",
        syntax: "neg.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x2fa0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 263 (PDF p. 281), table (1)",
        operands: FORM_137_OPERANDS,
    },
    FormData {
        opcode: 138,
        mnemonic: "nop",
        syntax: "nop",
        minimum_size: 1,
        mask: 0xff,
        value: 0xde,
        encoding_bits: "1 1 0 1 1 1 1 0",
        source: "Chapter 4.2, manual p. 263 (PDF p. 281), table (1)",
        operands: FORM_138_OPERANDS,
    },
    FormData {
        opcode: 139,
        mnemonic: "or",
        syntax: "or.<size>:g <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x2f80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 264 (PDF p. 282), table (1)",
        operands: FORM_139_OPERANDS,
    },
    FormData {
        opcode: 140,
        mnemonic: "or",
        syntax: "or.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0x44,
        encoding_bits: "0 1 d1 d0 0 1 0 SIZE dsp8 #IMM8 abs16 #IMM16",
        source: "Chapter 4.2, manual p. 265 (PDF p. 283), table (2)",
        operands: FORM_140_OPERANDS,
    },
    FormData {
        opcode: 141,
        mnemonic: "or",
        syntax: "or.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0x580,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 1 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 266 (PDF p. 284), table (3)",
        operands: FORM_141_OPERANDS,
    },
    FormData {
        opcode: 142,
        mnemonic: "popc",
        syntax: "popc <dest>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0xa8d3,
        encoding_bits: "1 1 0 1 0 0 1 1 1 0 1 0 1 DEST",
        source: "Chapter 4.2, manual p. 267 (PDF p. 285), table (1)",
        operands: FORM_142_OPERANDS,
    },
    FormData {
        opcode: 143,
        mnemonic: "pop",
        syntax: "pop.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x2fb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 267 (PDF p. 285), table (1)",
        operands: FORM_143_OPERANDS,
    },
    FormData {
        opcode: 144,
        mnemonic: "popc",
        syntax: "popc <dest>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0x28d3,
        encoding_bits: "1 1 0 1 0 0 1 1 0 0 1 0 1 DEST",
        source: "Chapter 4.2, manual p. 268 (PDF p. 286), table (2)",
        operands: FORM_144_OPERANDS,
    },
    FormData {
        opcode: 145,
        mnemonic: "popm",
        syntax: "popm <dest>",
        minimum_size: 2,
        mask: 0xff,
        value: 0x8e,
        encoding_bits: "1 0 0 0 1 1 1 0 DEST",
        source: "Chapter 4.2, manual p. 268 (PDF p. 286), table (1)",
        operands: FORM_145_OPERANDS,
    },
    FormData {
        opcode: 146,
        mnemonic: "push",
        syntax: "push.<size> <imm>",
        minimum_size: 2,
        mask: 0xfe,
        value: 0xae,
        encoding_bits: "1 0 1 0 1 1 1 SIZE #IMM8 #IMM16",
        source: "Chapter 4.2, manual p. 269 (PDF p. 287), table (1)",
        operands: FORM_146_OPERANDS,
    },
    FormData {
        opcode: 147,
        mnemonic: "push",
        syntax: "push.<size> <src>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0xec0,
        encoding_bits: "1 1 0 0 s4 s3 s2 SIZE s1 s0 0 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 269 (PDF p. 287), table (2)",
        operands: FORM_147_OPERANDS,
    },
    FormData {
        opcode: 148,
        mnemonic: "push",
        syntax: "push.l <src>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x1a0,
        encoding_bits: "1 0 1 0 s4 s3 s2 0 s1 s0 0 0 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 270 (PDF p. 288), table (4)",
        operands: FORM_148_OPERANDS,
    },
    FormData {
        opcode: 149,
        mnemonic: "push",
        syntax: "push.l <imm32>",
        minimum_size: 6,
        mask: 0xffff,
        value: 0x53b6,
        encoding_bits: "1 0 1 1 0 1 1 0 0 1 0 1 0 0 1 1 #IMM32",
        source: "Chapter 4.2, manual p. 270 (PDF p. 288), table (3)",
        operands: FORM_149_OPERANDS,
    },
    FormData {
        opcode: 150,
        mnemonic: "pushc",
        syntax: "pushc <src>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0xa8d1,
        encoding_bits: "1 1 0 1 0 0 0 1 1 0 1 0 1 SRC",
        source: "Chapter 4.2, manual p. 271 (PDF p. 289), table (1)",
        operands: FORM_150_OPERANDS,
    },
    FormData {
        opcode: 151,
        mnemonic: "pusha",
        syntax: "pusha <src>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x1b0,
        encoding_bits: "1 0 1 1 s4 s3 s2 0 s1 s0 0 0 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 271 (PDF p. 289), table (1)",
        operands: FORM_151_OPERANDS,
    },
    FormData {
        opcode: 152,
        mnemonic: "pushc",
        syntax: "pushc <src>",
        minimum_size: 2,
        mask: 0xf8ff,
        value: 0x28d1,
        encoding_bits: "1 1 0 1 0 0 0 1 0 0 1 0 1 SRC",
        source: "Chapter 4.2, manual p. 272 (PDF p. 290), table (2)",
        operands: FORM_152_OPERANDS,
    },
    FormData {
        opcode: 153,
        mnemonic: "pushm",
        syntax: "pushm <src>",
        minimum_size: 2,
        mask: 0xff,
        value: 0x8f,
        encoding_bits: "1 0 0 0 1 1 1 1 SRC",
        source: "Chapter 4.2, manual p. 272 (PDF p. 290), table (1)",
        operands: FORM_153_OPERANDS,
    },
    FormData {
        opcode: 154,
        mnemonic: "rmpa",
        syntax: "rmpa.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x43b8,
        encoding_bits: "1 0 1 1 1 0 0 0 0 1 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 273 (PDF p. 291), table (1)",
        operands: FORM_154_OPERANDS,
    },
    FormData {
        opcode: 155,
        mnemonic: "reit",
        syntax: "reit",
        minimum_size: 1,
        mask: 0xff,
        value: 0x9e,
        encoding_bits: "1 0 0 1 1 1 1 0",
        source: "Chapter 4.2, manual p. 273 (PDF p. 291), table (1)",
        operands: FORM_155_OPERANDS,
    },
    FormData {
        opcode: 156,
        mnemonic: "rolc",
        syntax: "rolc.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x2eb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 274 (PDF p. 292), table (1)",
        operands: FORM_156_OPERANDS,
    },
    FormData {
        opcode: 157,
        mnemonic: "rorc",
        syntax: "rorc.<size> <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x2ea0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 274 (PDF p. 292), table (1)",
        operands: FORM_157_OPERANDS,
    },
    FormData {
        opcode: 158,
        mnemonic: "rot",
        syntax: "rot.<size> <imm>, <dest>",
        minimum_size: 2,
        mask: 0x30f0,
        value: 0x20e0,
        encoding_bits: "1 1 1 0 d4 d3 d2 SIZE d1 d0 1 0 IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 275 (PDF p. 293), table (1)",
        operands: FORM_158_OPERANDS,
    },
    FormData {
        opcode: 159,
        mnemonic: "rot",
        syntax: "rot.<size> R1H, <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x3fa0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 276 (PDF p. 294), table (2)",
        operands: FORM_159_OPERANDS,
    },
    FormData {
        opcode: 160,
        mnemonic: "rts",
        syntax: "rts",
        minimum_size: 1,
        mask: 0xff,
        value: 0xdf,
        encoding_bits: "1 1 0 1 1 1 1 1",
        source: "Chapter 4.2, manual p. 276 (PDF p. 294), table (1)",
        operands: FORM_160_OPERANDS,
    },
    FormData {
        opcode: 161,
        mnemonic: "sbb",
        syntax: "sbb.<size> <imm>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0ff,
        value: 0x2e9001,
        encoding_bits: "0000 0001 1 0 0 1 d4 d3 d2 SIZE d1 d0 1 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 277 (PDF p. 295), table (1)",
        operands: FORM_161_OPERANDS,
    },
    FormData {
        opcode: 162,
        mnemonic: "sbb",
        syntax: "sbb.<size> <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x68001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 0 1 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 278 (PDF p. 296), table (2)",
        operands: FORM_162_OPERANDS,
    },
    FormData {
        opcode: 163,
        mnemonic: "sbjnz",
        syntax: "sbjnz.<size> <imm>, <dest>, <label>",
        minimum_size: 3,
        mask: 0x30f0,
        value: 0x10f0,
        encoding_bits: "1 1 1 1 d4 d3 d2 SIZE d1 d0 0 1 IMM4 dsp8 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 279 (PDF p. 297), table (1)",
        operands: FORM_163_OPERANDS,
    },
    FormData {
        opcode: 164,
        mnemonic: "sccnd",
        syntax: "sc<cond> <dest>",
        minimum_size: 2,
        mask: 0x30f1,
        value: 0x30d1,
        encoding_bits: "1 1 0 1 d4 d3 d2 1 d1 d0 1 1 CND dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 280 (PDF p. 298), table (1)",
        operands: FORM_164_OPERANDS,
    },
    FormData {
        opcode: 165,
        mnemonic: "scmpu",
        syntax: "scmpu.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0xc3b8,
        encoding_bits: "1 0 1 1 1 0 0 0 1 1 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 281 (PDF p. 299), table (1)",
        operands: FORM_165_OPERANDS,
    },
    FormData {
        opcode: 166,
        mnemonic: "sha",
        syntax: "sha.<size> <imm>, <dest>",
        minimum_size: 2,
        mask: 0x30f0,
        value: 0xf0,
        encoding_bits: "1 1 1 1 d4 d3 d2 SIZE d1 d0 0 0 IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 282 (PDF p. 300), table (1)",
        operands: FORM_166_OPERANDS,
    },
    FormData {
        opcode: 167,
        mnemonic: "sha",
        syntax: "sha.<size> R1H, <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x3eb0,
        encoding_bits: "1 0 1 1 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 283 (PDF p. 301), table (3)",
        operands: FORM_167_OPERANDS,
    },
    FormData {
        opcode: 168,
        mnemonic: "sha",
        syntax: "sha.l <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x21a0,
        encoding_bits: "1 0 1 0 d4 d3 d2 0 d1 d0 1 0 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 283 (PDF p. 301), table (2)",
        operands: FORM_168_OPERANDS,
    },
    FormData {
        opcode: 169,
        mnemonic: "sha",
        syntax: "sha.l R1H, <dest>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x11c0,
        encoding_bits: "1 1 0 0 d4 d3 d2 0 d1 d0 0 1 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 284 (PDF p. 302), table (4)",
        operands: FORM_169_OPERANDS,
    },
    FormData {
        opcode: 170,
        mnemonic: "shanc",
        syntax: "shanc.l <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x21c0,
        encoding_bits: "1 1 0 0 d4 d3 d2 0 d1 d0 1 0 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 284 (PDF p. 302), table (1)",
        operands: FORM_170_OPERANDS,
    },
    FormData {
        opcode: 171,
        mnemonic: "shl",
        syntax: "shl.<size> <imm>, <dest>",
        minimum_size: 2,
        mask: 0x30f0,
        value: 0xe0,
        encoding_bits: "1 1 1 0 d4 d3 d2 SIZE d1 d0 0 0 #IMM4 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 285 (PDF p. 303), table (1)",
        operands: FORM_171_OPERANDS,
    },
    FormData {
        opcode: 172,
        mnemonic: "shl",
        syntax: "shl.l <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x2190,
        encoding_bits: "1 0 0 1 d4 d3 d2 0 d1 d0 1 0 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 286 (PDF p. 304), table (2)",
        operands: FORM_172_OPERANDS,
    },
    FormData {
        opcode: 173,
        mnemonic: "shl",
        syntax: "shl.<size> R1H, <dest>",
        minimum_size: 2,
        mask: 0x3ff0,
        value: 0x3ea0,
        encoding_bits: "1 0 1 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 0 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 286 (PDF p. 304), table (3)",
        operands: FORM_173_OPERANDS,
    },
    FormData {
        opcode: 174,
        mnemonic: "shl",
        syntax: "shl.l R1H, <dest>",
        minimum_size: 2,
        mask: 0x3ff1,
        value: 0x1c0,
        encoding_bits: "1 1 0 0 d4 d3 d2 0 d1 d0 0 0 0 0 0 1 dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 287 (PDF p. 305), table (4)",
        operands: FORM_174_OPERANDS,
    },
    FormData {
        opcode: 175,
        mnemonic: "sin",
        syntax: "sin.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x83b2,
        encoding_bits: "1 0 1 1 0 0 1 0 1 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 288 (PDF p. 306), table (1)",
        operands: FORM_175_OPERANDS,
    },
    FormData {
        opcode: 176,
        mnemonic: "shlnc",
        syntax: "shlnc.l <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x2180,
        encoding_bits: "1 0 0 0 d4 d3 d2 0 d1 d0 1 0 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 288 (PDF p. 306), table (1)",
        operands: FORM_176_OPERANDS,
    },
    FormData {
        opcode: 177,
        mnemonic: "smovb",
        syntax: "smovb.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x83b6,
        encoding_bits: "1 0 1 1 0 1 1 0 1 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 289 (PDF p. 307), table (1)",
        operands: FORM_177_OPERANDS,
    },
    FormData {
        opcode: 178,
        mnemonic: "smovf",
        syntax: "smovf.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x83b0,
        encoding_bits: "1 0 1 1 0 0 0 0 1 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 289 (PDF p. 307), table (1)",
        operands: FORM_178_OPERANDS,
    },
    FormData {
        opcode: 179,
        mnemonic: "smovu",
        syntax: "smovu.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x83b8,
        encoding_bits: "1 0 1 1 1 0 0 0 1 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 290 (PDF p. 308), table (1)",
        operands: FORM_179_OPERANDS,
    },
    FormData {
        opcode: 180,
        mnemonic: "sout",
        syntax: "sout.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x83b4,
        encoding_bits: "1 0 1 1 0 1 0 0 1 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 290 (PDF p. 308), table (1)",
        operands: FORM_180_OPERANDS,
    },
    FormData {
        opcode: 181,
        mnemonic: "sstr",
        syntax: "sstr.<size>",
        minimum_size: 2,
        mask: 0xefff,
        value: 0x3b8,
        encoding_bits: "1 0 1 1 1 0 0 0 0 0 0 SIZE 0 0 1 1",
        source: "Chapter 4.2, manual p. 291 (PDF p. 309), table (1)",
        operands: FORM_181_OPERANDS,
    },
    FormData {
        opcode: 182,
        mnemonic: "stc",
        syntax: "stc <src>, <dest>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x10d101,
        encoding_bits: "0000 0001 1 1 0 1 d4 d3 d2 1 d1 d0 0 1 0 SRC dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 291 (PDF p. 309), table (1)",
        operands: FORM_182_OPERANDS,
    },
    FormData {
        opcode: 183,
        mnemonic: "stc",
        syntax: "stc <src>, <dest>",
        minimum_size: 2,
        mask: 0x38f1,
        value: 0x10d1,
        encoding_bits: "1 1 0 1 d4 d3 d2 1 d1 d0 0 1 0 SRC dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 292 (PDF p. 310), table (3)",
        operands: FORM_183_OPERANDS,
    },
    FormData {
        opcode: 184,
        mnemonic: "stc",
        syntax: "stc <src>, <dest>",
        minimum_size: 3,
        mask: 0x38f1ff,
        value: 0x18d101,
        encoding_bits: "0000 0001 1 1 0 1 d4 d3 d2 1 d1 d0 0 1 1 SRC dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 292 (PDF p. 310), table (2)",
        operands: FORM_184_OPERANDS,
    },
    FormData {
        opcode: 185,
        mnemonic: "stctx",
        syntax: "stctx abs16, abs24",
        minimum_size: 7,
        mask: 0xffff,
        value: 0xd3b6,
        encoding_bits: "1 0 1 1 0 1 1 0 1 1 0 1 0 0 1 1 abs16 abs24",
        source: "Chapter 4.2, manual p. 293 (PDF p. 311), table (1)",
        operands: FORM_185_OPERANDS,
    },
    FormData {
        opcode: 186,
        mnemonic: "stnz",
        syntax: "stnz.<size> <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x1f90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 0 1 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 293 (PDF p. 311), table (1)",
        operands: FORM_186_OPERANDS,
    },
    FormData {
        opcode: 187,
        mnemonic: "stzx",
        syntax: "stzx.<size> <imm1>, <imm2>, <dest>",
        minimum_size: 4,
        mask: 0x3ff0,
        value: 0x3f90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 1 dsp8 #IMM8-1 #IMM8-2 dsp16/abs16 #IMM16-1 #IMM16-2",
        source: "Chapter 4.2, manual p. 294 (PDF p. 312), table (1)",
        operands: FORM_187_OPERANDS,
    },
    FormData {
        opcode: 188,
        mnemonic: "stz",
        syntax: "stz.<size> <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0xf90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 1 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 294 (PDF p. 312), table (1)",
        operands: FORM_188_OPERANDS,
    },
    FormData {
        opcode: 189,
        mnemonic: "sub",
        syntax: "sub.<size>:g <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x3e80,
        encoding_bits: "1 0 0 0 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 295 (PDF p. 313), table (1)",
        operands: FORM_189_OPERANDS,
    },
    FormData {
        opcode: 190,
        mnemonic: "sub",
        syntax: "sub.l:g <imm>, <dest>",
        minimum_size: 6,
        mask: 0x3ff1,
        value: 0x3190,
        encoding_bits: "1 0 0 1 d4 d3 d2 0 d1 d0 1 1 0 0 0 1 dsp8 #IMM32 dsp16/abs16",
        source: "Chapter 4.2, manual p. 295 (PDF p. 313), table (2)",
        operands: FORM_190_OPERANDS,
    },
    FormData {
        opcode: 191,
        mnemonic: "sub",
        syntax: "sub.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0xe,
        encoding_bits: "0 0 d1 d0 1 1 1 SIZE dsp8 #IMM8 abs16 #IMM16",
        source: "Chapter 4.2, manual p. 296 (PDF p. 314), table (3)",
        operands: FORM_191_OPERANDS,
    },
    FormData {
        opcode: 192,
        mnemonic: "sub",
        syntax: "sub.<size>:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0xa80,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 1 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 297 (PDF p. 315), table (4)",
        operands: FORM_192_OPERANDS,
    },
    FormData {
        opcode: 193,
        mnemonic: "sub",
        syntax: "sub.l:g <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x81,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 1 d1 d0 s1 s0 0 0 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 298 (PDF p. 316), table (5)",
        operands: FORM_193_OPERANDS,
    },
    FormData {
        opcode: 194,
        mnemonic: "subx",
        syntax: "subx <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff1,
        value: 0x1190,
        encoding_bits: "1 0 0 1 d4 d3 d2 0 d1 d0 0 1 0 0 0 1 dsp8 #IMM8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 299 (PDF p. 317), table (1)",
        operands: FORM_194_OPERANDS,
    },
    FormData {
        opcode: 195,
        mnemonic: "subx",
        syntax: "subx <src>, <dest>",
        minimum_size: 2,
        mask: 0xf81,
        value: 0x80,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 0 d1 d0 s1 s0 0 0 0 0 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 300 (PDF p. 318), table (2)",
        operands: FORM_195_OPERANDS,
    },
    FormData {
        opcode: 196,
        mnemonic: "tst",
        syntax: "tst.<size>:s <imm>, <dest>",
        minimum_size: 2,
        mask: 0xce,
        value: 0xc,
        encoding_bits: "0 0 d1 d0 1 1 0 SIZE dsp8 #IMM8 abs16 #IMM16",
        source: "Chapter 4.2, manual p. 301 (PDF p. 319), table (2)",
        operands: FORM_196_OPERANDS,
    },
    FormData {
        opcode: 197,
        mnemonic: "tst",
        syntax: "tst.<size>:g <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0x3e90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 1 1 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 301 (PDF p. 319), table (1)",
        operands: FORM_197_OPERANDS,
    },
    FormData {
        opcode: 198,
        mnemonic: "tst",
        syntax: "tst.<size>:g <src>, <dest>",
        minimum_size: 3,
        mask: 0xf80ff,
        value: 0x98001,
        encoding_bits: "0000 0001 1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 302 (PDF p. 320), table (3)",
        operands: FORM_198_OPERANDS,
    },
    FormData {
        opcode: 199,
        mnemonic: "und",
        syntax: "und",
        minimum_size: 1,
        mask: 0xff,
        value: 0xff,
        encoding_bits: "1 1 1 1 1 1 1 1",
        source: "Chapter 4.2, manual p. 303 (PDF p. 321), table (1)",
        operands: FORM_199_OPERANDS,
    },
    FormData {
        opcode: 200,
        mnemonic: "wait",
        syntax: "wait",
        minimum_size: 2,
        mask: 0xffff,
        value: 0x3b2,
        encoding_bits: "1 0 1 1 0 0 1 0 0 0 0 0 0 0 1 1",
        source: "Chapter 4.2, manual p. 303 (PDF p. 321), table (1)",
        operands: FORM_200_OPERANDS,
    },
    FormData {
        opcode: 201,
        mnemonic: "xchg",
        syntax: "xchg.<size> <src>, <dest>",
        minimum_size: 2,
        mask: 0x38f0,
        value: 0x8d0,
        encoding_bits: "1 1 0 1 d4 d3 d2 SIZE d1 d0 0 0 1 SRC dsp8 dsp16/abs16",
        source: "Chapter 4.2, manual p. 304 (PDF p. 322), table (1)",
        operands: FORM_201_OPERANDS,
    },
    FormData {
        opcode: 202,
        mnemonic: "xor",
        syntax: "xor.<size> <imm>, <dest>",
        minimum_size: 3,
        mask: 0x3ff0,
        value: 0xe90,
        encoding_bits: "1 0 0 1 d4 d3 d2 SIZE d1 d0 0 0 1 1 1 0 dsp8 #IMM8 dsp16/abs16 #IMM16",
        source: "Chapter 4.2, manual p. 304 (PDF p. 322), table (1)",
        operands: FORM_202_OPERANDS,
    },
    FormData {
        opcode: 203,
        mnemonic: "xor",
        syntax: "xor.<size> <src>, <dest>",
        minimum_size: 2,
        mask: 0xf80,
        value: 0x980,
        encoding_bits: "1 s4 s3 s2 d4 d3 d2 SIZE d1 d0 s1 s0 1 0 0 1 dsp8 dsp8 dsp16/abs16 dsp16/abs16",
        source: "Chapter 4.2, manual p. 305 (PDF p. 323), table (2)",
        operands: FORM_203_OPERANDS,
    },
];

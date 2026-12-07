//! Static C-SKY V2 instruction tables derived from `docs/provenance/cleanroom/csky.toml`.

use stratum_asm::{BitSlice, OperandKind, StaticInstructionDef};

/// Number of structured architectural forms in [`STRUCTURED_TABLE`].
pub const STRUCTURED_FORMS: usize = 258;

/// Number of raw lossless preservation forms.
pub const RAW_FORMS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegClass {
    Gpr,
    GprLow16,
    GprLow8,
    Fpr,
    Cr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandRule {
    Register {
        class: RegClass,
        slices: &'static [BitSlice],
    },
    Immediate {
        slices: &'static [BitSlice],
        scale: i128,
        bias: i128,
        min: i128,
        max: i128,
        one_hot_shift: bool,
        sub_lsb: bool,
    },
    Branch {
        slices: &'static [BitSlice],
        scale: i128,
        min: i128,
        max: i128,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct CskyForm {
    pub opcode: u32,
    pub mnemonic: &'static str,
    pub size: u8,
    pub feature: &'static str,
    pub mask: u32,
    pub value: u32,
    pub operands: &'static [OperandRule],
}

pub const STRUCTURED_TABLE: &[CskyForm] = &[
    CskyForm {
        opcode: 1,
        mnemonic: "nop16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_6c03,
        operands: &[],
    },
    CskyForm {
        opcode: 2,
        mnemonic: "rts16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_783c,
        operands: &[],
    },
    CskyForm {
        opcode: 3,
        mnemonic: "bkpt16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_0000,
        operands: &[],
    },
    CskyForm {
        opcode: 4,
        mnemonic: "nie",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_1460,
        operands: &[],
    },
    CskyForm {
        opcode: 5,
        mnemonic: "nir",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_1461,
        operands: &[],
    },
    CskyForm {
        opcode: 6,
        mnemonic: "ipush16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_1462,
        operands: &[],
    },
    CskyForm {
        opcode: 7,
        mnemonic: "ipop16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_1463,
        operands: &[],
    },
    CskyForm {
        opcode: 8,
        mnemonic: "nop32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc400_4820,
        operands: &[],
    },
    CskyForm {
        opcode: 9,
        mnemonic: "rts32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xe8cf_0000,
        operands: &[],
    },
    CskyForm {
        opcode: 10,
        mnemonic: "rte32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc000_4020,
        operands: &[],
    },
    CskyForm {
        opcode: 11,
        mnemonic: "rfi32",
        size: 4,
        feature: "ck810",
        mask: 0xffff_ffff,
        value: 0xc000_4420,
        operands: &[],
    },
    CskyForm {
        opcode: 12,
        mnemonic: "sync32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc000_0420,
        operands: &[],
    },
    CskyForm {
        opcode: 13,
        mnemonic: "wait",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc000_4c20,
        operands: &[],
    },
    CskyForm {
        opcode: 14,
        mnemonic: "doze",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc000_5020,
        operands: &[],
    },
    CskyForm {
        opcode: 15,
        mnemonic: "stop",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc000_4820,
        operands: &[],
    },
    CskyForm {
        opcode: 16,
        mnemonic: "idly4",
        size: 4,
        feature: "ck801",
        mask: 0xffff_ffff,
        value: 0xc060_1c20,
        operands: &[],
    },
    CskyForm {
        opcode: 17,
        mnemonic: "jmp16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffc3,
        value: 0x0000_7800,
        operands: &[OperandRule::Register {
            class: RegClass::GprLow16,
            slices: &[BitSlice {
                instruction_lsb: 2,
                value_lsb: 0,
                width: 4,
            }],
        }],
    },
    CskyForm {
        opcode: 18,
        mnemonic: "jsr16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffc3,
        value: 0x0000_7bc1,
        operands: &[OperandRule::Register {
            class: RegClass::GprLow16,
            slices: &[BitSlice {
                instruction_lsb: 2,
                value_lsb: 0,
                width: 4,
            }],
        }],
    },
    CskyForm {
        opcode: 19,
        mnemonic: "tstnbz16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffc3,
        value: 0x0000_6803,
        operands: &[OperandRule::Register {
            class: RegClass::GprLow16,
            slices: &[BitSlice {
                instruction_lsb: 2,
                value_lsb: 0,
                width: 4,
            }],
        }],
    },
    CskyForm {
        opcode: 20,
        mnemonic: "mvcv",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc3f,
        value: 0x0000_6403,
        operands: &[OperandRule::Register {
            class: RegClass::GprLow16,
            slices: &[BitSlice {
                instruction_lsb: 6,
                value_lsb: 0,
                width: 4,
            }],
        }],
    },
    CskyForm {
        opcode: 21,
        mnemonic: "jmp32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffff,
        value: 0xe8c0_0000,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 22,
        mnemonic: "jsr32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffff,
        value: 0xe8e0_0000,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 23,
        mnemonic: "mvc32",
        size: 4,
        feature: "ck810",
        mask: 0xffff_ffe0,
        value: 0xc400_0500,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 24,
        mnemonic: "mvcv32",
        size: 4,
        feature: "ck810",
        mask: 0xffff_ffe0,
        value: 0xc400_0600,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 25,
        mnemonic: "clrf",
        size: 4,
        feature: "ck810",
        mask: 0xfc1f_ffff,
        value: 0xc400_2c20,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 21,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 26,
        mnemonic: "clrt",
        size: 4,
        feature: "ck810",
        mask: 0xfc1f_ffff,
        value: 0xc400_2c40,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 21,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 27,
        mnemonic: "tstnbz32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffff,
        value: 0xc400_2100,
        operands: &[OperandRule::Register {
            class: RegClass::Gpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 28,
        mnemonic: "trap",
        size: 4,
        feature: "ck801",
        mask: 0xffff_f3ff,
        value: 0xc000_2020,
        operands: &[OperandRule::Immediate {
            slices: &[BitSlice {
                instruction_lsb: 10,
                value_lsb: 0,
                width: 2,
            }],
            scale: 1,
            bias: 0,
            min: 0,
            max: 3,
            one_hot_shift: false,
            sub_lsb: false,
        }],
    },
    CskyForm {
        opcode: 29,
        mnemonic: "br16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc00,
        value: 0x0000_0400,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 10,
            }],
            scale: 2,
            min: -1024,
            max: 1022,
        }],
    },
    CskyForm {
        opcode: 30,
        mnemonic: "bt16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc00,
        value: 0x0000_0800,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 10,
            }],
            scale: 2,
            min: -1024,
            max: 1022,
        }],
    },
    CskyForm {
        opcode: 31,
        mnemonic: "bf16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc00,
        value: 0x0000_0c00,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 10,
            }],
            scale: 2,
            min: -1024,
            max: 1022,
        }],
    },
    CskyForm {
        opcode: 32,
        mnemonic: "br32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_0000,
        value: 0xe800_0000,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 16,
            }],
            scale: 2,
            min: -65536,
            max: 65534,
        }],
    },
    CskyForm {
        opcode: 33,
        mnemonic: "bt32",
        size: 4,
        feature: "ck802",
        mask: 0xffff_0000,
        value: 0xe860_0000,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 16,
            }],
            scale: 2,
            min: -65536,
            max: 65534,
        }],
    },
    CskyForm {
        opcode: 34,
        mnemonic: "bf32",
        size: 4,
        feature: "ck802",
        mask: 0xffff_0000,
        value: 0xe840_0000,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 16,
            }],
            scale: 2,
            min: -65536,
            max: 65534,
        }],
    },
    CskyForm {
        opcode: 35,
        mnemonic: "bsr32",
        size: 4,
        feature: "ck801",
        mask: 0xfc00_0000,
        value: 0xe000_0000,
        operands: &[OperandRule::Branch {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 26,
            }],
            scale: 2,
            min: -67_108_864,
            max: 67_108_862,
        }],
    },
    CskyForm {
        opcode: 36,
        mnemonic: "bez32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xe900_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Branch {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 2,
                min: -65536,
                max: 65534,
            },
        ],
    },
    CskyForm {
        opcode: 37,
        mnemonic: "bnez32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xe920_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Branch {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 2,
                min: -65536,
                max: 65534,
            },
        ],
    },
    CskyForm {
        opcode: 38,
        mnemonic: "bhz32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xe940_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Branch {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 2,
                min: -65536,
                max: 65534,
            },
        ],
    },
    CskyForm {
        opcode: 39,
        mnemonic: "blsz32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xe960_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Branch {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 2,
                min: -65536,
                max: 65534,
            },
        ],
    },
    CskyForm {
        opcode: 40,
        mnemonic: "blz32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xe980_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Branch {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 2,
                min: -65536,
                max: 65534,
            },
        ],
    },
    CskyForm {
        opcode: 41,
        mnemonic: "mov16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6c03,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 42,
        mnemonic: "addu16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 43,
        mnemonic: "subu16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6002,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 44,
        mnemonic: "and16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 45,
        mnemonic: "or16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6c00,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 46,
        mnemonic: "xor16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6c01,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 47,
        mnemonic: "nor16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6c02,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 48,
        mnemonic: "andn16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6801,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 49,
        mnemonic: "mult16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7c00,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 50,
        mnemonic: "lsl16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 51,
        mnemonic: "lsr16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7001,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 52,
        mnemonic: "asr16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7002,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 53,
        mnemonic: "rotl16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7003,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 54,
        mnemonic: "cmphs16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6400,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 55,
        mnemonic: "cmplt16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6401,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 56,
        mnemonic: "cmpne16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6402,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 57,
        mnemonic: "tst16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6802,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 58,
        mnemonic: "zextb16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7400,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 59,
        mnemonic: "zexth16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7401,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 60,
        mnemonic: "sextb16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7402,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 61,
        mnemonic: "sexth16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_7403,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 62,
        mnemonic: "addc16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6001,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 63,
        mnemonic: "subc16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc03,
        value: 0x0000_6003,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 6,
                    value_lsb: 0,
                    width: 4,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow16,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 4,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 64,
        mnemonic: "mov32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_4820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 65,
        mnemonic: "movt32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_0c40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 66,
        mnemonic: "movf32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_0c20,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 67,
        mnemonic: "abs32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_0200,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 68,
        mnemonic: "brev32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_6200,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 69,
        mnemonic: "ff1",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_7c40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 70,
        mnemonic: "revb32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_6080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 71,
        mnemonic: "revh32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_6100,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 72,
        mnemonic: "zextb",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_54e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 73,
        mnemonic: "zexth",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_55e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 74,
        mnemonic: "sextb",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_58e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 75,
        mnemonic: "sexth",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc400_59e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 76,
        mnemonic: "cmphs32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_0420,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 77,
        mnemonic: "cmplt32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_0440,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 78,
        mnemonic: "cmpne32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_0480,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 79,
        mnemonic: "tst32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_2080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 80,
        mnemonic: "addu16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f803,
        value: 0x0000_5800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 3,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 81,
        mnemonic: "subu16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f803,
        value: 0x0000_5801,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 3,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 82,
        mnemonic: "addu32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 83,
        mnemonic: "subu32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 84,
        mnemonic: "addc32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0040,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 85,
        mnemonic: "subc32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0100,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 86,
        mnemonic: "and32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 87,
        mnemonic: "or32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2420,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 88,
        mnemonic: "xor32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2440,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 89,
        mnemonic: "nor32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2480,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 90,
        mnemonic: "andn32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2040,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 91,
        mnemonic: "lsl32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 92,
        mnemonic: "lsr32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4040,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 93,
        mnemonic: "asr32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 94,
        mnemonic: "rotl32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4100,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 95,
        mnemonic: "mult32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_8420,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 96,
        mnemonic: "mul.s32",
        size: 4,
        feature: "ck860",
        mask: 0xfc00_ffe0,
        value: 0xf800_8200,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 97,
        mnemonic: "mul.u32",
        size: 4,
        feature: "ck860",
        mask: 0xfc00_ffe0,
        value: 0xf800_8000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 98,
        mnemonic: "mula.s32",
        size: 4,
        feature: "ck860",
        mask: 0xfc00_ffe0,
        value: 0xf800_8280,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 99,
        mnemonic: "mula.u32",
        size: 4,
        feature: "ck860",
        mask: 0xfc00_ffe0,
        value: 0xf800_8080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 100,
        mnemonic: "divs32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_8040,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 101,
        mnemonic: "divu32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_8020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 102,
        mnemonic: "ixh32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 103,
        mnemonic: "ixw32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0840,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 104,
        mnemonic: "ixd32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_0880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 105,
        mnemonic: "addi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f803,
        value: 0x0000_5802,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 3,
                }],
                scale: 1,
                bias: 1,
                min: 1,
                max: 8,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 106,
        mnemonic: "subi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f803,
        value: 0x0000_5803,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 2,
                    value_lsb: 0,
                    width: 3,
                }],
                scale: 1,
                bias: 1,
                min: 1,
                max: 8,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 107,
        mnemonic: "lsli16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_4000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 108,
        mnemonic: "lsri16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_4800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 109,
        mnemonic: "asri16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_5000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 110,
        mnemonic: "bseti16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f8e0,
        value: 0x0000_38a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 111,
        mnemonic: "bclri16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f8e0,
        value: 0x0000_3880,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 112,
        mnemonic: "btsti16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f8e0,
        value: 0x0000_38c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 113,
        mnemonic: "cmpnei16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f8e0,
        value: 0x0000_3840,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 114,
        mnemonic: "movi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_3000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 8,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 255,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 115,
        mnemonic: "addi32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xe400_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 1,
                min: 1,
                max: 4096,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 116,
        mnemonic: "subi32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xe400_1000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 1,
                min: 1,
                max: 4096,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 117,
        mnemonic: "andi32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xe400_2000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 118,
        mnemonic: "andni32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xe400_3000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 119,
        mnemonic: "ori32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_0000,
        value: 0xec00_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 65535,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 120,
        mnemonic: "xori32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xe400_4000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 121,
        mnemonic: "lsli32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 122,
        mnemonic: "lsri32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4840,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 123,
        mnemonic: "asri32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 124,
        mnemonic: "rotli32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_4900,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 125,
        mnemonic: "bseti32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2840,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 126,
        mnemonic: "bclri32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_2820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 127,
        mnemonic: "decgt",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_1020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 128,
        mnemonic: "declt",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_1040,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 129,
        mnemonic: "decne",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffe0,
        value: 0xc400_1080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 130,
        mnemonic: "movi32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xea00_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 65535,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 131,
        mnemonic: "movih32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xea20_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 65535,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 132,
        mnemonic: "btsti32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_ffff,
        value: 0xc400_2880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 133,
        mnemonic: "cmpnei32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xeb40_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 65535,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 134,
        mnemonic: "zext32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fc00,
        value: 0xc400_5400,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 135,
        mnemonic: "sext32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fc00,
        value: 0xc400_5800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 136,
        mnemonic: "ins32",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fc00,
        value: 0xc400_5c00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: true,
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 137,
        mnemonic: "mfcr32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc000_6020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Cr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 138,
        mnemonic: "mtcr32",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_ffe0,
        value: 0xc000_6420,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Cr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 139,
        mnemonic: "ld16.b",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_8000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 140,
        mnemonic: "ld16.h",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_8800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 2,
                bias: 0,
                min: 0,
                max: 62,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 141,
        mnemonic: "ld16.w",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_9000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 124,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 142,
        mnemonic: "st16.b",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_a000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 31,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 143,
        mnemonic: "st16.h",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_a800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 2,
                bias: 0,
                min: 0,
                max: 62,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 144,
        mnemonic: "st16.w",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_b000,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 124,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 145,
        mnemonic: "ld32.b",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 146,
        mnemonic: "ld32.h",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_1000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 2,
                bias: 0,
                min: 0,
                max: 8190,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 147,
        mnemonic: "ld32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_2000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 148,
        mnemonic: "ld32.d",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_3000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 149,
        mnemonic: "ld32.bs",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_4000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 150,
        mnemonic: "ld32.hs",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_5000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 2,
                bias: 0,
                min: 0,
                max: 8190,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 151,
        mnemonic: "st32.b",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xdc00_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 4095,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 152,
        mnemonic: "st32.h",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xdc00_1000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 2,
                bias: 0,
                min: 0,
                max: 8190,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 153,
        mnemonic: "st32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xdc00_2000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 154,
        mnemonic: "st32.d",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xdc00_3000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 155,
        mnemonic: "ldex32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xd800_7000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 156,
        mnemonic: "stex32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_f000,
        value: 0xdc00_7000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 12,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 16380,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 157,
        mnemonic: "ldr32.b",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd000_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 158,
        mnemonic: "ldr32.h",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd000_0400,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 159,
        mnemonic: "ldr32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd000_0800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 160,
        mnemonic: "ldr32.bs",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd000_1000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 161,
        mnemonic: "ldr32.hs",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd000_1400,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 162,
        mnemonic: "str32.b",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd400_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 163,
        mnemonic: "str32.h",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd400_0400,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 164,
        mnemonic: "str32.w",
        size: 4,
        feature: "ck810",
        mask: 0xfc00_fe00,
        value: 0xd400_0800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 4,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: true,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 165,
        mnemonic: "fadds",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 166,
        mnemonic: "faddd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 167,
        mnemonic: "fsubs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 168,
        mnemonic: "fsubd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 169,
        mnemonic: "fmuls",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0200,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 170,
        mnemonic: "fmuld",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0a00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 171,
        mnemonic: "fdivs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0300,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 172,
        mnemonic: "fdivd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0b00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 173,
        mnemonic: "fmacs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0280,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 174,
        mnemonic: "fmacd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0a80,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 175,
        mnemonic: "fnmacs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_02c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 176,
        mnemonic: "fnmacd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0ac0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 177,
        mnemonic: "fmscs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_02a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 178,
        mnemonic: "fmscd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0aa0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 179,
        mnemonic: "fnmscs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_02e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 180,
        mnemonic: "fnmscd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0ae0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 181,
        mnemonic: "fnegs",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_00e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 182,
        mnemonic: "fnegd",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_08e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 183,
        mnemonic: "fabss",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_00c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 184,
        mnemonic: "fabsd",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_08c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 185,
        mnemonic: "fsqrts",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0340,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 186,
        mnemonic: "fsqrtd",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0b40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 187,
        mnemonic: "fmovs",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 188,
        mnemonic: "fmovd",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 189,
        mnemonic: "fsitod",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_4ba0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 190,
        mnemonic: "fsitos",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_4b60,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 191,
        mnemonic: "fuitod",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_4b80,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 192,
        mnemonic: "fuitos",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_4b40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 193,
        mnemonic: "fdtos",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1ac0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 194,
        mnemonic: "fstod",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1ae0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 195,
        mnemonic: "fdtosi.rn",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1900,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 196,
        mnemonic: "fdtosi.rz",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1920,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 197,
        mnemonic: "fdtosi.rpi",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1940,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 198,
        mnemonic: "fdtosi.rni",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1960,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 199,
        mnemonic: "fdtoui.rn",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1980,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 200,
        mnemonic: "fdtoui.rz",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_19a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 201,
        mnemonic: "fdtoui.rpi",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_19c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 202,
        mnemonic: "fdtoui.rni",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_19e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 203,
        mnemonic: "fstosi.rn",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 204,
        mnemonic: "fstosi.rz",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 205,
        mnemonic: "fstosi.rpi",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1840,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 206,
        mnemonic: "fstosi.rni",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1860,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 207,
        mnemonic: "fstoui.rn",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 208,
        mnemonic: "fstoui.rz",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_18a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 209,
        mnemonic: "fstoui.rpi",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_18c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 210,
        mnemonic: "fstoui.rni",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_18e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 211,
        mnemonic: "fcmphss",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_0180,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 212,
        mnemonic: "fcmphsd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_0980,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 213,
        mnemonic: "fcmplts",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_01a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 214,
        mnemonic: "fcmpltd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_09a0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 215,
        mnemonic: "fcmpnes",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_01c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 216,
        mnemonic: "fcmpned",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_09c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 217,
        mnemonic: "fcmpuos",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_01e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 218,
        mnemonic: "fcmpuod",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffff,
        value: 0xf400_09e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 219,
        mnemonic: "fcmpzhss",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffff,
        value: 0xf400_0100,
        operands: &[OperandRule::Register {
            class: RegClass::Fpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 220,
        mnemonic: "fcmpzhsd",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffff,
        value: 0xf400_0900,
        operands: &[OperandRule::Register {
            class: RegClass::Fpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 221,
        mnemonic: "fcmpznes",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffff,
        value: 0xf400_0140,
        operands: &[OperandRule::Register {
            class: RegClass::Fpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 222,
        mnemonic: "fcmpzned",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffff,
        value: 0xf400_0940,
        operands: &[OperandRule::Register {
            class: RegClass::Fpr,
            slices: &[BitSlice {
                instruction_lsb: 16,
                value_lsb: 0,
                width: 5,
            }],
        }],
    },
    CskyForm {
        opcode: 223,
        mnemonic: "fmfvrl",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1b20,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 224,
        mnemonic: "fmfvrh",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1b00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 225,
        mnemonic: "fmtvrl",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1b60,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 226,
        mnemonic: "fmtvrh",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_1b40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 227,
        mnemonic: "flds",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff00,
        value: 0xf400_2000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 25,
                        value_lsb: 4,
                        width: 1,
                    },
                ],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 4,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 21,
                        value_lsb: 4,
                        width: 4,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 1020,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 228,
        mnemonic: "fldd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff00,
        value: 0xf400_2100,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 25,
                        value_lsb: 4,
                        width: 1,
                    },
                ],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 4,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 21,
                        value_lsb: 4,
                        width: 4,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 1020,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 229,
        mnemonic: "fsts",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff00,
        value: 0xf400_2400,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 25,
                        value_lsb: 4,
                        width: 1,
                    },
                ],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 4,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 21,
                        value_lsb: 4,
                        width: 4,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 1020,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 230,
        mnemonic: "fstd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff00,
        value: 0xf400_2500,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 25,
                        value_lsb: 4,
                        width: 1,
                    },
                ],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 4,
                        value_lsb: 0,
                        width: 4,
                    },
                    BitSlice {
                        instruction_lsb: 21,
                        value_lsb: 4,
                        width: 4,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 1020,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 231,
        mnemonic: "fldrs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff80,
        value: 0xf400_2800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 2,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 232,
        mnemonic: "fldrd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff80,
        value: 0xf400_2900,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 2,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 233,
        mnemonic: "fstrs",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff80,
        value: 0xf400_2c00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 2,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 234,
        mnemonic: "fstrd",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ff80,
        value: 0xf400_2d00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 2,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 3,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 235,
        mnemonic: "bkpt",
        size: 2,
        feature: "ck801",
        mask: 0x0000_ffff,
        value: 0x0000_0000,
        operands: &[],
    },
    CskyForm {
        opcode: 236,
        mnemonic: "trap32",
        size: 4,
        feature: "ck801",
        mask: 0xffff_f3ff,
        value: 0xc000_2020,
        operands: &[OperandRule::Immediate {
            slices: &[BitSlice {
                instruction_lsb: 10,
                value_lsb: 0,
                width: 2,
            }],
            scale: 1,
            bias: 0,
            min: 0,
            max: 3,
            one_hot_shift: false,
            sub_lsb: false,
        }],
    },
    CskyForm {
        opcode: 237,
        mnemonic: "addi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fce0,
        value: 0x0000_1400,
        operands: &[OperandRule::Immediate {
            slices: &[
                BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                },
                BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 5,
                    width: 2,
                },
            ],
            scale: 4,
            bias: 0,
            min: 0,
            max: 508,
            one_hot_shift: false,
            sub_lsb: false,
        }],
    },
    CskyForm {
        opcode: 238,
        mnemonic: "subi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fce0,
        value: 0x0000_1420,
        operands: &[OperandRule::Immediate {
            slices: &[
                BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                },
                BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 5,
                    width: 2,
                },
            ],
            scale: 4,
            bias: 0,
            min: 0,
            max: 508,
            one_hot_shift: false,
            sub_lsb: false,
        }],
    },
    CskyForm {
        opcode: 239,
        mnemonic: "addi16",
        size: 2,
        feature: "ck801",
        mask: 0x0000_f800,
        value: 0x0000_1800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 8,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 8,
                }],
                scale: 4,
                bias: 0,
                min: 0,
                max: 1020,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 240,
        mnemonic: "ld16.w",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc00,
        value: 0x0000_9800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 5,
                    },
                    BitSlice {
                        instruction_lsb: 8,
                        value_lsb: 5,
                        width: 2,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 508,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 241,
        mnemonic: "st16.w",
        size: 2,
        feature: "ck801",
        mask: 0x0000_fc00,
        value: 0x0000_b800,
        operands: &[
            OperandRule::Register {
                class: RegClass::GprLow8,
                slices: &[BitSlice {
                    instruction_lsb: 5,
                    value_lsb: 0,
                    width: 3,
                }],
            },
            OperandRule::Immediate {
                slices: &[
                    BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 5,
                    },
                    BitSlice {
                        instruction_lsb: 8,
                        value_lsb: 5,
                        width: 2,
                    },
                ],
                scale: 4,
                bias: 0,
                min: 0,
                max: 508,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 242,
        mnemonic: "movih",
        size: 4,
        feature: "ck810",
        mask: 0xffe0_0000,
        value: 0xea20_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Gpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Immediate {
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 16,
                }],
                scale: 1,
                bias: 0,
                min: 0,
                max: 65535,
                one_hot_shift: false,
                sub_lsb: false,
            },
        ],
    },
    CskyForm {
        opcode: 243,
        mnemonic: "fadd.32",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0000,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 244,
        mnemonic: "fsub.32",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0020,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 245,
        mnemonic: "fmul.32",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0200,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 246,
        mnemonic: "fdiv.32",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0300,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 247,
        mnemonic: "fadd.64",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0800,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 248,
        mnemonic: "fsub.64",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0820,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 249,
        mnemonic: "fmul.64",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0a00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 250,
        mnemonic: "fdiv.64",
        size: 4,
        feature: "ck860f",
        mask: 0xfc00_ffe0,
        value: 0xf400_0b00,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 21,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 251,
        mnemonic: "fmov.32",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0080,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 252,
        mnemonic: "fabs.32",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_00c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 253,
        mnemonic: "fneg.32",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_00e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 254,
        mnemonic: "fsqrt.32",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0340,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 255,
        mnemonic: "fmov.64",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0880,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 256,
        mnemonic: "fabs.64",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_08c0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 257,
        mnemonic: "fneg.64",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_08e0,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
    CskyForm {
        opcode: 258,
        mnemonic: "fsqrt.64",
        size: 4,
        feature: "ck860f",
        mask: 0xffe0_ffe0,
        value: 0xf400_0b40,
        operands: &[
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                }],
            },
            OperandRule::Register {
                class: RegClass::Fpr,
                slices: &[BitSlice {
                    instruction_lsb: 16,
                    value_lsb: 0,
                    width: 5,
                }],
            },
        ],
    },
];

/// Static instruction metadata table for all C-SKY V2 structured and raw forms.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop16",
        operands: &[],
        little: &[0x03, 0x6c],
        big: Some(&[0x6c, 0x03]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "rts16",
        operands: &[],
        little: &[0x3c, 0x78],
        big: Some(&[0x78, 0x3c]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "bkpt16",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "nie",
        operands: &[],
        little: &[0x60, 0x14],
        big: Some(&[0x14, 0x60]),
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "nir",
        operands: &[],
        little: &[0x61, 0x14],
        big: Some(&[0x14, 0x61]),
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "ipush16",
        operands: &[],
        little: &[0x62, 0x14],
        big: Some(&[0x14, 0x62]),
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "ipop16",
        operands: &[],
        little: &[0x63, 0x14],
        big: Some(&[0x14, 0x63]),
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "nop32",
        operands: &[],
        little: &[0x00, 0xc4, 0x20, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x20]),
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "rts32",
        operands: &[],
        little: &[0xcf, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0xcf, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "rte32",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x40],
        big: Some(&[0xc0, 0x00, 0x40, 0x20]),
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "rfi32",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x44],
        big: Some(&[0xc0, 0x00, 0x44, 0x20]),
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "sync32",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x04],
        big: Some(&[0xc0, 0x00, 0x04, 0x20]),
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "wait",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x4c],
        big: Some(&[0xc0, 0x00, 0x4c, 0x20]),
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "doze",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x50],
        big: Some(&[0xc0, 0x00, 0x50, 0x20]),
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "stop",
        operands: &[],
        little: &[0x00, 0xc0, 0x20, 0x48],
        big: Some(&[0xc0, 0x00, 0x48, 0x20]),
    },
    StaticInstructionDef {
        opcode: 16,
        mnemonic: "idly4",
        operands: &[],
        little: &[0x60, 0xc0, 0x20, 0x1c],
        big: Some(&[0xc0, 0x60, 0x1c, 0x20]),
    },
    StaticInstructionDef {
        opcode: 17,
        mnemonic: "jmp16",
        operands: &[OperandKind::Register],
        little: &[0x00, 0x78],
        big: Some(&[0x78, 0x00]),
    },
    StaticInstructionDef {
        opcode: 18,
        mnemonic: "jsr16",
        operands: &[OperandKind::Register],
        little: &[0xc1, 0x7b],
        big: Some(&[0x7b, 0xc1]),
    },
    StaticInstructionDef {
        opcode: 19,
        mnemonic: "tstnbz16",
        operands: &[OperandKind::Register],
        little: &[0x03, 0x68],
        big: Some(&[0x68, 0x03]),
    },
    StaticInstructionDef {
        opcode: 20,
        mnemonic: "mvcv",
        operands: &[OperandKind::Register],
        little: &[0x03, 0x64],
        big: Some(&[0x64, 0x03]),
    },
    StaticInstructionDef {
        opcode: 21,
        mnemonic: "jmp32",
        operands: &[OperandKind::Register],
        little: &[0xc0, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0xc0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 22,
        mnemonic: "jsr32",
        operands: &[OperandKind::Register],
        little: &[0xe0, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0xe0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 23,
        mnemonic: "mvc32",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x05],
        big: Some(&[0xc4, 0x00, 0x05, 0x00]),
    },
    StaticInstructionDef {
        opcode: 24,
        mnemonic: "mvcv32",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x06],
        big: Some(&[0xc4, 0x00, 0x06, 0x00]),
    },
    StaticInstructionDef {
        opcode: 25,
        mnemonic: "clrf",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xc4, 0x20, 0x2c],
        big: Some(&[0xc4, 0x00, 0x2c, 0x20]),
    },
    StaticInstructionDef {
        opcode: 26,
        mnemonic: "clrt",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xc4, 0x40, 0x2c],
        big: Some(&[0xc4, 0x00, 0x2c, 0x40]),
    },
    StaticInstructionDef {
        opcode: 27,
        mnemonic: "tstnbz32",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x21],
        big: Some(&[0xc4, 0x00, 0x21, 0x00]),
    },
    StaticInstructionDef {
        opcode: 28,
        mnemonic: "trap",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0xc0, 0x20, 0x20],
        big: Some(&[0xc0, 0x00, 0x20, 0x20]),
    },
    StaticInstructionDef {
        opcode: 29,
        mnemonic: "br16",
        operands: &[OperandKind::Expression],
        little: &[0x00, 0x04],
        big: Some(&[0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 30,
        mnemonic: "bt16",
        operands: &[OperandKind::Expression],
        little: &[0x00, 0x08],
        big: Some(&[0x08, 0x00]),
    },
    StaticInstructionDef {
        opcode: 31,
        mnemonic: "bf16",
        operands: &[OperandKind::Expression],
        little: &[0x00, 0x0c],
        big: Some(&[0x0c, 0x00]),
    },
    StaticInstructionDef {
        opcode: 32,
        mnemonic: "br32",
        operands: &[OperandKind::Expression],
        little: &[0x00, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 33,
        mnemonic: "bt32",
        operands: &[OperandKind::Expression],
        little: &[0x60, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 34,
        mnemonic: "bf32",
        operands: &[OperandKind::Expression],
        little: &[0x40, 0xe8, 0x00, 0x00],
        big: Some(&[0xe8, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 35,
        mnemonic: "bsr32",
        operands: &[OperandKind::Expression],
        little: &[0x00, 0xe0, 0x00, 0x00],
        big: Some(&[0xe0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 36,
        mnemonic: "bez32",
        operands: &[OperandKind::Register, OperandKind::Expression],
        little: &[0x00, 0xe9, 0x00, 0x00],
        big: Some(&[0xe9, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 37,
        mnemonic: "bnez32",
        operands: &[OperandKind::Register, OperandKind::Expression],
        little: &[0x20, 0xe9, 0x00, 0x00],
        big: Some(&[0xe9, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 38,
        mnemonic: "bhz32",
        operands: &[OperandKind::Register, OperandKind::Expression],
        little: &[0x40, 0xe9, 0x00, 0x00],
        big: Some(&[0xe9, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 39,
        mnemonic: "blsz32",
        operands: &[OperandKind::Register, OperandKind::Expression],
        little: &[0x60, 0xe9, 0x00, 0x00],
        big: Some(&[0xe9, 0x60, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 40,
        mnemonic: "blz32",
        operands: &[OperandKind::Register, OperandKind::Expression],
        little: &[0x80, 0xe9, 0x00, 0x00],
        big: Some(&[0xe9, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 41,
        mnemonic: "mov16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x6c],
        big: Some(&[0x6c, 0x03]),
    },
    StaticInstructionDef {
        opcode: 42,
        mnemonic: "addu16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x60],
        big: Some(&[0x60, 0x00]),
    },
    StaticInstructionDef {
        opcode: 43,
        mnemonic: "subu16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x60],
        big: Some(&[0x60, 0x02]),
    },
    StaticInstructionDef {
        opcode: 44,
        mnemonic: "and16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x68],
        big: Some(&[0x68, 0x00]),
    },
    StaticInstructionDef {
        opcode: 45,
        mnemonic: "or16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x6c],
        big: Some(&[0x6c, 0x00]),
    },
    StaticInstructionDef {
        opcode: 46,
        mnemonic: "xor16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x6c],
        big: Some(&[0x6c, 0x01]),
    },
    StaticInstructionDef {
        opcode: 47,
        mnemonic: "nor16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x6c],
        big: Some(&[0x6c, 0x02]),
    },
    StaticInstructionDef {
        opcode: 48,
        mnemonic: "andn16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x68],
        big: Some(&[0x68, 0x01]),
    },
    StaticInstructionDef {
        opcode: 49,
        mnemonic: "mult16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x7c],
        big: Some(&[0x7c, 0x00]),
    },
    StaticInstructionDef {
        opcode: 50,
        mnemonic: "lsl16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x70],
        big: Some(&[0x70, 0x00]),
    },
    StaticInstructionDef {
        opcode: 51,
        mnemonic: "lsr16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x70],
        big: Some(&[0x70, 0x01]),
    },
    StaticInstructionDef {
        opcode: 52,
        mnemonic: "asr16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x70],
        big: Some(&[0x70, 0x02]),
    },
    StaticInstructionDef {
        opcode: 53,
        mnemonic: "rotl16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x70],
        big: Some(&[0x70, 0x03]),
    },
    StaticInstructionDef {
        opcode: 54,
        mnemonic: "cmphs16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x64],
        big: Some(&[0x64, 0x00]),
    },
    StaticInstructionDef {
        opcode: 55,
        mnemonic: "cmplt16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x64],
        big: Some(&[0x64, 0x01]),
    },
    StaticInstructionDef {
        opcode: 56,
        mnemonic: "cmpne16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x64],
        big: Some(&[0x64, 0x02]),
    },
    StaticInstructionDef {
        opcode: 57,
        mnemonic: "tst16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x68],
        big: Some(&[0x68, 0x02]),
    },
    StaticInstructionDef {
        opcode: 58,
        mnemonic: "zextb16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0x74],
        big: Some(&[0x74, 0x00]),
    },
    StaticInstructionDef {
        opcode: 59,
        mnemonic: "zexth16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x74],
        big: Some(&[0x74, 0x01]),
    },
    StaticInstructionDef {
        opcode: 60,
        mnemonic: "sextb16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x02, 0x74],
        big: Some(&[0x74, 0x02]),
    },
    StaticInstructionDef {
        opcode: 61,
        mnemonic: "sexth16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x74],
        big: Some(&[0x74, 0x03]),
    },
    StaticInstructionDef {
        opcode: 62,
        mnemonic: "addc16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x01, 0x60],
        big: Some(&[0x60, 0x01]),
    },
    StaticInstructionDef {
        opcode: 63,
        mnemonic: "subc16",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x60],
        big: Some(&[0x60, 0x03]),
    },
    StaticInstructionDef {
        opcode: 64,
        mnemonic: "mov32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x20, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x20]),
    },
    StaticInstructionDef {
        opcode: 65,
        mnemonic: "movt32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x40, 0x0c],
        big: Some(&[0xc4, 0x00, 0x0c, 0x40]),
    },
    StaticInstructionDef {
        opcode: 66,
        mnemonic: "movf32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x20, 0x0c],
        big: Some(&[0xc4, 0x00, 0x0c, 0x20]),
    },
    StaticInstructionDef {
        opcode: 67,
        mnemonic: "abs32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x02],
        big: Some(&[0xc4, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 68,
        mnemonic: "brev32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x62],
        big: Some(&[0xc4, 0x00, 0x62, 0x00]),
    },
    StaticInstructionDef {
        opcode: 69,
        mnemonic: "ff1",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x40, 0x7c],
        big: Some(&[0xc4, 0x00, 0x7c, 0x40]),
    },
    StaticInstructionDef {
        opcode: 70,
        mnemonic: "revb32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x80, 0x60],
        big: Some(&[0xc4, 0x00, 0x60, 0x80]),
    },
    StaticInstructionDef {
        opcode: 71,
        mnemonic: "revh32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x00, 0x61],
        big: Some(&[0xc4, 0x00, 0x61, 0x00]),
    },
    StaticInstructionDef {
        opcode: 72,
        mnemonic: "zextb",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0xe0, 0x54],
        big: Some(&[0xc4, 0x00, 0x54, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 73,
        mnemonic: "zexth",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0xe0, 0x55],
        big: Some(&[0xc4, 0x00, 0x55, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 74,
        mnemonic: "sextb",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0xe0, 0x58],
        big: Some(&[0xc4, 0x00, 0x58, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 75,
        mnemonic: "sexth",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0xe0, 0x59],
        big: Some(&[0xc4, 0x00, 0x59, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 76,
        mnemonic: "cmphs32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x20, 0x04],
        big: Some(&[0xc4, 0x00, 0x04, 0x20]),
    },
    StaticInstructionDef {
        opcode: 77,
        mnemonic: "cmplt32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x40, 0x04],
        big: Some(&[0xc4, 0x00, 0x04, 0x40]),
    },
    StaticInstructionDef {
        opcode: 78,
        mnemonic: "cmpne32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x80, 0x04],
        big: Some(&[0xc4, 0x00, 0x04, 0x80]),
    },
    StaticInstructionDef {
        opcode: 79,
        mnemonic: "tst32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc4, 0x80, 0x20],
        big: Some(&[0xc4, 0x00, 0x20, 0x80]),
    },
    StaticInstructionDef {
        opcode: 80,
        mnemonic: "addu16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0x58],
        big: Some(&[0x58, 0x00]),
    },
    StaticInstructionDef {
        opcode: 81,
        mnemonic: "subu16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x01, 0x58],
        big: Some(&[0x58, 0x01]),
    },
    StaticInstructionDef {
        opcode: 82,
        mnemonic: "addu32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x00],
        big: Some(&[0xc4, 0x00, 0x00, 0x20]),
    },
    StaticInstructionDef {
        opcode: 83,
        mnemonic: "subu32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x80, 0x00],
        big: Some(&[0xc4, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 84,
        mnemonic: "addc32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x00],
        big: Some(&[0xc4, 0x00, 0x00, 0x40]),
    },
    StaticInstructionDef {
        opcode: 85,
        mnemonic: "subc32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x00, 0x01],
        big: Some(&[0xc4, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 86,
        mnemonic: "and32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x20],
        big: Some(&[0xc4, 0x00, 0x20, 0x20]),
    },
    StaticInstructionDef {
        opcode: 87,
        mnemonic: "or32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x24],
        big: Some(&[0xc4, 0x00, 0x24, 0x20]),
    },
    StaticInstructionDef {
        opcode: 88,
        mnemonic: "xor32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x24],
        big: Some(&[0xc4, 0x00, 0x24, 0x40]),
    },
    StaticInstructionDef {
        opcode: 89,
        mnemonic: "nor32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x80, 0x24],
        big: Some(&[0xc4, 0x00, 0x24, 0x80]),
    },
    StaticInstructionDef {
        opcode: 90,
        mnemonic: "andn32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x20],
        big: Some(&[0xc4, 0x00, 0x20, 0x40]),
    },
    StaticInstructionDef {
        opcode: 91,
        mnemonic: "lsl32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x40],
        big: Some(&[0xc4, 0x00, 0x40, 0x20]),
    },
    StaticInstructionDef {
        opcode: 92,
        mnemonic: "lsr32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x40],
        big: Some(&[0xc4, 0x00, 0x40, 0x40]),
    },
    StaticInstructionDef {
        opcode: 93,
        mnemonic: "asr32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x80, 0x40],
        big: Some(&[0xc4, 0x00, 0x40, 0x80]),
    },
    StaticInstructionDef {
        opcode: 94,
        mnemonic: "rotl32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x00, 0x41],
        big: Some(&[0xc4, 0x00, 0x41, 0x00]),
    },
    StaticInstructionDef {
        opcode: 95,
        mnemonic: "mult32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x84],
        big: Some(&[0xc4, 0x00, 0x84, 0x20]),
    },
    StaticInstructionDef {
        opcode: 96,
        mnemonic: "mul.s32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf8, 0x00, 0x82],
        big: Some(&[0xf8, 0x00, 0x82, 0x00]),
    },
    StaticInstructionDef {
        opcode: 97,
        mnemonic: "mul.u32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf8, 0x00, 0x80],
        big: Some(&[0xf8, 0x00, 0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 98,
        mnemonic: "mula.s32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf8, 0x80, 0x82],
        big: Some(&[0xf8, 0x00, 0x82, 0x80]),
    },
    StaticInstructionDef {
        opcode: 99,
        mnemonic: "mula.u32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf8, 0x80, 0x80],
        big: Some(&[0xf8, 0x00, 0x80, 0x80]),
    },
    StaticInstructionDef {
        opcode: 100,
        mnemonic: "divs32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x80],
        big: Some(&[0xc4, 0x00, 0x80, 0x40]),
    },
    StaticInstructionDef {
        opcode: 101,
        mnemonic: "divu32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x80],
        big: Some(&[0xc4, 0x00, 0x80, 0x20]),
    },
    StaticInstructionDef {
        opcode: 102,
        mnemonic: "ixh32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x20, 0x08],
        big: Some(&[0xc4, 0x00, 0x08, 0x20]),
    },
    StaticInstructionDef {
        opcode: 103,
        mnemonic: "ixw32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x40, 0x08],
        big: Some(&[0xc4, 0x00, 0x08, 0x40]),
    },
    StaticInstructionDef {
        opcode: 104,
        mnemonic: "ixd32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xc4, 0x80, 0x08],
        big: Some(&[0xc4, 0x00, 0x08, 0x80]),
    },
    StaticInstructionDef {
        opcode: 105,
        mnemonic: "addi16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x02, 0x58],
        big: Some(&[0x58, 0x02]),
    },
    StaticInstructionDef {
        opcode: 106,
        mnemonic: "subi16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x03, 0x58],
        big: Some(&[0x58, 0x03]),
    },
    StaticInstructionDef {
        opcode: 107,
        mnemonic: "lsli16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x40],
        big: Some(&[0x40, 0x00]),
    },
    StaticInstructionDef {
        opcode: 108,
        mnemonic: "lsri16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x48],
        big: Some(&[0x48, 0x00]),
    },
    StaticInstructionDef {
        opcode: 109,
        mnemonic: "asri16",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x50],
        big: Some(&[0x50, 0x00]),
    },
    StaticInstructionDef {
        opcode: 110,
        mnemonic: "bseti16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0xa0, 0x38],
        big: Some(&[0x38, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 111,
        mnemonic: "bclri16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x80, 0x38],
        big: Some(&[0x38, 0x80]),
    },
    StaticInstructionDef {
        opcode: 112,
        mnemonic: "btsti16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0xc0, 0x38],
        big: Some(&[0x38, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 113,
        mnemonic: "cmpnei16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x40, 0x38],
        big: Some(&[0x38, 0x40]),
    },
    StaticInstructionDef {
        opcode: 114,
        mnemonic: "movi16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0x30],
        big: Some(&[0x30, 0x00]),
    },
    StaticInstructionDef {
        opcode: 115,
        mnemonic: "addi32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xe4, 0x00, 0x00],
        big: Some(&[0xe4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 116,
        mnemonic: "subi32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xe4, 0x00, 0x10],
        big: Some(&[0xe4, 0x00, 0x10, 0x00]),
    },
    StaticInstructionDef {
        opcode: 117,
        mnemonic: "andi32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xe4, 0x00, 0x20],
        big: Some(&[0xe4, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 118,
        mnemonic: "andni32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xe4, 0x00, 0x30],
        big: Some(&[0xe4, 0x00, 0x30, 0x00]),
    },
    StaticInstructionDef {
        opcode: 119,
        mnemonic: "ori32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xec, 0x00, 0x00],
        big: Some(&[0xec, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 120,
        mnemonic: "xori32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xe4, 0x00, 0x40],
        big: Some(&[0xe4, 0x00, 0x40, 0x00]),
    },
    StaticInstructionDef {
        opcode: 121,
        mnemonic: "lsli32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x20, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x20]),
    },
    StaticInstructionDef {
        opcode: 122,
        mnemonic: "lsri32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x40, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x40]),
    },
    StaticInstructionDef {
        opcode: 123,
        mnemonic: "asri32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x80, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x80]),
    },
    StaticInstructionDef {
        opcode: 124,
        mnemonic: "rotli32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x00, 0x49],
        big: Some(&[0xc4, 0x00, 0x49, 0x00]),
    },
    StaticInstructionDef {
        opcode: 125,
        mnemonic: "bseti32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x40, 0x28],
        big: Some(&[0xc4, 0x00, 0x28, 0x40]),
    },
    StaticInstructionDef {
        opcode: 126,
        mnemonic: "bclri32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x20, 0x28],
        big: Some(&[0xc4, 0x00, 0x28, 0x20]),
    },
    StaticInstructionDef {
        opcode: 127,
        mnemonic: "decgt",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x20, 0x10],
        big: Some(&[0xc4, 0x00, 0x10, 0x20]),
    },
    StaticInstructionDef {
        opcode: 128,
        mnemonic: "declt",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x40, 0x10],
        big: Some(&[0xc4, 0x00, 0x10, 0x40]),
    },
    StaticInstructionDef {
        opcode: 129,
        mnemonic: "decne",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x80, 0x10],
        big: Some(&[0xc4, 0x00, 0x10, 0x80]),
    },
    StaticInstructionDef {
        opcode: 130,
        mnemonic: "movi32",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0xea, 0x00, 0x00],
        big: Some(&[0xea, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 131,
        mnemonic: "movih32",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x20, 0xea, 0x00, 0x00],
        big: Some(&[0xea, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 132,
        mnemonic: "btsti32",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0xc4, 0x80, 0x28],
        big: Some(&[0xc4, 0x00, 0x28, 0x80]),
    },
    StaticInstructionDef {
        opcode: 133,
        mnemonic: "cmpnei32",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x40, 0xeb, 0x00, 0x00],
        big: Some(&[0xeb, 0x40, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 134,
        mnemonic: "zext32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x00, 0x54],
        big: Some(&[0xc4, 0x00, 0x54, 0x00]),
    },
    StaticInstructionDef {
        opcode: 135,
        mnemonic: "sext32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x00, 0x58],
        big: Some(&[0xc4, 0x00, 0x58, 0x00]),
    },
    StaticInstructionDef {
        opcode: 136,
        mnemonic: "ins32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xc4, 0x00, 0x5c],
        big: Some(&[0xc4, 0x00, 0x5c, 0x00]),
    },
    StaticInstructionDef {
        opcode: 137,
        mnemonic: "mfcr32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc0, 0x20, 0x60],
        big: Some(&[0xc0, 0x00, 0x60, 0x20]),
    },
    StaticInstructionDef {
        opcode: 138,
        mnemonic: "mtcr32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xc0, 0x20, 0x64],
        big: Some(&[0xc0, 0x00, 0x64, 0x20]),
    },
    StaticInstructionDef {
        opcode: 139,
        mnemonic: "ld16.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x80],
        big: Some(&[0x80, 0x00]),
    },
    StaticInstructionDef {
        opcode: 140,
        mnemonic: "ld16.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x88],
        big: Some(&[0x88, 0x00]),
    },
    StaticInstructionDef {
        opcode: 141,
        mnemonic: "ld16.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0x90],
        big: Some(&[0x90, 0x00]),
    },
    StaticInstructionDef {
        opcode: 142,
        mnemonic: "st16.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xa0],
        big: Some(&[0xa0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 143,
        mnemonic: "st16.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xa8],
        big: Some(&[0xa8, 0x00]),
    },
    StaticInstructionDef {
        opcode: 144,
        mnemonic: "st16.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xb0],
        big: Some(&[0xb0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 145,
        mnemonic: "ld32.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x00],
        big: Some(&[0xd8, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 146,
        mnemonic: "ld32.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x10],
        big: Some(&[0xd8, 0x00, 0x10, 0x00]),
    },
    StaticInstructionDef {
        opcode: 147,
        mnemonic: "ld32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x20],
        big: Some(&[0xd8, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 148,
        mnemonic: "ld32.d",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x30],
        big: Some(&[0xd8, 0x00, 0x30, 0x00]),
    },
    StaticInstructionDef {
        opcode: 149,
        mnemonic: "ld32.bs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x40],
        big: Some(&[0xd8, 0x00, 0x40, 0x00]),
    },
    StaticInstructionDef {
        opcode: 150,
        mnemonic: "ld32.hs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x50],
        big: Some(&[0xd8, 0x00, 0x50, 0x00]),
    },
    StaticInstructionDef {
        opcode: 151,
        mnemonic: "st32.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xdc, 0x00, 0x00],
        big: Some(&[0xdc, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 152,
        mnemonic: "st32.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xdc, 0x00, 0x10],
        big: Some(&[0xdc, 0x00, 0x10, 0x00]),
    },
    StaticInstructionDef {
        opcode: 153,
        mnemonic: "st32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xdc, 0x00, 0x20],
        big: Some(&[0xdc, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 154,
        mnemonic: "st32.d",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xdc, 0x00, 0x30],
        big: Some(&[0xdc, 0x00, 0x30, 0x00]),
    },
    StaticInstructionDef {
        opcode: 155,
        mnemonic: "ldex32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd8, 0x00, 0x70],
        big: Some(&[0xd8, 0x00, 0x70, 0x00]),
    },
    StaticInstructionDef {
        opcode: 156,
        mnemonic: "stex32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xdc, 0x00, 0x70],
        big: Some(&[0xdc, 0x00, 0x70, 0x00]),
    },
    StaticInstructionDef {
        opcode: 157,
        mnemonic: "ldr32.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd0, 0x00, 0x00],
        big: Some(&[0xd0, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 158,
        mnemonic: "ldr32.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd0, 0x00, 0x04],
        big: Some(&[0xd0, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 159,
        mnemonic: "ldr32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd0, 0x00, 0x08],
        big: Some(&[0xd0, 0x00, 0x08, 0x00]),
    },
    StaticInstructionDef {
        opcode: 160,
        mnemonic: "ldr32.bs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd0, 0x00, 0x10],
        big: Some(&[0xd0, 0x00, 0x10, 0x00]),
    },
    StaticInstructionDef {
        opcode: 161,
        mnemonic: "ldr32.hs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd0, 0x00, 0x14],
        big: Some(&[0xd0, 0x00, 0x14, 0x00]),
    },
    StaticInstructionDef {
        opcode: 162,
        mnemonic: "str32.b",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd4, 0x00, 0x00],
        big: Some(&[0xd4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 163,
        mnemonic: "str32.h",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd4, 0x00, 0x04],
        big: Some(&[0xd4, 0x00, 0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 164,
        mnemonic: "str32.w",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xd4, 0x00, 0x08],
        big: Some(&[0xd4, 0x00, 0x08, 0x00]),
    },
    StaticInstructionDef {
        opcode: 165,
        mnemonic: "fadds",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 166,
        mnemonic: "faddd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x00]),
    },
    StaticInstructionDef {
        opcode: 167,
        mnemonic: "fsubs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x20, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x20]),
    },
    StaticInstructionDef {
        opcode: 168,
        mnemonic: "fsubd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x20, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x20]),
    },
    StaticInstructionDef {
        opcode: 169,
        mnemonic: "fmuls",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 170,
        mnemonic: "fmuld",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0x00]),
    },
    StaticInstructionDef {
        opcode: 171,
        mnemonic: "fdivs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x03],
        big: Some(&[0xf4, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 172,
        mnemonic: "fdivd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x0b],
        big: Some(&[0xf4, 0x00, 0x0b, 0x00]),
    },
    StaticInstructionDef {
        opcode: 173,
        mnemonic: "fmacs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x80, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0x80]),
    },
    StaticInstructionDef {
        opcode: 174,
        mnemonic: "fmacd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x80, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0x80]),
    },
    StaticInstructionDef {
        opcode: 175,
        mnemonic: "fnmacs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xc0, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 176,
        mnemonic: "fnmacd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xc0, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 177,
        mnemonic: "fmscs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xa0, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 178,
        mnemonic: "fmscd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xa0, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 179,
        mnemonic: "fnmscs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xe0, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 180,
        mnemonic: "fnmscd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0xe0, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 181,
        mnemonic: "fnegs",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 182,
        mnemonic: "fnegd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 183,
        mnemonic: "fabss",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 184,
        mnemonic: "fabsd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 185,
        mnemonic: "fsqrts",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x03],
        big: Some(&[0xf4, 0x00, 0x03, 0x40]),
    },
    StaticInstructionDef {
        opcode: 186,
        mnemonic: "fsqrtd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x0b],
        big: Some(&[0xf4, 0x00, 0x0b, 0x40]),
    },
    StaticInstructionDef {
        opcode: 187,
        mnemonic: "fmovs",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 188,
        mnemonic: "fmovd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x80]),
    },
    StaticInstructionDef {
        opcode: 189,
        mnemonic: "fsitod",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xa0, 0x4b],
        big: Some(&[0xf4, 0x00, 0x4b, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 190,
        mnemonic: "fsitos",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x60, 0x4b],
        big: Some(&[0xf4, 0x00, 0x4b, 0x60]),
    },
    StaticInstructionDef {
        opcode: 191,
        mnemonic: "fuitod",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x4b],
        big: Some(&[0xf4, 0x00, 0x4b, 0x80]),
    },
    StaticInstructionDef {
        opcode: 192,
        mnemonic: "fuitos",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x4b],
        big: Some(&[0xf4, 0x00, 0x4b, 0x40]),
    },
    StaticInstructionDef {
        opcode: 193,
        mnemonic: "fdtos",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x1a],
        big: Some(&[0xf4, 0x00, 0x1a, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 194,
        mnemonic: "fstod",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x1a],
        big: Some(&[0xf4, 0x00, 0x1a, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 195,
        mnemonic: "fdtosi.rn",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x00, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0x00]),
    },
    StaticInstructionDef {
        opcode: 196,
        mnemonic: "fdtosi.rz",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x20, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0x20]),
    },
    StaticInstructionDef {
        opcode: 197,
        mnemonic: "fdtosi.rpi",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0x40]),
    },
    StaticInstructionDef {
        opcode: 198,
        mnemonic: "fdtosi.rni",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x60, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0x60]),
    },
    StaticInstructionDef {
        opcode: 199,
        mnemonic: "fdtoui.rn",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0x80]),
    },
    StaticInstructionDef {
        opcode: 200,
        mnemonic: "fdtoui.rz",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xa0, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 201,
        mnemonic: "fdtoui.rpi",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 202,
        mnemonic: "fdtoui.rni",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x19],
        big: Some(&[0xf4, 0x00, 0x19, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 203,
        mnemonic: "fstosi.rn",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x00, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0x00]),
    },
    StaticInstructionDef {
        opcode: 204,
        mnemonic: "fstosi.rz",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x20, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0x20]),
    },
    StaticInstructionDef {
        opcode: 205,
        mnemonic: "fstosi.rpi",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0x40]),
    },
    StaticInstructionDef {
        opcode: 206,
        mnemonic: "fstosi.rni",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x60, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0x60]),
    },
    StaticInstructionDef {
        opcode: 207,
        mnemonic: "fstoui.rn",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0x80]),
    },
    StaticInstructionDef {
        opcode: 208,
        mnemonic: "fstoui.rz",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xa0, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 209,
        mnemonic: "fstoui.rpi",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 210,
        mnemonic: "fstoui.rni",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x18],
        big: Some(&[0xf4, 0x00, 0x18, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 211,
        mnemonic: "fcmphss",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0x80]),
    },
    StaticInstructionDef {
        opcode: 212,
        mnemonic: "fcmphsd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0x80]),
    },
    StaticInstructionDef {
        opcode: 213,
        mnemonic: "fcmplts",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xa0, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 214,
        mnemonic: "fcmpltd",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xa0, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0xa0]),
    },
    StaticInstructionDef {
        opcode: 215,
        mnemonic: "fcmpnes",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 216,
        mnemonic: "fcmpned",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 217,
        mnemonic: "fcmpuos",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 218,
        mnemonic: "fcmpuod",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 219,
        mnemonic: "fcmpzhss",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xf4, 0x00, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 220,
        mnemonic: "fcmpzhsd",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xf4, 0x00, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0x00]),
    },
    StaticInstructionDef {
        opcode: 221,
        mnemonic: "fcmpznes",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x01],
        big: Some(&[0xf4, 0x00, 0x01, 0x40]),
    },
    StaticInstructionDef {
        opcode: 222,
        mnemonic: "fcmpzned",
        operands: &[OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x09],
        big: Some(&[0xf4, 0x00, 0x09, 0x40]),
    },
    StaticInstructionDef {
        opcode: 223,
        mnemonic: "fmfvrl",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x20, 0x1b],
        big: Some(&[0xf4, 0x00, 0x1b, 0x20]),
    },
    StaticInstructionDef {
        opcode: 224,
        mnemonic: "fmfvrh",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x00, 0x1b],
        big: Some(&[0xf4, 0x00, 0x1b, 0x00]),
    },
    StaticInstructionDef {
        opcode: 225,
        mnemonic: "fmtvrl",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x60, 0x1b],
        big: Some(&[0xf4, 0x00, 0x1b, 0x60]),
    },
    StaticInstructionDef {
        opcode: 226,
        mnemonic: "fmtvrh",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x1b],
        big: Some(&[0xf4, 0x00, 0x1b, 0x40]),
    },
    StaticInstructionDef {
        opcode: 227,
        mnemonic: "flds",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x20],
        big: Some(&[0xf4, 0x00, 0x20, 0x00]),
    },
    StaticInstructionDef {
        opcode: 228,
        mnemonic: "fldd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x21],
        big: Some(&[0xf4, 0x00, 0x21, 0x00]),
    },
    StaticInstructionDef {
        opcode: 229,
        mnemonic: "fsts",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x24],
        big: Some(&[0xf4, 0x00, 0x24, 0x00]),
    },
    StaticInstructionDef {
        opcode: 230,
        mnemonic: "fstd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x25],
        big: Some(&[0xf4, 0x00, 0x25, 0x00]),
    },
    StaticInstructionDef {
        opcode: 231,
        mnemonic: "fldrs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x28],
        big: Some(&[0xf4, 0x00, 0x28, 0x00]),
    },
    StaticInstructionDef {
        opcode: 232,
        mnemonic: "fldrd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x29],
        big: Some(&[0xf4, 0x00, 0x29, 0x00]),
    },
    StaticInstructionDef {
        opcode: 233,
        mnemonic: "fstrs",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x2c],
        big: Some(&[0xf4, 0x00, 0x2c, 0x00]),
    },
    StaticInstructionDef {
        opcode: 234,
        mnemonic: "fstrd",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Immediate,
        ],
        little: &[0x00, 0xf4, 0x00, 0x2d],
        big: Some(&[0xf4, 0x00, 0x2d, 0x00]),
    },
    StaticInstructionDef {
        opcode: 235,
        mnemonic: "bkpt",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 236,
        mnemonic: "trap32",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0xc0, 0x20, 0x20],
        big: Some(&[0xc0, 0x00, 0x20, 0x20]),
    },
    StaticInstructionDef {
        opcode: 237,
        mnemonic: "addi16",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0x14],
        big: Some(&[0x14, 0x00]),
    },
    StaticInstructionDef {
        opcode: 238,
        mnemonic: "subi16",
        operands: &[OperandKind::Immediate],
        little: &[0x20, 0x14],
        big: Some(&[0x14, 0x20]),
    },
    StaticInstructionDef {
        opcode: 239,
        mnemonic: "addi16",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0x18],
        big: Some(&[0x18, 0x00]),
    },
    StaticInstructionDef {
        opcode: 240,
        mnemonic: "ld16.w",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0x98],
        big: Some(&[0x98, 0x00]),
    },
    StaticInstructionDef {
        opcode: 241,
        mnemonic: "st16.w",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x00, 0xb8],
        big: Some(&[0xb8, 0x00]),
    },
    StaticInstructionDef {
        opcode: 242,
        mnemonic: "movih",
        operands: &[OperandKind::Register, OperandKind::Immediate],
        little: &[0x20, 0xea, 0x00, 0x00],
        big: Some(&[0xea, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 243,
        mnemonic: "fadd.32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 244,
        mnemonic: "fsub.32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x20, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x20]),
    },
    StaticInstructionDef {
        opcode: 245,
        mnemonic: "fmul.32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x02],
        big: Some(&[0xf4, 0x00, 0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 246,
        mnemonic: "fdiv.32",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x03],
        big: Some(&[0xf4, 0x00, 0x03, 0x00]),
    },
    StaticInstructionDef {
        opcode: 247,
        mnemonic: "fadd.64",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x00]),
    },
    StaticInstructionDef {
        opcode: 248,
        mnemonic: "fsub.64",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x20, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x20]),
    },
    StaticInstructionDef {
        opcode: 249,
        mnemonic: "fmul.64",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x0a],
        big: Some(&[0xf4, 0x00, 0x0a, 0x00]),
    },
    StaticInstructionDef {
        opcode: 250,
        mnemonic: "fdiv.64",
        operands: &[
            OperandKind::Register,
            OperandKind::Register,
            OperandKind::Register,
        ],
        little: &[0x00, 0xf4, 0x00, 0x0b],
        big: Some(&[0xf4, 0x00, 0x0b, 0x00]),
    },
    StaticInstructionDef {
        opcode: 251,
        mnemonic: "fmov.32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0x80]),
    },
    StaticInstructionDef {
        opcode: 252,
        mnemonic: "fabs.32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 253,
        mnemonic: "fneg.32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x00],
        big: Some(&[0xf4, 0x00, 0x00, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 254,
        mnemonic: "fsqrt.32",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x03],
        big: Some(&[0xf4, 0x00, 0x03, 0x40]),
    },
    StaticInstructionDef {
        opcode: 255,
        mnemonic: "fmov.64",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x80, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0x80]),
    },
    StaticInstructionDef {
        opcode: 256,
        mnemonic: "fabs.64",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xc0, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0xc0]),
    },
    StaticInstructionDef {
        opcode: 257,
        mnemonic: "fneg.64",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0xe0, 0x08],
        big: Some(&[0xf4, 0x00, 0x08, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 258,
        mnemonic: "fsqrt.64",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x00, 0xf4, 0x40, 0x0b],
        big: Some(&[0xf4, 0x00, 0x0b, 0x40]),
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "insn",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 1001,
        mnemonic: "insn32",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0xc4, 0x20, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x20]),
    },
    StaticInstructionDef {
        opcode: 1002,
        mnemonic: "insn16",
        operands: &[OperandKind::Immediate],
        little: &[0x03, 0x6c],
        big: Some(&[0x6c, 0x03]),
    },
    StaticInstructionDef {
        opcode: 1003,
        mnemonic: "insn8",
        operands: &[OperandKind::Immediate],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 1004,
        mnemonic: ".word",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0x00, 0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 1005,
        mnemonic: ".short",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 1006,
        mnemonic: ".byte",
        operands: &[OperandKind::Immediate],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 1007,
        mnemonic: ".inst",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0xc4, 0x20, 0x48],
        big: Some(&[0xc4, 0x00, 0x48, 0x20]),
    },
];

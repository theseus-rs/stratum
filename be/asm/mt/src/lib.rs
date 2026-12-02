#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const ALIASES: &[&str] = &[
    "mt",
    "mrisc",
    "ms1",
    "ms1-64-001",
    "ms1-16-002",
    "ms1-16-003",
    "ms2",
    "mt-elf",
    "mt-unknown-elf",
];

const RAW_FORMS: usize = 2;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Morpho Technologies MT (MS1/MS2) neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Fixed 32-bit big-endian MT ISA: core mRISC ALU/shift/memory/branch/loop/system instructions, MS1 and MS2 reconfigurable array coprocessor encodings, and raw preservation fallback",
    },
    TableProvenance {
        source: "Stratum first-party Morpho MT backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Independent clean-room Rust encoder and decoder with cache-free round-trip verification",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression"];

const FEATURES: &[&str] = &[
    "base",
    "ms1-64-001",
    "ms1-16-002",
    "ms1-16-003",
    "ms2",
    "coprocessor",
    "raw",
];

/// Total number of declared MT instruction forms (structured forms plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x1200_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x12],
        big: Some(&[0x12, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x6000_0000,
        mnemonic: "ei",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x60],
        big: Some(&[0x60, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x6800_0000,
        mnemonic: "break",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x68],
        big: Some(&[0x68, 0x00, 0x00, 0x00]),
    },
];

/// Metadata for the structured MT backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mt,
    aliases: ALIASES,
    modes: &["ms1-64-001", "ms1-16-002", "ms1-16-003", "ms2"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// MT structured encoder and decoder backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mt
    }

    /// Returns the total declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the MT backend metadata.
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
        if matches!(mnemonic, "insn32" | "insn" | ".insn" | ".word" | ".long") {
            let word = expect_single_u32(&instruction.operands)?;
            return Ok(word.to_be_bytes().to_vec());
        }
        if matches!(mnemonic, "insn8" | ".byte") {
            let byte = expect_single_u8(&instruction.operands)?;
            return Ok(vec![byte]);
        }
        let def = find_def(mnemonic).ok_or(Error::Unsupported("mt instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(word.to_be_bytes().to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        let Some([b0, b1, b2, b3]) = bytes.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            let byte = *bytes.first().ok_or(Error::Malformed("mt byte"))?;
            let mnemonic = module.intern("insn8")?;
            let mut instruction = Instruction::new(0, mnemonic);
            instruction.features.push(module.intern("raw")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(byte))));
            instruction.encoding = Some(InstructionEncoding {
                bytes: vec![byte],
                canonical: false,
            });
            return Ok(Some((instruction, 1)));
        };
        let raw = [b0, b1, b2, b3];
        let word = u32::from_be_bytes(raw);
        let is_ms2 = module
            .target()
            .mode
            .and_then(|sym| module.resolve(sym).ok())
            .is_some_and(|mode| mode.eq_ignore_ascii_case("ms2"));

        if let Some(def) = decode_def(word, is_ms2) {
            let ops = decode_fields(module, def, word)?;
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(def.base, mnemonic);
            instruction.operands = ops;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
        }

        let mnemonic = module.intern("insn32")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 4)))
    }
}

/// Returns the MT backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Reg,
    Unsigned,
    Signed,
    LoopTarget,
}

#[derive(Debug, Clone, Copy)]
struct Field {
    kind: FieldKind,
    hi: u8,
    lo: u8,
}

macro_rules! reg {
    ($hi:expr, $lo:expr) => {
        Field {
            kind: FieldKind::Reg,
            hi: $hi,
            lo: $lo,
        }
    };
}

macro_rules! uimm {
    ($hi:expr, $lo:expr) => {
        Field {
            kind: FieldKind::Unsigned,
            hi: $hi,
            lo: $lo,
        }
    };
}

macro_rules! simm {
    ($hi:expr, $lo:expr) => {
        Field {
            kind: FieldKind::Signed,
            hi: $hi,
            lo: $lo,
        }
    };
}

macro_rules! loop_target {
    () => {
        Field {
            kind: FieldKind::LoopTarget,
            hi: 7,
            lo: 0,
        }
    };
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    base: u32,
    fields: &'static [Field],
    ms2_only: bool,
}

impl Def {
    fn fixed_mask(self) -> u32 {
        let mut covered = 0_u32;
        for f in self.fields {
            let width = u32::from(f.hi - f.lo) + 1;
            let field_mask = ((1_u32 << width) - 1) << u32::from(f.lo);
            covered |= field_mask;
        }
        !covered
    }
}

const ALU3: &[Field] = &[reg!(15, 12), reg!(23, 20), reg!(19, 16)];
const ALUI_S: &[Field] = &[reg!(19, 16), reg!(23, 20), simm!(15, 0)];
const ALUI_U: &[Field] = &[reg!(19, 16), reg!(23, 20), uimm!(15, 0)];
const BR2: &[Field] = &[reg!(23, 20), reg!(19, 16), simm!(15, 0)];
const FB_CI: &[Field] = &[
    reg!(23, 20),
    uimm!(25, 24),
    uimm!(19, 19),
    uimm!(18, 16),
    uimm!(15, 10),
    uimm!(9, 7),
    uimm!(6, 6),
    uimm!(5, 0),
];
const MFB_CI: &[Field] = &[
    reg!(23, 20),
    uimm!(25, 24),
    reg!(19, 16),
    uimm!(15, 10),
    uimm!(9, 7),
    uimm!(6, 6),
    uimm!(5, 0),
];

const DEFS: &[Def] = &[
    // Zero-operand nop placed before `or` so 0x1200_0000 decodes canonically as `nop`
    Def {
        mnemonic: "nop",
        base: 0x1200_0000,
        fields: &[],
        ms2_only: false,
    },
    // Three-register ALU & shift
    Def {
        mnemonic: "add",
        base: 0x0000_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "addu",
        base: 0x0200_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "sub",
        base: 0x0400_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "subu",
        base: 0x0600_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "mul",
        base: 0x0800_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "and",
        base: 0x1000_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "or",
        base: 0x1200_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "xor",
        base: 0x1400_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "nand",
        base: 0x1600_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "nor",
        base: 0x1800_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "xnor",
        base: 0x1A00_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "lsl",
        base: 0x2000_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "lsr",
        base: 0x2200_0000,
        fields: ALU3,
        ms2_only: false,
    },
    Def {
        mnemonic: "asr",
        base: 0x2400_0000,
        fields: ALU3,
        ms2_only: false,
    },
    // Register-immediate ALU, shift, and load-upper
    Def {
        mnemonic: "addi",
        base: 0x0100_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "addui",
        base: 0x0300_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "subi",
        base: 0x0500_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "subui",
        base: 0x0700_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "muli",
        base: 0x0900_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "andi",
        base: 0x1100_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "ori",
        base: 0x1300_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "xori",
        base: 0x1500_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "nandi",
        base: 0x1700_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "nori",
        base: 0x1900_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "xnori",
        base: 0x1B00_0000,
        fields: ALUI_U,
        ms2_only: false,
    },
    Def {
        mnemonic: "ldui",
        base: 0x1D00_0000,
        fields: &[reg!(19, 16), uimm!(15, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "lsli",
        base: 0x2100_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "lsri",
        base: 0x2300_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "asri",
        base: 0x2500_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    // Memory load / store
    Def {
        mnemonic: "ldw",
        base: 0x4100_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    Def {
        mnemonic: "stw",
        base: 0x4300_0000,
        fields: ALUI_S,
        ms2_only: false,
    },
    // Branch, jump, call, hardware loop
    Def {
        mnemonic: "brlt",
        base: 0x3100_0000,
        fields: BR2,
        ms2_only: false,
    },
    Def {
        mnemonic: "brle",
        base: 0x3300_0000,
        fields: BR2,
        ms2_only: false,
    },
    Def {
        mnemonic: "breq",
        base: 0x3500_0000,
        fields: BR2,
        ms2_only: false,
    },
    Def {
        mnemonic: "jmp",
        base: 0x3700_0000,
        fields: &[simm!(15, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "jal",
        base: 0x3800_0000,
        fields: &[reg!(15, 12), reg!(23, 20)],
        ms2_only: false,
    },
    Def {
        mnemonic: "brne",
        base: 0x3B00_0000,
        fields: BR2,
        ms2_only: false,
    },
    Def {
        mnemonic: "dbnz",
        base: 0x3D00_0000,
        fields: &[reg!(23, 20), simm!(15, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "loop",
        base: 0x3E00_0000,
        fields: &[reg!(23, 20), loop_target!()],
        ms2_only: false,
    },
    Def {
        mnemonic: "loopi",
        base: 0x3F00_0000,
        fields: &[uimm!(23, 8), loop_target!()],
        ms2_only: false,
    },
    // System & interrupt control
    Def {
        mnemonic: "ei",
        base: 0x6000_0000,
        fields: &[],
        ms2_only: false,
    },
    Def {
        mnemonic: "di",
        base: 0x6200_0000,
        fields: &[],
        ms2_only: false,
    },
    Def {
        mnemonic: "si",
        base: 0x6400_0000,
        fields: &[reg!(15, 12)],
        ms2_only: false,
    },
    Def {
        mnemonic: "reti",
        base: 0x6600_0000,
        fields: &[reg!(23, 20)],
        ms2_only: false,
    },
    Def {
        mnemonic: "break",
        base: 0x6800_0000,
        fields: &[],
        ms2_only: false,
    },
    Def {
        mnemonic: "iflush",
        base: 0x6A00_0000,
        fields: &[],
        ms2_only: false,
    },
    // MS2 array instructions (0x80..0x8C overrides on ms2)
    Def {
        mnemonic: "dfbc",
        base: 0x8000_0000,
        fields: &[
            uimm!(25, 23),
            uimm!(22, 20),
            simm!(19, 14),
            simm!(13, 8),
            uimm!(7, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: true,
    },
    Def {
        mnemonic: "dwfb",
        base: 0x8400_0000,
        fields: &[
            uimm!(25, 23),
            uimm!(22, 20),
            simm!(19, 14),
            simm!(13, 8),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: true,
    },
    Def {
        mnemonic: "fbwfb",
        base: 0x8800_0000,
        fields: &[
            uimm!(25, 23),
            uimm!(22, 20),
            simm!(19, 14),
            simm!(13, 8),
            uimm!(7, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: true,
    },
    Def {
        mnemonic: "dfbr",
        base: 0x8C00_0000,
        fields: &[
            uimm!(25, 23),
            uimm!(22, 20),
            reg!(19, 16),
            uimm!(15, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: true,
    },
    // MS1 array instructions (0x80..0xFC)
    Def {
        mnemonic: "ldctxt",
        base: 0x8000_0000,
        fields: &[
            reg!(23, 20),
            reg!(19, 16),
            uimm!(15, 15),
            uimm!(14, 12),
            uimm!(8, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "ldfb",
        base: 0x8400_0000,
        fields: &[reg!(23, 20), reg!(19, 16), uimm!(15, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "stfb",
        base: 0x8800_0000,
        fields: &[reg!(23, 20), reg!(19, 16), uimm!(15, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcb",
        base: 0x8C00_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            uimm!(19, 19),
            uimm!(18, 16),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbcb",
        base: 0x9000_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            reg!(19, 16),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcci",
        base: 0x9400_0000,
        fields: FB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "fbrci",
        base: 0x9800_0000,
        fields: FB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcri",
        base: 0x9C00_0000,
        fields: FB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "fbrri",
        base: 0xA000_0000,
        fields: FB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbcci",
        base: 0xA400_0000,
        fields: MFB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbrci",
        base: 0xA800_0000,
        fields: MFB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbcri",
        base: 0xAC00_0000,
        fields: MFB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbrri",
        base: 0xB000_0000,
        fields: MFB_CI,
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcbdr",
        base: 0xB400_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            reg!(19, 16),
            uimm!(15, 15),
            uimm!(14, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "rcfbcb",
        base: 0xB800_0000,
        fields: &[
            uimm!(25, 24),
            uimm!(21, 20),
            uimm!(19, 19),
            uimm!(18, 16),
            uimm!(14, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mrcfbcb",
        base: 0xBC00_0000,
        fields: &[
            reg!(19, 16),
            uimm!(25, 24),
            uimm!(21, 20),
            uimm!(14, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "cbcast",
        base: 0xC000_0000,
        fields: &[uimm!(25, 10), uimm!(6, 6), uimm!(5, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "dupcbcast",
        base: 0xC400_0000,
        fields: &[uimm!(25, 10), uimm!(9, 7), uimm!(6, 6), uimm!(5, 0)],
        ms2_only: false,
    },
    Def {
        mnemonic: "wfbi",
        base: 0xC800_0000,
        fields: &[
            uimm!(25, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "wfb",
        base: 0xCC00_0000,
        fields: &[
            reg!(23, 20),
            reg!(19, 16),
            uimm!(15, 10),
            uimm!(9, 7),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "rcrisc",
        base: 0xD000_0000,
        fields: &[
            reg!(15, 12),
            uimm!(25, 24),
            reg!(23, 20),
            uimm!(18, 16),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcbinc",
        base: 0xD400_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            uimm!(19, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "rcxmode",
        base: 0xD800_0000,
        fields: &[
            reg!(19, 16),
            uimm!(25, 25),
            uimm!(24, 24),
            uimm!(23, 23),
            uimm!(22, 20),
            uimm!(15, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "intlvr",
        base: 0xDC00_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            reg!(19, 16),
            uimm!(14, 14),
            uimm!(13, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "wfbinc",
        base: 0xE000_0000,
        fields: &[
            uimm!(25, 25),
            uimm!(24, 24),
            uimm!(23, 20),
            uimm!(19, 19),
            uimm!(18, 16),
            uimm!(15, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mwfbinc",
        base: 0xE400_0000,
        fields: &[
            reg!(19, 16),
            uimm!(25, 25),
            uimm!(24, 24),
            uimm!(23, 20),
            uimm!(15, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "wfbincr",
        base: 0xE800_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 25),
            uimm!(24, 24),
            uimm!(19, 19),
            uimm!(18, 16),
            uimm!(15, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mwfbincr",
        base: 0xEC00_0000,
        fields: &[
            reg!(23, 20),
            reg!(19, 16),
            uimm!(25, 25),
            uimm!(24, 24),
            uimm!(15, 13),
            uimm!(12, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcbincs",
        base: 0xF000_0000,
        fields: &[
            uimm!(25, 24),
            uimm!(23, 23),
            uimm!(22, 20),
            uimm!(19, 18),
            uimm!(17, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbcbincs",
        base: 0xF400_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            uimm!(19, 18),
            uimm!(17, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "fbcbincrs",
        base: 0xF800_0000,
        fields: &[
            reg!(23, 20),
            uimm!(25, 24),
            uimm!(19, 19),
            uimm!(18, 16),
            uimm!(14, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
    Def {
        mnemonic: "mfbcbincrs",
        base: 0xFC00_0000,
        fields: &[
            reg!(23, 20),
            reg!(19, 16),
            uimm!(25, 24),
            uimm!(14, 12),
            uimm!(11, 11),
            uimm!(10, 10),
            uimm!(9, 7),
            uimm!(6, 6),
            uimm!(5, 0),
        ],
        ms2_only: false,
    },
];

const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn decode_def(word: u32, is_ms2: bool) -> Option<&'static Def> {
    let is_ms1_ms2_overlap = (0x8000_0000..0x9000_0000).contains(&word);
    DEFS.iter().find(|def| {
        if def.ms2_only && !is_ms2 {
            return false;
        }
        if is_ms1_ms2_overlap && is_ms2 && !def.ms2_only {
            return false;
        }
        let mask = def.fixed_mask();
        (word & mask) == def.base
    })
}

fn parse_reg_name(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("fp") {
        return Some(12);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Some(13);
    }
    if name.eq_ignore_ascii_case("ra") {
        return Some(14);
    }
    if name.eq_ignore_ascii_case("ira") {
        return Some(15);
    }
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let idx: u32 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn reg_operand(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected mt register"));
    };
    if let Some(index) = reg.index {
        let index = u32::from(index);
        if index < 16 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("mt register index"));
    }
    let name = module.resolve(reg.name)?;
    parse_reg_name(name).ok_or(Error::Malformed("unknown mt register"))
}

fn imm_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Malformed("expected mt immediate")),
    }
}

fn expect_single_u32(operands: &[Operand]) -> Result<u32> {
    let [first] = operands else {
        return Err(Error::Malformed("mt operand count"));
    };
    u32::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("mt raw word"))
}

fn expect_single_u8(operands: &[Operand]) -> Result<u8> {
    let [first] = operands else {
        return Err(Error::Malformed("mt operand count"));
    };
    u8::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("mt raw byte"))
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    if operands.len() != def.fields.len() {
        return Err(Error::Malformed("mt operand count"));
    }
    let mut word = def.base;
    for (field, operand) in def.fields.iter().zip(operands.iter()) {
        let width = u32::from(field.hi - field.lo) + 1;
        let mask = (1_u32 << width) - 1;
        let bits = match field.kind {
            FieldKind::Reg => reg_operand(module, operand)?,
            FieldKind::Unsigned => {
                let value = imm_operand(operand)?;
                let max = (1_i128 << width) - 1;
                if value < 0 || value > max {
                    return Err(Error::ValueOutOfRange("mt unsigned immediate"));
                }
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "range checked to fit in <= 16 unsigned bits"
                )]
                {
                    value as u32
                }
            }
            FieldKind::Signed => {
                let value = imm_operand(operand)?;
                let min = -(1_i128 << (width - 1));
                let max = (1_i128 << (width - 1)) - 1;
                if value < min || value > max {
                    return Err(Error::ValueOutOfRange("mt signed immediate"));
                }
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "range checked to fit in <= 16 signed bits"
                )]
                {
                    (value as u32) & mask
                }
            }
            FieldKind::LoopTarget => {
                let value = imm_operand(operand)?;
                if !(0..=0x3FF).contains(&value) {
                    return Err(Error::ValueOutOfRange("mt loop target"));
                }
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "range checked to 0..=0x3FF"
                )]
                {
                    ((value >> 2) as u32) & 0xFF
                }
            }
        };
        word |= (bits & mask) << u32::from(field.lo);
    }
    Ok(word)
}

fn decode_fields(module: &mut AsmModule, def: &Def, word: u32) -> Result<Vec<Operand>> {
    let mut ops = Vec::with_capacity(def.fields.len());
    for field in def.fields {
        let width = u32::from(field.hi - field.lo) + 1;
        let mask = (1_u32 << width) - 1;
        let raw = (word >> u32::from(field.lo)) & mask;
        let operand = match field.kind {
            FieldKind::Reg => {
                let idx = usize::try_from(raw)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("mt reg"))?;
                let name = *REG_NAMES.get(idx).ok_or(Error::ValueOutOfRange("mt reg"))?;
                Operand::Register(Register {
                    name: module.intern(name)?,
                    class: Some(module.intern("gpr")?),
                    index: Some(
                        u16::try_from(raw)
                            .ok()
                            .ok_or(Error::ValueOutOfRange("mt reg"))?,
                    ),
                })
            }
            FieldKind::Unsigned => Operand::Immediate(Expr::Integer(i128::from(raw))),
            FieldKind::Signed => {
                let sign_bit = 1_u32 << (width - 1);
                let signed = if (raw & sign_bit) != 0 {
                    i128::from(raw) - (1_i128 << width)
                } else {
                    i128::from(raw)
                };
                Operand::Immediate(Expr::Integer(signed))
            }
            FieldKind::LoopTarget => Operand::Expression(Expr::Integer(i128::from(raw) << 2)),
        };
        ops.push(operand);
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_asm::AsmTarget;

    fn sample_value(field: Field, idx: u32) -> i128 {
        let width = u32::from(field.hi - field.lo) + 1;
        match field.kind {
            FieldKind::Reg => i128::from((idx % 15) + 1),
            FieldKind::Unsigned => i128::from(1_u32.min((1_u32 << width) - 1)),
            FieldKind::Signed => -1,
            FieldKind::LoopTarget => 16,
        }
    }

    #[test]
    fn metadata_and_smoke_table_are_consistent() {
        let b = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Mt);
        assert_eq!(Backend.family(), IsaFamily::Mt);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);
        const { assert!(INSTRUCTION_FORMS > 1) };
        assert_eq!(INSTRUCTIONS.len(), 3);
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mt));
        assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn roundtrips_every_defined_instruction_without_cached_bytes() {
        let b = backend();
        for def in DEFS {
            let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mt));
            if def.ms2_only {
                let mode = module.intern("ms2").unwrap();
                module.target_mut().mode = Some(mode);
            }
            let sym = module.intern(def.mnemonic).unwrap();
            let mut insn = Instruction::new(0, sym);
            for (idx, field) in def.fields.iter().enumerate() {
                let sample = sample_value(*field, u32::try_from(idx).unwrap());
                let op = match field.kind {
                    FieldKind::Reg => {
                        let r = usize::try_from(sample).unwrap();
                        Operand::Register(Register {
                            name: module.intern(REG_NAMES.get(r).unwrap()).unwrap(),
                            class: Some(module.intern("gpr").unwrap()),
                            index: Some(u16::try_from(r).unwrap()),
                        })
                    }
                    FieldKind::LoopTarget => Operand::Expression(Expr::Integer(sample)),
                    FieldKind::Unsigned | FieldKind::Signed => {
                        Operand::Immediate(Expr::Integer(sample))
                    }
                };
                insn.operands.push(op);
            }
            let bytes = b.encode_instruction(&module, &insn).unwrap();
            assert_eq!(bytes.len(), 4);
            let (mut decoded, consumed) =
                b.decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(consumed, 4);
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), def.mnemonic);
            assert!(decoded.encoding.as_ref().unwrap().canonical);
            assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
            decoded.encoding = None;
            assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
        }
    }

    #[test]
    fn resolves_register_aliases_and_preserves_unallocated_words_and_bytes() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mt));
        for (alias, expected_idx) in [
            ("fp", 12_u32),
            ("sp", 13),
            ("ra", 14),
            ("ira", 15),
            ("R3", 3),
        ] {
            let mut insn = Instruction::new(0, module.intern("si").unwrap());
            insn.operands.push(Operand::Register(Register {
                name: module.intern(alias).unwrap(),
                class: None,
                index: None,
            }));
            let expected = (0x6400_0000_u32 | (expected_idx << 12)).to_be_bytes();
            assert_eq!(b.encode_instruction(&module, &insn).unwrap(), expected);
        }

        // Positive signed immediate decode path
        let mut insn = Instruction::new(0, module.intern("addi").unwrap());
        insn.operands = vec![
            Operand::Register(Register {
                name: module.intern("r1").unwrap(),
                class: None,
                index: Some(1),
            }),
            Operand::Register(Register {
                name: module.intern("r2").unwrap(),
                class: None,
                index: Some(2),
            }),
            Operand::Immediate(Expr::Integer(42)),
        ];
        let encoded = b.encode_instruction(&module, &insn).unwrap();
        let (mut decoded, _) = b
            .decode_instruction(&mut module, &encoded)
            .unwrap()
            .unwrap();
        decoded.encoding = None;
        assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), encoded);

        // Unallocated word (e.g. opcode 0x70) and ms2 dwfb with bit 7 set -> insn32
        for word in [0x7000_0000_u32, 0x0000_0001] {
            let raw = word.to_be_bytes();
            let (mut insn, consumed) = b.decode_instruction(&mut module, &raw).unwrap().unwrap();
            assert_eq!(consumed, 4);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn32");
            assert!(!insn.encoding.as_ref().unwrap().canonical);
            insn.encoding = None;
            assert_eq!(b.encode_instruction(&module, &insn).unwrap(), raw);
        }

        // Trailing bytes -> insn8
        let (mut byte_insn, consumed) =
            b.decode_instruction(&mut module, &[0xAB]).unwrap().unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(byte_insn.mnemonic).unwrap(), "insn8");
        byte_insn.encoding = None;
        assert_eq!(b.encode_instruction(&module, &byte_insn).unwrap(), [0xAB]);
    }

    #[test]
    fn rejects_invalid_instructions_operands_and_ranges() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mt));
        let r0 = Operand::Register(Register {
            name: module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        });
        let bad_reg_idx = Operand::Register(Register {
            name: module.intern("r16").unwrap(),
            class: None,
            index: Some(16),
        });
        let bad_reg_name = Operand::Register(Register {
            name: module.intern("r99").unwrap(),
            class: None,
            index: None,
        });

        let mut insn = Instruction::new(0, module.intern("unknown").unwrap());
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("add").unwrap());
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("si").unwrap());
        insn.operands = vec![bad_reg_idx];
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![bad_reg_name];
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![Operand::Immediate(Expr::Integer(0))];
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("addui").unwrap());
        insn.operands = vec![
            r0.clone(),
            r0.clone(),
            Operand::Immediate(Expr::Integer(-1)),
        ];
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![
            r0.clone(),
            r0.clone(),
            Operand::Immediate(Expr::Integer(65536)),
        ];
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("addi").unwrap());
        insn.operands = vec![
            r0.clone(),
            r0.clone(),
            Operand::Immediate(Expr::Integer(-32769)),
        ];
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![
            r0.clone(),
            r0.clone(),
            Operand::Immediate(Expr::Integer(32768)),
        ];
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![r0.clone(), r0.clone(), r0.clone()];
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("loop").unwrap());
        insn.operands = vec![r0, Operand::Expression(Expr::Integer(1024))];
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("insn32").unwrap());
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![Operand::Immediate(Expr::Integer(-1))];
        assert!(b.encode_instruction(&module, &insn).is_err());

        insn = Instruction::new(0, module.intern("insn8").unwrap());
        assert!(b.encode_instruction(&module, &insn).is_err());
        insn.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(b.encode_instruction(&module, &insn).is_err());
    }
}

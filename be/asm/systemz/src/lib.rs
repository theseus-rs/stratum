#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 3;

/// SHA-256 of `spec/zarchitecture-sa22-7832-13-declared.tsv`.
pub const MANIFEST_SHA256: &str =
    "7c5eeea89dd8e2b5851234e5a8076302b19397f4612a95519ae7d124d14d0b4e";

/// Total number of instruction forms exposed by the IBM System z backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS
    + RR_DEFS.len()
    + RRE_DEFS.len()
    + RI_DEFS.len()
    + RIL_DEFS.len()
    + RX_DEFS.len()
    + RS_DEFS.len()
    + SI_DEFS.len()
    + RXY_DEFS.len()
    + RSY_DEFS.len()
    + SIY_DEFS.len()
    + SHORT_BRANCH_ALIASES.len()
    + 6;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "IBM z/Architecture Principles of Operation, SA22-7832-13",
        license: "IBM copyright; independently recorded neutral interoperability facts only",
        baseline: "Fourteenth Edition (May 2022), official PDF SHA-256 87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a; Appendix B instruction summary",
    },
    TableProvenance {
        source: "Stratum first-party SystemZ backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "153-form manifest SHA-256 7c5eeea89dd8e2b5851234e5a8076302b19397f4612a95519ae7d124d14d0b4e; cache-free selector proofs",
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
    "sa22-7832-13-declared",
    "rr-rre-ri-ril",
    "rx-rs-si",
    "rxy-rsy-siy",
    "branch-relative",
    "long-displacement",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 1,
    mnemonic: "nop",
    operands: &[],
    little: &[0x47, 0x00, 0x00, 0x00],
    big: Some(&[0x47, 0x00, 0x00, 0x00]),
}];

/// Family metadata (aliases, modes, features, and provenance) for IBM System z.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::SystemZ,
    aliases: &["s390", "s390x", "systemz"],
    modes: &["s390", "s390x"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized IBM System z assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::SystemZ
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

/// Constructs a new IBM System z [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy)]
enum RrKind {
    RegReg,
    OneReg,
    MaskReg,
    Imm8,
}

#[derive(Debug, Clone, Copy)]
struct RrDef {
    mnemonic: &'static str,
    opcode: u8,
    kind: RrKind,
}

#[derive(Debug, Clone, Copy)]
struct RreDef {
    mnemonic: &'static str,
    opcode: u8,
}

#[derive(Debug, Clone, Copy)]
enum RiKind {
    RegSImm16,
    RegRel16,
}

#[derive(Debug, Clone, Copy)]
struct RiDef {
    mnemonic: &'static str,
    opcode_low: u8,
    kind: RiKind,
}

#[derive(Debug, Clone, Copy)]
enum RilKind {
    RegSImm32,
    RegUImm32,
    RegRel32,
}

#[derive(Debug, Clone, Copy)]
struct RilDef {
    mnemonic: &'static str,
    opcode: u8,
    opcode_low: u8,
    kind: RilKind,
}

#[derive(Debug, Clone, Copy)]
struct RxDef {
    mnemonic: &'static str,
    opcode: u8,
}

#[derive(Debug, Clone, Copy)]
struct RsDef {
    mnemonic: &'static str,
    opcode: u8,
}

#[derive(Debug, Clone, Copy)]
struct SiDef {
    mnemonic: &'static str,
    opcode: u8,
}

#[derive(Debug, Clone, Copy)]
struct RxyDef {
    mnemonic: &'static str,
    opcode_low: u8,
}

#[derive(Debug, Clone, Copy)]
struct RsyDef {
    mnemonic: &'static str,
    opcode_low: u8,
}

#[derive(Debug, Clone, Copy)]
struct SiyDef {
    mnemonic: &'static str,
    opcode_low: u8,
}

#[derive(Debug, Clone, Copy)]
struct BranchAlias {
    mnemonic: &'static str,
    mask: u8,
}

const RR_DEFS: &[RrDef] = &[
    RrDef {
        mnemonic: "spm",
        opcode: 0x04,
        kind: RrKind::OneReg,
    },
    RrDef {
        mnemonic: "balr",
        opcode: 0x05,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "bctr",
        opcode: 0x06,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "bcr",
        opcode: 0x07,
        kind: RrKind::MaskReg,
    },
    RrDef {
        mnemonic: "svc",
        opcode: 0x0a,
        kind: RrKind::Imm8,
    },
    RrDef {
        mnemonic: "bassm",
        opcode: 0x0c,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "basr",
        opcode: 0x0d,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "lpr",
        opcode: 0x10,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "lnr",
        opcode: 0x11,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "ltr",
        opcode: 0x12,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "lcr",
        opcode: 0x13,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "nr",
        opcode: 0x14,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "clr",
        opcode: 0x15,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "or",
        opcode: 0x16,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "xr",
        opcode: 0x17,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "lr",
        opcode: 0x18,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "cr",
        opcode: 0x19,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "ar",
        opcode: 0x1a,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "sr",
        opcode: 0x1b,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "alr",
        opcode: 0x1e,
        kind: RrKind::RegReg,
    },
    RrDef {
        mnemonic: "slr",
        opcode: 0x1f,
        kind: RrKind::RegReg,
    },
];

const RRE_DEFS: &[RreDef] = &[
    RreDef {
        mnemonic: "lpgr",
        opcode: 0x00,
    },
    RreDef {
        mnemonic: "lngr",
        opcode: 0x01,
    },
    RreDef {
        mnemonic: "ltgr",
        opcode: 0x02,
    },
    RreDef {
        mnemonic: "lcgr",
        opcode: 0x03,
    },
    RreDef {
        mnemonic: "lgr",
        opcode: 0x04,
    },
    RreDef {
        mnemonic: "lurag",
        opcode: 0x05,
    },
    RreDef {
        mnemonic: "agr",
        opcode: 0x08,
    },
    RreDef {
        mnemonic: "sgr",
        opcode: 0x09,
    },
    RreDef {
        mnemonic: "algr",
        opcode: 0x0a,
    },
    RreDef {
        mnemonic: "slgr",
        opcode: 0x0b,
    },
    RreDef {
        mnemonic: "msgr",
        opcode: 0x0c,
    },
    RreDef {
        mnemonic: "dsgr",
        opcode: 0x0d,
    },
    RreDef {
        mnemonic: "eregg",
        opcode: 0x0e,
    },
    RreDef {
        mnemonic: "lrvgr",
        opcode: 0x0f,
    },
    RreDef {
        mnemonic: "lgfr",
        opcode: 0x14,
    },
    RreDef {
        mnemonic: "llgfr",
        opcode: 0x16,
    },
    RreDef {
        mnemonic: "cgr",
        opcode: 0x20,
    },
    RreDef {
        mnemonic: "clgr",
        opcode: 0x21,
    },
    RreDef {
        mnemonic: "sturg",
        opcode: 0x25,
    },
    RreDef {
        mnemonic: "lbr",
        opcode: 0x26,
    },
    RreDef {
        mnemonic: "lhr",
        opcode: 0x27,
    },
    RreDef {
        mnemonic: "llcr",
        opcode: 0x94,
    },
    RreDef {
        mnemonic: "llhr",
        opcode: 0x95,
    },
    RreDef {
        mnemonic: "llgcr",
        opcode: 0x84,
    },
    RreDef {
        mnemonic: "llghr",
        opcode: 0x85,
    },
    RreDef {
        mnemonic: "ngr",
        opcode: 0x80,
    },
    RreDef {
        mnemonic: "ogr",
        opcode: 0x81,
    },
    RreDef {
        mnemonic: "xgr",
        opcode: 0x82,
    },
];

const RI_DEFS: &[RiDef] = &[
    RiDef {
        mnemonic: "bras",
        opcode_low: 0x05,
        kind: RiKind::RegRel16,
    },
    RiDef {
        mnemonic: "lhi",
        opcode_low: 0x08,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "lghi",
        opcode_low: 0x09,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "ahi",
        opcode_low: 0x0a,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "aghi",
        opcode_low: 0x0b,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "mhi",
        opcode_low: 0x0c,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "mghi",
        opcode_low: 0x0d,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "chi",
        opcode_low: 0x0e,
        kind: RiKind::RegSImm16,
    },
    RiDef {
        mnemonic: "cghi",
        opcode_low: 0x0f,
        kind: RiKind::RegSImm16,
    },
];

const RIL_DEFS: &[RilDef] = &[
    RilDef {
        mnemonic: "larl",
        opcode: 0xc0,
        opcode_low: 0x00,
        kind: RilKind::RegRel32,
    },
    RilDef {
        mnemonic: "lgfi",
        opcode: 0xc0,
        opcode_low: 0x01,
        kind: RilKind::RegSImm32,
    },
    RilDef {
        mnemonic: "brasl",
        opcode: 0xc0,
        opcode_low: 0x05,
        kind: RilKind::RegRel32,
    },
    RilDef {
        mnemonic: "agfi",
        opcode: 0xc2,
        opcode_low: 0x08,
        kind: RilKind::RegSImm32,
    },
    RilDef {
        mnemonic: "afi",
        opcode: 0xc2,
        opcode_low: 0x09,
        kind: RilKind::RegSImm32,
    },
    RilDef {
        mnemonic: "algfi",
        opcode: 0xc2,
        opcode_low: 0x0a,
        kind: RilKind::RegUImm32,
    },
    RilDef {
        mnemonic: "alfi",
        opcode: 0xc2,
        opcode_low: 0x0b,
        kind: RilKind::RegUImm32,
    },
    RilDef {
        mnemonic: "cgfi",
        opcode: 0xc2,
        opcode_low: 0x0c,
        kind: RilKind::RegSImm32,
    },
    RilDef {
        mnemonic: "cfi",
        opcode: 0xc2,
        opcode_low: 0x0d,
        kind: RilKind::RegSImm32,
    },
    RilDef {
        mnemonic: "clgfi",
        opcode: 0xc2,
        opcode_low: 0x0e,
        kind: RilKind::RegUImm32,
    },
    RilDef {
        mnemonic: "clfi",
        opcode: 0xc2,
        opcode_low: 0x0f,
        kind: RilKind::RegUImm32,
    },
];

const RX_DEFS: &[RxDef] = &[
    RxDef {
        mnemonic: "sth",
        opcode: 0x40,
    },
    RxDef {
        mnemonic: "la",
        opcode: 0x41,
    },
    RxDef {
        mnemonic: "stc",
        opcode: 0x42,
    },
    RxDef {
        mnemonic: "ic",
        opcode: 0x43,
    },
    RxDef {
        mnemonic: "ex",
        opcode: 0x44,
    },
    RxDef {
        mnemonic: "bal",
        opcode: 0x45,
    },
    RxDef {
        mnemonic: "bct",
        opcode: 0x46,
    },
    RxDef {
        mnemonic: "bc",
        opcode: 0x47,
    },
    RxDef {
        mnemonic: "lh",
        opcode: 0x48,
    },
    RxDef {
        mnemonic: "ch",
        opcode: 0x49,
    },
    RxDef {
        mnemonic: "ah",
        opcode: 0x4a,
    },
    RxDef {
        mnemonic: "sh",
        opcode: 0x4b,
    },
    RxDef {
        mnemonic: "mh",
        opcode: 0x4c,
    },
    RxDef {
        mnemonic: "bas",
        opcode: 0x4d,
    },
    RxDef {
        mnemonic: "st",
        opcode: 0x50,
    },
    RxDef {
        mnemonic: "n",
        opcode: 0x54,
    },
    RxDef {
        mnemonic: "cl",
        opcode: 0x55,
    },
    RxDef {
        mnemonic: "o",
        opcode: 0x56,
    },
    RxDef {
        mnemonic: "x",
        opcode: 0x57,
    },
    RxDef {
        mnemonic: "l",
        opcode: 0x58,
    },
    RxDef {
        mnemonic: "c",
        opcode: 0x59,
    },
    RxDef {
        mnemonic: "a",
        opcode: 0x5a,
    },
    RxDef {
        mnemonic: "s",
        opcode: 0x5b,
    },
    RxDef {
        mnemonic: "al",
        opcode: 0x5e,
    },
    RxDef {
        mnemonic: "sl",
        opcode: 0x5f,
    },
];

const RS_DEFS: &[RsDef] = &[
    RsDef {
        mnemonic: "stm",
        opcode: 0x90,
    },
    RsDef {
        mnemonic: "lm",
        opcode: 0x98,
    },
];

const SI_DEFS: &[SiDef] = &[
    SiDef {
        mnemonic: "tm",
        opcode: 0x91,
    },
    SiDef {
        mnemonic: "mvi",
        opcode: 0x92,
    },
    SiDef {
        mnemonic: "ni",
        opcode: 0x94,
    },
    SiDef {
        mnemonic: "cli",
        opcode: 0x95,
    },
    SiDef {
        mnemonic: "oi",
        opcode: 0x96,
    },
    SiDef {
        mnemonic: "xi",
        opcode: 0x97,
    },
];

const RXY_DEFS: &[RxyDef] = &[
    RxyDef {
        mnemonic: "lg",
        opcode_low: 0x04,
    },
    RxyDef {
        mnemonic: "ag",
        opcode_low: 0x08,
    },
    RxyDef {
        mnemonic: "sg",
        opcode_low: 0x09,
    },
    RxyDef {
        mnemonic: "alg",
        opcode_low: 0x0a,
    },
    RxyDef {
        mnemonic: "slg",
        opcode_low: 0x0b,
    },
    RxyDef {
        mnemonic: "lgf",
        opcode_low: 0x14,
    },
    RxyDef {
        mnemonic: "lgh",
        opcode_low: 0x15,
    },
    RxyDef {
        mnemonic: "llgf",
        opcode_low: 0x16,
    },
    RxyDef {
        mnemonic: "cg",
        opcode_low: 0x20,
    },
    RxyDef {
        mnemonic: "clg",
        opcode_low: 0x21,
    },
    RxyDef {
        mnemonic: "stg",
        opcode_low: 0x24,
    },
    RxyDef {
        mnemonic: "sty",
        opcode_low: 0x50,
    },
    RxyDef {
        mnemonic: "ly",
        opcode_low: 0x58,
    },
    RxyDef {
        mnemonic: "sthy",
        opcode_low: 0x70,
    },
    RxyDef {
        mnemonic: "lay",
        opcode_low: 0x71,
    },
    RxyDef {
        mnemonic: "stcy",
        opcode_low: 0x72,
    },
    RxyDef {
        mnemonic: "lgb",
        opcode_low: 0x77,
    },
    RxyDef {
        mnemonic: "llgc",
        opcode_low: 0x90,
    },
    RxyDef {
        mnemonic: "llgh",
        opcode_low: 0x91,
    },
];

const RSY_DEFS: &[RsyDef] = &[
    RsyDef {
        mnemonic: "lmg",
        opcode_low: 0x04,
    },
    RsyDef {
        mnemonic: "stmg",
        opcode_low: 0x24,
    },
    RsyDef {
        mnemonic: "stmy",
        opcode_low: 0x90,
    },
    RsyDef {
        mnemonic: "lmy",
        opcode_low: 0x98,
    },
];

const SIY_DEFS: &[SiyDef] = &[
    SiyDef {
        mnemonic: "mviy",
        opcode_low: 0x52,
    },
    SiyDef {
        mnemonic: "niy",
        opcode_low: 0x54,
    },
    SiyDef {
        mnemonic: "cliy",
        opcode_low: 0x55,
    },
    SiyDef {
        mnemonic: "oiy",
        opcode_low: 0x56,
    },
    SiyDef {
        mnemonic: "xiy",
        opcode_low: 0x57,
    },
];

const SHORT_BRANCH_ALIASES: &[BranchAlias] = &[
    BranchAlias {
        mnemonic: "jo",
        mask: 0x1,
    },
    BranchAlias {
        mnemonic: "jh",
        mask: 0x2,
    },
    BranchAlias {
        mnemonic: "jnle",
        mask: 0x3,
    },
    BranchAlias {
        mnemonic: "jl",
        mask: 0x4,
    },
    BranchAlias {
        mnemonic: "jnhe",
        mask: 0x5,
    },
    BranchAlias {
        mnemonic: "jlh",
        mask: 0x6,
    },
    BranchAlias {
        mnemonic: "jne",
        mask: 0x7,
    },
    BranchAlias {
        mnemonic: "je",
        mask: 0x8,
    },
    BranchAlias {
        mnemonic: "jhe",
        mask: 0xa,
    },
    BranchAlias {
        mnemonic: "jnl",
        mask: 0xb,
    },
    BranchAlias {
        mnemonic: "jle",
        mask: 0xc,
    },
    BranchAlias {
        mnemonic: "jnh",
        mask: 0xd,
    },
    BranchAlias {
        mnemonic: "jno",
        mask: 0xe,
    },
    BranchAlias {
        mnemonic: "j",
        mask: 0xf,
    },
];

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if matches!(mnemonic, "insn" | ".insn" | ".inst") {
        return encode_raw_instruction(module, operands);
    }
    if mnemonic == "nop" {
        expect_operands(operands, 0, "systemz nop")?;
        return Ok(alloc::vec![0x47, 0x00, 0x00, 0x00]);
    }
    if mnemonic == "br" {
        expect_operands(operands, 1, "systemz br")?;
        let reg = register_index(module, operand(operands, 0)?)?;
        return Ok(alloc::vec![0x07, 0xf0 | reg]);
    }
    if mnemonic == "nopr" {
        return encode_nopr(module, operands);
    }
    if mnemonic == "brc" {
        return encode_brc(module, operands);
    }
    if mnemonic == "brcl" {
        return encode_brcl(module, operands);
    }
    if mnemonic == "jg" {
        expect_operands(operands, 1, "systemz jg")?;
        let field = branch_field(module, operand(operands, 0)?, 32, "systemz jg")?;
        return encode_ril_raw(0xc0, 0xf4, field);
    }
    if let Some(alias) = SHORT_BRANCH_ALIASES
        .iter()
        .find(|alias| alias.mnemonic == mnemonic)
    {
        expect_operands(operands, 1, "systemz branch")?;
        let field = branch_field(module, operand(operands, 0)?, 16, "systemz branch")?;
        return Ok(alloc::vec![
            0xa7,
            nibble_pair(alias.mask, 0x04),
            high_byte16(field)?,
            low_byte16_u64(field)?
        ]);
    }
    if let Some(def) = RR_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rr(module, def, operands);
    }
    if let Some(def) = RRE_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rre(module, def, operands);
    }
    if let Some(def) = RI_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_ri(module, def, operands);
    }
    if let Some(def) = RIL_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_ril(module, def, operands);
    }
    if let Some(def) = RX_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rx(module, def, operands);
    }
    if let Some(def) = RS_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rs(module, def, operands);
    }
    if let Some(def) = SI_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_si(module, def, operands);
    }
    if let Some(def) = RXY_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rxy(module, def, operands);
    }
    if let Some(def) = RSY_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_rsy(module, def, operands);
    }
    if let Some(def) = SIY_DEFS.iter().find(|def| def.mnemonic == mnemonic) {
        return encode_siy(module, def, operands);
    }
    Err(Error::Unsupported("systemz instruction encoding"))
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(first) = bytes.first().copied() else {
        return Ok(None);
    };
    let len = instruction_len(first);
    let Some(raw) = bytes.get(..len) else {
        return Ok(None);
    };
    if len == 2 {
        decode_halfword(module, raw)
    } else if len == 4 {
        decode_fullword(module, raw)
    } else {
        decode_sixbyte(module, raw)
    }
}

fn encode_nopr(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [] => Ok(alloc::vec![0x07, 0x00]),
        [_] => {
            let reg = register_index(module, operand(operands, 0)?)?;
            Ok(alloc::vec![0x07, reg])
        }
        _ => Err(Error::Malformed("systemz nopr")),
    }
}

fn encode_brc(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz brc")?;
    let mask = mask_value(module, operand(operands, 0)?)?;
    let field = branch_field(module, operand(operands, 1)?, 16, "systemz brc")?;
    Ok(alloc::vec![
        0xa7,
        nibble_pair(mask, 0x04),
        high_byte16(field)?,
        low_byte16_u64(field)?
    ])
}

fn encode_brcl(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz brcl")?;
    let mask = mask_value(module, operand(operands, 0)?)?;
    let field = branch_field(module, operand(operands, 1)?, 32, "systemz brcl")?;
    encode_ril_raw(0xc0, nibble_pair(mask, 0x04), field)
}

fn encode_rr(module: &AsmModule, def: &RrDef, operands: &[Operand]) -> Result<Vec<u8>> {
    let byte = match def.kind {
        RrKind::RegReg => {
            expect_operands(operands, 2, "systemz rr")?;
            let r1 = register_index(module, operand(operands, 0)?)?;
            let r2 = register_index(module, operand(operands, 1)?)?;
            nibble_pair(r1, r2)
        }
        RrKind::OneReg => {
            expect_operands(operands, 1, "systemz one-register rr")?;
            let r1 = register_index(module, operand(operands, 0)?)?;
            nibble_pair(r1, 0)
        }
        RrKind::MaskReg => {
            expect_operands(operands, 2, "systemz mask-register rr")?;
            let mask = mask_value(module, operand(operands, 0)?)?;
            let r2 = register_index(module, operand(operands, 1)?)?;
            nibble_pair(mask, r2)
        }
        RrKind::Imm8 => {
            expect_operands(operands, 1, "systemz immediate rr")?;
            unsigned_immediate(module, operand(operands, 0)?, 0xff, "systemz rr immediate")?
        }
    };
    Ok(alloc::vec![def.opcode, byte])
}

fn encode_rre(module: &AsmModule, def: &RreDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz rre")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let r2 = register_index(module, operand(operands, 1)?)?;
    Ok(alloc::vec![0xb9, def.opcode, 0x00, nibble_pair(r1, r2)])
}

fn encode_ri(module: &AsmModule, def: &RiDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz ri")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let field = match def.kind {
        RiKind::RegSImm16 => signed_immediate(module, operand(operands, 1)?, 16, "systemz ri")?,
        RiKind::RegRel16 => branch_field(module, operand(operands, 1)?, 16, "systemz ri")?,
    };
    Ok(alloc::vec![
        0xa7,
        nibble_pair(r1, def.opcode_low),
        high_byte16(field)?,
        low_byte16_u64(field)?
    ])
}

fn encode_ril(module: &AsmModule, def: &RilDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz ril")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let field = match def.kind {
        RilKind::RegSImm32 => signed_immediate(module, operand(operands, 1)?, 32, "systemz ril")?,
        RilKind::RegUImm32 => {
            let value = immediate_value(module, operand(operands, 1)?)?;
            u64::from(u32::try_from(value).map_err(|_| Error::ValueOutOfRange("systemz ril"))?)
        }
        RilKind::RegRel32 => branch_field(module, operand(operands, 1)?, 32, "systemz ril")?,
    };
    encode_ril_raw(def.opcode, nibble_pair(r1, def.opcode_low), field)
}

fn encode_rx(module: &AsmModule, def: &RxDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz rx")?;
    let r1 = first_nibble_operand(module, def.mnemonic, operands)?;
    let (x2, b2, d2) = memory_12(module, operand(operands, 1)?)?;
    Ok(alloc::vec![
        def.opcode,
        nibble_pair(r1, x2),
        nibble_pair(b2, high_nibble12(d2)?),
        low_byte16(d2)?
    ])
}

fn encode_rs(module: &AsmModule, def: &RsDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 3, "systemz rs")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let r3 = register_index(module, operand(operands, 1)?)?;
    let (b2, d2) = memory_base_12(module, operand(operands, 2)?)?;
    Ok(alloc::vec![
        def.opcode,
        nibble_pair(r1, r3),
        nibble_pair(b2, high_nibble12(d2)?),
        low_byte16(d2)?
    ])
}

fn encode_si(module: &AsmModule, def: &SiDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz si")?;
    let (b1, d1) = memory_base_12(module, operand(operands, 0)?)?;
    let imm = unsigned_immediate(module, operand(operands, 1)?, 0xff, "systemz si immediate")?;
    Ok(alloc::vec![
        def.opcode,
        imm,
        nibble_pair(b1, high_nibble12(d1)?),
        low_byte16(d1)?
    ])
}

fn encode_rxy(module: &AsmModule, def: &RxyDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz rxy")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let (x2, b2, d2) = memory_20(module, operand(operands, 1)?)?;
    Ok(alloc::vec![
        0xe3,
        nibble_pair(r1, x2),
        nibble_pair(b2, high_nibble12(d2)?),
        low_byte16(d2)?,
        high_byte20(d2)?,
        def.opcode_low
    ])
}

fn encode_rsy(module: &AsmModule, def: &RsyDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 3, "systemz rsy")?;
    let r1 = register_index(module, operand(operands, 0)?)?;
    let r3 = register_index(module, operand(operands, 1)?)?;
    let (b2, d2) = memory_base_20(module, operand(operands, 2)?)?;
    Ok(alloc::vec![
        0xeb,
        nibble_pair(r1, r3),
        nibble_pair(b2, high_nibble12(d2)?),
        low_byte16(d2)?,
        high_byte20(d2)?,
        def.opcode_low
    ])
}

fn encode_siy(module: &AsmModule, def: &SiyDef, operands: &[Operand]) -> Result<Vec<u8>> {
    expect_operands(operands, 2, "systemz siy")?;
    let (b1, d1) = memory_base_20(module, operand(operands, 0)?)?;
    let imm = unsigned_immediate(module, operand(operands, 1)?, 0xff, "systemz siy immediate")?;
    Ok(alloc::vec![
        0xeb,
        imm,
        nibble_pair(b1, high_nibble12(d1)?),
        low_byte16(d1)?,
        high_byte20(d1)?,
        def.opcode_low
    ])
}

fn encode_ril_raw(opcode: u8, second: u8, field: u64) -> Result<Vec<u8>> {
    let value = u32::try_from(field)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz ril"))?;
    let mut out = alloc::vec![opcode, second];
    out.extend_from_slice(&value.to_be_bytes());
    Ok(out)
}

fn decode_halfword(module: &mut AsmModule, raw: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [opcode, regs] = fixed_bytes::<2>(raw, "systemz halfword")?;
    let r1 = high_nibble(regs);
    let r2 = low_nibble(regs);
    if let Some(def) = RR_DEFS.iter().find(|def| def.opcode == opcode) {
        let operands = match def.kind {
            RrKind::RegReg => alloc::vec![register(module, r1)?, register(module, r2)?],
            RrKind::OneReg if r2 == 0 => alloc::vec![register(module, r1)?],
            RrKind::OneReg => return decoded_raw(module, raw),
            RrKind::MaskReg => return decode_bcr_alias(module, r1, r2, raw),
            RrKind::Imm8 => alloc::vec![Operand::Immediate(Expr::Integer(i128::from(regs)))],
        };
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_fullword(module: &mut AsmModule, raw: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [op0, op1, op2, op3] = fixed_bytes::<4>(raw, "systemz fullword")?;
    if op0 == 0xb9 && op2 == 0x00 {
        return decode_rre(module, op1, op3, raw);
    }
    if op0 == 0xa7 {
        return decode_ri_word(module, op1, u16::from_be_bytes([op2, op3]), raw);
    }
    if let Some(def) = RX_DEFS.iter().find(|def| def.opcode == op0) {
        let r1 = high_nibble(op1);
        let x2 = low_nibble(op1);
        let b2 = high_nibble(op2);
        let d2 = u16::from(low_nibble(op2)) << 8 | u16::from(op3);
        if def.mnemonic == "bc" && r1 == 0 && x2 == 0 && b2 == 0 && d2 == 0 {
            return decoded(module, "nop", Vec::new(), raw);
        }
        let first = if def.mnemonic == "bc" {
            Operand::Immediate(Expr::Integer(i128::from(r1)))
        } else {
            register(module, r1)?
        };
        let memory = memory(module, b2, Some(x2), i128::from(d2))?;
        let operands = alloc::vec![first, memory];
        return decoded(module, def.mnemonic, operands, raw);
    }
    if let Some(def) = RS_DEFS.iter().find(|def| def.opcode == op0) {
        let r1 = high_nibble(op1);
        let r3 = low_nibble(op1);
        let b2 = high_nibble(op2);
        let d2 = u16::from(low_nibble(op2)) << 8 | u16::from(op3);
        let first = register(module, r1)?;
        let second = register(module, r3)?;
        let third = memory(module, b2, None, i128::from(d2))?;
        let operands = alloc::vec![first, second, third];
        return decoded(module, def.mnemonic, operands, raw);
    }
    if let Some(def) = SI_DEFS.iter().find(|def| def.opcode == op0) {
        let b1 = high_nibble(op2);
        let d1 = u16::from(low_nibble(op2)) << 8 | u16::from(op3);
        let first = memory(module, b1, None, i128::from(d1))?;
        let second = Operand::Immediate(Expr::Integer(i128::from(op1)));
        let operands = alloc::vec![first, second];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_sixbyte(module: &mut AsmModule, raw: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [op0, op1, op2, op3, op4, op5] = fixed_bytes::<6>(raw, "systemz six-byte")?;
    if op0 == 0xc0 || op0 == 0xc2 {
        return decode_ril_word(
            module,
            op0,
            op1,
            u32::from_be_bytes([op2, op3, op4, op5]),
            raw,
        );
    }
    if op0 == 0xe3 {
        return decode_rxy(module, op1, op2, op3, op4, op5, raw);
    }
    if op0 == 0xeb {
        return decode_eby(module, op1, op2, op3, op4, op5, raw);
    }
    decoded_raw(module, raw)
}

fn decode_bcr_alias(
    module: &mut AsmModule,
    mask: u8,
    reg: u8,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if mask == 0 {
        let operands = if reg == 0 {
            Vec::new()
        } else {
            let operand = register(module, reg)?;
            alloc::vec![operand]
        };
        return decoded(module, "nopr", operands, raw);
    }
    if mask == 0x0f {
        let operand = register(module, reg)?;
        let operands = alloc::vec![operand];
        return decoded(module, "br", operands, raw);
    }
    let second = register(module, reg)?;
    let operands = alloc::vec![Operand::Immediate(Expr::Integer(i128::from(mask))), second];
    decoded(module, "bcr", operands, raw)
}

fn decode_rre(
    module: &mut AsmModule,
    opcode: u8,
    regs: u8,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if let Some(def) = RRE_DEFS.iter().find(|def| def.opcode == opcode) {
        let first = register(module, high_nibble(regs))?;
        let second = register(module, low_nibble(regs))?;
        let operands = alloc::vec![first, second];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_ri_word(
    module: &mut AsmModule,
    second: u8,
    field: u16,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let high = high_nibble(second);
    let low = low_nibble(second);
    if low == 0x04 {
        let displacement = sign_extend(u64::from(field), 16) * 2;
        let mnemonic = short_branch_alias(high).unwrap_or("brc");
        let operands = if mnemonic == "brc" {
            alloc::vec![
                Operand::Immediate(Expr::Integer(i128::from(high))),
                Operand::Immediate(Expr::Integer(displacement))
            ]
        } else {
            alloc::vec![Operand::Immediate(Expr::Integer(displacement))]
        };
        return decoded(module, mnemonic, operands, raw);
    }
    if let Some(def) = RI_DEFS.iter().find(|def| def.opcode_low == low) {
        let value = match def.kind {
            RiKind::RegSImm16 => sign_extend(u64::from(field), 16),
            RiKind::RegRel16 => sign_extend(u64::from(field), 16) * 2,
        };
        let first = register(module, high)?;
        let operands = alloc::vec![first, Operand::Immediate(Expr::Integer(value))];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_ril_word(
    module: &mut AsmModule,
    opcode: u8,
    second: u8,
    field: u32,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let high = high_nibble(second);
    let low = low_nibble(second);
    if opcode == 0xc0 && low == 0x04 {
        let displacement = sign_extend(u64::from(field), 32) * 2;
        let operands = if high == 0x0f {
            alloc::vec![Operand::Immediate(Expr::Integer(displacement))]
        } else {
            alloc::vec![
                Operand::Immediate(Expr::Integer(i128::from(high))),
                Operand::Immediate(Expr::Integer(displacement))
            ]
        };
        return decoded(
            module,
            if high == 0x0f { "jg" } else { "brcl" },
            operands,
            raw,
        );
    }
    if let Some(def) = RIL_DEFS
        .iter()
        .find(|def| def.opcode == opcode && def.opcode_low == low)
    {
        let value = match def.kind {
            RilKind::RegSImm32 => sign_extend(u64::from(field), 32),
            RilKind::RegUImm32 => i128::from(field),
            RilKind::RegRel32 => sign_extend(u64::from(field), 32) * 2,
        };
        let first = register(module, high)?;
        let operands = alloc::vec![first, Operand::Immediate(Expr::Integer(value))];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_rxy(
    module: &mut AsmModule,
    second: u8,
    third: u8,
    fourth: u8,
    fifth: u8,
    opcode_low: u8,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if let Some(def) = RXY_DEFS.iter().find(|def| def.opcode_low == opcode_low) {
        let r1 = high_nibble(second);
        let x2 = low_nibble(second);
        let b2 = high_nibble(third);
        let d2 = displacement_20(third, fourth, fifth);
        let first = register(module, r1)?;
        let second = memory(module, b2, Some(x2), sign_extend(u64::from(d2), 20))?;
        let operands = alloc::vec![first, second];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn decode_eby(
    module: &mut AsmModule,
    second: u8,
    third: u8,
    fourth: u8,
    fifth: u8,
    opcode_low: u8,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if let Some(def) = RSY_DEFS.iter().find(|def| def.opcode_low == opcode_low) {
        let r1 = high_nibble(second);
        let r3 = low_nibble(second);
        let b2 = high_nibble(third);
        let d2 = displacement_20(third, fourth, fifth);
        let first = register(module, r1)?;
        let second = register(module, r3)?;
        let third = memory(module, b2, None, sign_extend(u64::from(d2), 20))?;
        let operands = alloc::vec![first, second, third];
        return decoded(module, def.mnemonic, operands, raw);
    }
    if let Some(def) = SIY_DEFS.iter().find(|def| def.opcode_low == opcode_low) {
        let b1 = high_nibble(third);
        let d1 = displacement_20(third, fourth, fifth);
        let first = memory(module, b1, None, sign_extend(u64::from(d1), 20))?;
        let second = Operand::Immediate(Expr::Integer(i128::from(second)));
        let operands = alloc::vec![first, second];
        return decoded(module, def.mnemonic, operands, raw);
    }
    decoded_raw(module, raw)
}

fn encode_raw_instruction(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let value = raw_value(module, operands)?;
    if let Some(width) = raw_width(module, operands)? {
        return raw_value_with_width(value, width);
    }
    if let Ok(halfword) = u16::try_from(value) {
        let bytes = bytes_vec(halfword.to_be_bytes());
        if instruction_len(*bytes.first().ok_or(Error::Malformed("systemz raw"))?) == 2 {
            return Ok(bytes);
        }
    }
    if let Ok(word) = u32::try_from(value) {
        let bytes = bytes_vec(word.to_be_bytes());
        if instruction_len(*bytes.first().ok_or(Error::Malformed("systemz raw"))?) == 4 {
            return Ok(bytes);
        }
    }
    if value <= 0xffff_ffff_ffff {
        let [_, _, b0, b1, b2, b3, b4, b5] = value.to_be_bytes();
        let bytes = alloc::vec![b0, b1, b2, b3, b4, b5];
        if instruction_len(b0) == 6 {
            return Ok(bytes);
        }
    }
    Err(Error::ValueOutOfRange("systemz raw instruction width"))
}

fn raw_value(module: &AsmModule, operands: &[Operand]) -> Result<u64> {
    match operands.len() {
        1 | 2 => {
            let value = immediate_value(module, operand(operands, 0)?)?;
            u64::try_from(value).map_err(|_| Error::ValueOutOfRange("systemz raw instruction"))
        }
        _ => Err(Error::Malformed("systemz raw instruction")),
    }
}

fn raw_width(module: &AsmModule, operands: &[Operand]) -> Result<Option<u8>> {
    if operands.len() == 2 {
        let width = immediate_value(module, operand(operands, 1)?)?;
        return match width {
            2 | 4 | 6 => u8::try_from(width)
                .ok()
                .ok_or(Error::ValueOutOfRange("systemz raw width"))
                .map(Some),
            _ => Err(Error::ValueOutOfRange("systemz raw width")),
        };
    }
    Ok(None)
}

fn raw_value_with_width(value: u64, width: u8) -> Result<Vec<u8>> {
    match width {
        2 => {
            let bytes = u16::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("systemz raw halfword"))?
                .to_be_bytes();
            let bytes = bytes_vec(bytes);
            validate_raw_width(bytes, width)
        }
        4 => {
            let bytes = u32::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("systemz raw fullword"))?
                .to_be_bytes();
            let bytes = bytes_vec(bytes);
            validate_raw_width(bytes, width)
        }
        6 => {
            if value > 0xffff_ffff_ffff {
                return Err(Error::ValueOutOfRange("systemz raw six-byte"));
            }
            let [_, _, b0, b1, b2, b3, b4, b5] = value.to_be_bytes();
            validate_raw_width(alloc::vec![b0, b1, b2, b3, b4, b5], width)
        }
        _ => Err(Error::ValueOutOfRange("systemz raw width")),
    }
}

fn validate_raw_width(bytes: Vec<u8>, width: u8) -> Result<Vec<u8>> {
    let Some(first) = bytes.first().copied() else {
        return Err(Error::Malformed("systemz raw instruction"));
    };
    if instruction_len(first) == usize::from(width) {
        Ok(bytes)
    } else {
        Err(Error::ValueOutOfRange("systemz raw instruction width"))
    }
}

fn decoded(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    decoded_with_canonical(module, mnemonic, operands, raw, true)
}

fn decoded_with_canonical(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: &[u8],
    canonical: bool,
) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical,
    });
    Ok(Some((instruction, raw.len())))
}

fn decoded_raw(module: &mut AsmModule, raw: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let value = raw_instruction_value(raw)?;
    decoded_with_canonical(
        module,
        "insn",
        alloc::vec![
            Operand::Immediate(Expr::Integer(i128::from(value))),
            Operand::Immediate(Expr::Integer(
                i128::try_from(raw.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("systemz raw instruction length"))?
            ))
        ],
        raw,
        false,
    )
}

fn raw_instruction_value(raw: &[u8]) -> Result<u64> {
    match raw.len() {
        2 => {
            let bytes = fixed_bytes::<2>(raw, "systemz raw halfword")?;
            Ok(u64::from(u16::from_be_bytes(bytes)))
        }
        4 => {
            let bytes = fixed_bytes::<4>(raw, "systemz raw fullword")?;
            Ok(u64::from(u32::from_be_bytes(bytes)))
        }
        6 => {
            let [b0, b1, b2, b3, b4, b5] = fixed_bytes::<6>(raw, "systemz raw six-byte")?;
            Ok(u64::from_be_bytes([0, 0, b0, b1, b2, b3, b4, b5]))
        }
        _ => Err(Error::Malformed("systemz raw instruction")),
    }
}

fn first_nibble_operand(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u8> {
    if mnemonic == "bc" {
        mask_value(module, operand(operands, 0)?)
    } else {
        register_index(module, operand(operands, 0)?)
    }
}

fn memory_12(module: &AsmModule, operand: &Operand) -> Result<(u8, u8, u16)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("expected systemz memory operand"));
    };
    if memory.scale != 1 {
        return Err(Error::Unsupported("systemz scaled memory"));
    }
    let base = optional_register_index(module, memory.base.as_ref())?;
    let index = optional_register_index(module, memory.index.as_ref())?;
    let displacement = memory_displacement(memory)?;
    let displacement =
        u16::try_from(displacement).map_err(|_| Error::ValueOutOfRange("systemz displacement"))?;
    if displacement > 0x0fff {
        return Err(Error::ValueOutOfRange("systemz displacement"));
    }
    Ok((index, base, displacement))
}

fn memory_base_12(module: &AsmModule, operand: &Operand) -> Result<(u8, u16)> {
    let (index, base, displacement) = memory_12(module, operand)?;
    if index != 0 {
        return Err(Error::Unsupported("systemz indexed memory"));
    }
    Ok((base, displacement))
}

fn memory_20(module: &AsmModule, operand: &Operand) -> Result<(u8, u8, u32)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("expected systemz memory operand"));
    };
    if memory.scale != 1 {
        return Err(Error::Unsupported("systemz scaled memory"));
    }
    let base = optional_register_index(module, memory.base.as_ref())?;
    let index = optional_register_index(module, memory.index.as_ref())?;
    let displacement = memory_displacement(memory)?;
    let displacement = u32::try_from(signed_field(displacement, 20, "systemz long displacement")?)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz long displacement"))?;
    Ok((index, base, displacement))
}

fn memory_base_20(module: &AsmModule, operand: &Operand) -> Result<(u8, u32)> {
    let (index, base, displacement) = memory_20(module, operand)?;
    if index != 0 {
        return Err(Error::Unsupported("systemz indexed memory"));
    }
    Ok((base, displacement))
}

fn memory_displacement(memory: &MemoryOperand) -> Result<i128> {
    match &memory.displacement {
        Some(expr) => eval_absolute(expr),
        None => Ok(0),
    }
}

fn memory(
    module: &mut AsmModule,
    base: u8,
    index: Option<u8>,
    displacement: i128,
) -> Result<Operand> {
    let base = if base == 0 {
        None
    } else {
        Some(register_value(module, base)?)
    };
    let index = match index {
        Some(0) | None => None,
        Some(index) => Some(register_value(module, index)?),
    };
    Ok(Operand::Memory(MemoryOperand {
        base,
        index,
        scale: 1,
        displacement: Some(Expr::Integer(displacement)),
    }))
}

fn optional_register_index(module: &AsmModule, register: Option<&Register>) -> Result<u8> {
    match register {
        Some(register) => {
            let index = register_number(module, register)?;
            if index == 0 {
                Err(Error::Unsupported("systemz r0 address register"))
            } else {
                Ok(index)
            }
        }
        None => Ok(0),
    }
}

fn register(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register_value(module, index)?))
}

fn register_value(module: &mut AsmModule, index: u8) -> Result<Register> {
    if index > 15 {
        return Err(Error::ValueOutOfRange("systemz register"));
    }
    let name = module.intern(&format!("r{index}"))?;
    let class = module.intern("gpr")?;
    Ok(Register {
        name,
        class: Some(class),
        index: Some(u16::from(index)),
    })
}

fn register_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("expected systemz register operand"));
    };
    register_number(module, register)
}

fn register_number(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(class) = register.class
        && module.resolve(class)? != "gpr"
    {
        return Err(Error::Unsupported("systemz register class"));
    }
    let name = module.resolve(register.name)?;
    let named = parse_gpr_name(name).ok_or(Error::Unsupported("systemz register name"))?;
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("systemz register"))?;
        if index > 15 {
            return Err(Error::ValueOutOfRange("systemz register"));
        }
        if index != named {
            return Err(Error::Unsupported("inconsistent systemz register"));
        }
    }
    Ok(named)
}

fn parse_gpr_name(name: &str) -> Option<u8> {
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix("%r"))?;
    let value = digits.parse::<u8>().ok()?;
    if value <= 15 { Some(value) } else { None }
}

fn mask_value(module: &AsmModule, operand: &Operand) -> Result<u8> {
    unsigned_immediate(module, operand, 0x0f, "systemz condition mask")
}

fn unsigned_immediate(
    module: &AsmModule,
    operand: &Operand,
    max: u32,
    what: &'static str,
) -> Result<u8> {
    let value = immediate_value(module, operand)?;
    let Ok(value) = u32::try_from(value) else {
        return Err(Error::ValueOutOfRange(what));
    };
    if value <= max {
        match u8::try_from(value) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::ValueOutOfRange(what)),
        }
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u64> {
    signed_field(immediate_value(module, operand)?, bits, what)
}

fn branch_field(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u64> {
    let value = immediate_value(module, operand)?;
    if value % 2 != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    signed_field(value / 2, bits, what)
}

fn immediate_value(_module: &AsmModule, operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_absolute(expr),
        _ => Err(Error::Unsupported("expected systemz immediate operand")),
    }
}

fn signed_field(value: i128, bits: u8, what: &'static str) -> Result<u64> {
    if bits == 0 || bits > 64 {
        return Err(Error::ValueOutOfRange(what));
    }
    let min = -(1_i128 << (u32::from(bits) - 1));
    let max = (1_i128 << (u32::from(bits) - 1)) - 1;
    if value < min || value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << u32::from(bits)) - 1;
    u64::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn eval_absolute(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = eval_absolute(expr)?;
            match op {
                stratum_asm::UnaryOp::Neg => Ok(-value),
                stratum_asm::UnaryOp::BitNot => Ok(!value),
                stratum_asm::UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = eval_absolute(lhs)?;
            let rhs = eval_absolute(rhs)?;
            match op {
                stratum_asm::BinaryOp::Add => Ok(lhs + rhs),
                stratum_asm::BinaryOp::Sub => Ok(lhs - rhs),
                stratum_asm::BinaryOp::Mul => Ok(lhs * rhs),
                stratum_asm::BinaryOp::Div => lhs
                    .checked_div(rhs)
                    .ok_or(Error::Malformed("division by zero")),
                stratum_asm::BinaryOp::Rem => lhs
                    .checked_rem(rhs)
                    .ok_or(Error::Malformed("remainder by zero")),
                stratum_asm::BinaryOp::BitAnd => Ok(lhs & rhs),
                stratum_asm::BinaryOp::BitOr => Ok(lhs | rhs),
                stratum_asm::BinaryOp::BitXor => Ok(lhs ^ rhs),
                stratum_asm::BinaryOp::Shl => checked_shift(lhs, rhs, true),
                stratum_asm::BinaryOp::Shr => checked_shift(lhs, rhs, false),
                stratum_asm::BinaryOp::Eq => Ok(if lhs == rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Ne => Ok(if lhs == rhs { 0 } else { -1 }),
                stratum_asm::BinaryOp::Lt => Ok(if lhs < rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Gt => Ok(if lhs > rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Le => Ok(if lhs <= rhs { -1 } else { 0 }),
                stratum_asm::BinaryOp::Ge => Ok(if lhs >= rhs { -1 } else { 0 }),
            }
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("non-absolute systemz expression"))
        }
    }
}

fn checked_shift(value: i128, shift: i128, left: bool) -> Result<i128> {
    let shift = u32::try_from(shift).map_err(|_| Error::ValueOutOfRange("shift"))?;
    if left {
        value
            .checked_shl(shift)
            .ok_or(Error::ValueOutOfRange("left shift"))
    } else {
        value
            .checked_shr(shift)
            .ok_or(Error::ValueOutOfRange("right shift"))
    }
}

fn short_branch_alias(mask: u8) -> Option<&'static str> {
    SHORT_BRANCH_ALIASES
        .iter()
        .find(|alias| alias.mask == mask)
        .map(|alias| alias.mnemonic)
}

fn instruction_len(first: u8) -> usize {
    match first >> 6 {
        0 => 2,
        1 | 2 => 4,
        _ => 6,
    }
}

fn displacement_20(third: u8, fourth: u8, fifth: u8) -> u32 {
    (u32::from(fifth) << 12) | (u32::from(low_nibble(third)) << 8) | u32::from(fourth)
}

fn sign_extend(value: u64, bits: u8) -> i128 {
    let sign_bit = 1_u64 << (u32::from(bits) - 1);
    let mask = (1_u64 << u32::from(bits)) - 1;
    let value = value & mask;
    if (value & sign_bit) == 0 {
        i128::from(value)
    } else {
        i128::from(value) - (1_i128 << u32::from(bits))
    }
}

fn nibble_pair(high: u8, low: u8) -> u8 {
    (high << 4) | (low & 0x0f)
}

fn high_nibble(value: u8) -> u8 {
    value >> 4
}

fn low_nibble(value: u8) -> u8 {
    value & 0x0f
}

fn high_nibble12(value: impl Into<u64>) -> Result<u8> {
    let high = (value.into() >> 8) & 0x0f;
    u8::try_from(high)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz displacement"))
}

fn low_byte16(value: impl Into<u64>) -> Result<u8> {
    let low = value.into() & 0x00ff;
    u8::try_from(low)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz immediate"))
}

fn high_byte16(value: u64) -> Result<u8> {
    let high = (value >> 8) & 0x00ff;
    u8::try_from(high)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz immediate"))
}

fn low_byte16_u64(value: u64) -> Result<u8> {
    let low = value & 0x00ff;
    u8::try_from(low)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz immediate"))
}

fn high_byte20(value: u32) -> Result<u8> {
    let high = (value >> 12) & 0x00ff;
    u8::try_from(high)
        .ok()
        .ok_or(Error::ValueOutOfRange("systemz displacement"))
}

fn fixed_bytes<const N: usize>(bytes: &[u8], what: &'static str) -> Result<[u8; N]> {
    let raw = bytes.get(..N).ok_or(Error::Malformed(what))?;
    let mut out = [0; N];
    out.copy_from_slice(raw);
    Ok(out)
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("missing systemz operand"))
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn bytes_vec<const N: usize>(bytes: [u8; N]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&bytes);
    out
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test helpers unwrap fixture construction failures"
)]
#[expect(
    clippy::too_many_lines,
    reason = "System z coverage keeps large table fixtures together"
)]
mod tests {
    use super::{INSTRUCTION_FORMS, backend};
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmBridge, AsmModule, BinaryOp, Expr, Instruction, InstructionEncoding, MemoryOperand,
        ObjectLowering, Operand, Register, TargetBackend, UnaryOp,
    };
    use stratum_oir::{BinaryFormat, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test helper expected Ok")
    }

    fn some<T>(option: Option<T>) -> T {
        option.expect("test helper expected Some")
    }

    fn reg(module: &mut AsmModule, index: u8) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(&alloc::format!("r{index}"))),
            class: Some(must(module.intern("gpr"))),
            index: Some(u16::from(index)),
        })
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
        instruction.operands = operands;
        must(backend().encode_instruction(module, &instruction))
    }

    fn encode_err(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) {
        let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
        instruction.operands = operands;
        assert!(backend().encode_instruction(module, &instruction).is_err());
    }

    fn memory_operand(
        module: &mut AsmModule,
        base: Option<u8>,
        index: Option<u8>,
        scale: u8,
        displacement: Option<Expr>,
    ) -> Operand {
        Operand::Memory(MemoryOperand {
            base: base.map(|index| Register {
                name: must(module.intern(&alloc::format!("r{index}"))),
                class: Some(must(module.intern("gpr"))),
                index: Some(u16::from(index)),
            }),
            index: index.map(|index| Register {
                name: must(module.intern(&alloc::format!("r{index}"))),
                class: Some(must(module.intern("gpr"))),
                index: Some(u16::from(index)),
            }),
            scale,
            displacement,
        })
    }

    fn structured_round_trip(module: &mut AsmModule, raw: &[u8]) {
        let (mut instruction, len) = some(must(backend().decode_instruction(module, raw)));
        assert_eq!(len, raw.len());
        instruction.encoding = None;
        assert_eq!(
            must(backend().encode_instruction(module, &instruction)),
            raw
        );
    }

    #[test]
    fn metadata_reports_systemz_instruction_support() {
        let backend = backend();
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert!(backend.instruction_count() > 80);
    }

    #[test]
    fn core_register_and_immediate_forms_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let lgr = must(module.intern("lgr"));
        let mut instruction = Instruction::new(0, lgr);
        instruction.operands.push(reg(&mut module, 2));
        instruction.operands.push(reg(&mut module, 3));
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0xb9, 0x04, 0x00, 0x23]
        );

        let lghi = must(module.intern("lghi"));
        let mut instruction = Instruction::new(0, lghi);
        instruction.operands.push(reg(&mut module, 2));
        instruction.operands.push(imm(42));
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0xa7, 0x29, 0x00, 0x2a]
        );
    }

    #[test]
    fn decoder_preserves_known_and_unknown_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let (instruction, len) = some(must(
            backend().decode_instruction(&mut module, &[0xb9, 0x04, 0x00, 0x23]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(instruction.mnemonic)), "lgr");
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0xb9, 0x04, 0x00, 0x23]
        );

        let (instruction, len) = some(must(
            backend().decode_instruction(&mut module, &[0xc1, 0x00, 0x12, 0x34, 0x56, 0x78]),
        ));
        assert_eq!(len, 6);
        assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0xc1, 0x00, 0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn raw_instruction_widths_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let insn = must(module.intern("insn"));
        let mut instruction = Instruction::new(0, insn);
        instruction.operands.push(imm(0x07fe));
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0x07, 0xfe]
        );

        let mut instruction = Instruction::new(0, insn);
        instruction.operands.push(imm(0xc0f4_0000_0008));
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0xc0, 0xf4, 0x00, 0x00, 0x00, 0x08]
        );
    }

    #[test]
    fn direct_edge_paths_are_covered() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let backend = backend();
        assert_eq!(backend.family(), super::METADATA.family);
        assert_eq!(backend.metadata().instruction_forms, INSTRUCTION_FORMS);

        let mut instruction = Instruction::new(0, must(module.intern("nop")));
        instruction.encoding = Some(InstructionEncoding {
            bytes: alloc::vec![0xde, 0xad],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [0xde, 0xad]
        );
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0xc0])).is_none());

        let r14 = reg(&mut module, 14);
        assert_eq!(encode(&mut module, "br", alloc::vec![r14]), [0x07, 0xfe]);
        assert_eq!(encode(&mut module, "nopr", alloc::vec![]), [0x07, 0x00]);
        let r5 = reg(&mut module, 5);
        assert_eq!(encode(&mut module, "nopr", alloc::vec![r5]), [0x07, 0x05]);
        let r1 = reg(&mut module, 1);
        let r2 = reg(&mut module, 2);
        encode_err(&mut module, "nopr", alloc::vec![r1, r2]);
        assert_eq!(
            encode(&mut module, "brc", alloc::vec![imm(3), imm(4)]),
            [0xa7, 0x34, 0x00, 0x02]
        );
        assert_eq!(
            encode(&mut module, "brcl", alloc::vec![imm(3), imm(4)]),
            [0xc0, 0x34, 0x00, 0x00, 0x00, 0x02]
        );
        assert_eq!(
            encode(&mut module, "jg", alloc::vec![imm(4)]),
            [0xc0, 0xf4, 0x00, 0x00, 0x00, 0x02]
        );
        assert_eq!(
            encode(&mut module, "j", alloc::vec![imm(4)]),
            [0xa7, 0xf4, 0x00, 0x02]
        );
        structured_round_trip(&mut module, &[0xa7, 0x04, 0x00, 0x02]);
        encode_err(&mut module, "unknown", alloc::vec![]);
        encode_err(&mut module, "brc", alloc::vec![imm(16), imm(0)]);
        encode_err(&mut module, "brc", alloc::vec![imm(1), imm(1)]);

        assert_eq!(
            encode(&mut module, ".inst", alloc::vec![imm(0x0700), imm(2)]),
            [0x07, 0x00]
        );
        assert_eq!(
            encode(&mut module, ".inst", alloc::vec![imm(0x4700_0000), imm(4)]),
            [0x47, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(
                &mut module,
                ".inst",
                alloc::vec![imm(0xc0f4_0000_0002), imm(6)]
            ),
            [0xc0, 0xf4, 0x00, 0x00, 0x00, 0x02]
        );
        assert_eq!(
            encode(&mut module, ".inst", alloc::vec![imm(0x4700_0000)]),
            [0x47, 0x00, 0x00, 0x00]
        );
        encode_err(&mut module, ".inst", alloc::vec![]);
        encode_err(&mut module, ".inst", alloc::vec![imm(-1)]);
        encode_err(&mut module, ".inst", alloc::vec![imm(0x4700)]);
        encode_err(&mut module, ".inst", alloc::vec![imm(0x8000_0000_0000)]);
        encode_err(&mut module, ".inst", alloc::vec![imm(0x1_0000_0000_0000)]);
        encode_err(&mut module, ".inst", alloc::vec![imm(0x4700_0000), imm(2)]);
        encode_err(&mut module, ".inst", alloc::vec![imm(0x0700), imm(4)]);
        encode_err(
            &mut module,
            ".inst",
            alloc::vec![imm(0x1_0000_0000_0000), imm(6)],
        );
        encode_err(&mut module, ".inst", alloc::vec![imm(0x0700), imm(8)]);

        for raw in [
            alloc::vec![0x00, 0x00],
            alloc::vec![0xb9, 0xff, 0x00, 0x00],
            alloc::vec![0x80, 0x00, 0x00, 0x00],
            alloc::vec![0xa7, 0x10, 0x00, 0x00],
            alloc::vec![0xc0, 0x1f, 0x00, 0x00, 0x00, 0x00],
            alloc::vec![0xe3, 0x10, 0x20, 0x04, 0x00, 0xff],
            alloc::vec![0xeb, 0x12, 0x30, 0x04, 0x00, 0xff],
        ] {
            let (instruction, len) = some(must(backend.decode_instruction(&mut module, &raw)));
            assert_eq!(len, raw.len());
            assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
        }

        assert_eq!(must(super::raw_instruction_value(&[0x07, 0x00])), 0x0700);
        assert_eq!(
            must(super::raw_instruction_value(&[0x47, 0, 0, 0])),
            0x4700_0000
        );
        assert_eq!(
            must(super::raw_instruction_value(&[0xc0, 0xf4, 0, 0, 0, 2])),
            0xc0f4_0000_0002
        );
        assert!(super::raw_instruction_value(&[0]).is_err());
        assert!(super::validate_raw_width(Vec::new(), 2).is_err());
        assert!(super::raw_value_with_width(0x1_0000, 2).is_err());
        assert!(super::raw_value_with_width(0x1_0000_0000, 4).is_err());
        assert!(super::raw_value_with_width(0, 8).is_err());

        let indexed_memory = memory_operand(
            &mut module,
            Some(3),
            Some(4),
            1,
            Some(Expr::Integer(0x0fff)),
        );
        assert_eq!(
            must(super::memory_12(&module, &indexed_memory)),
            (4, 3, 0x0fff)
        );
        assert!(super::memory_base_12(&module, &indexed_memory).is_err());
        let base_memory = memory_operand(&mut module, Some(3), None, 1, None);
        assert_eq!(must(super::memory_base_12(&module, &base_memory)), (3, 0));
        assert!(super::memory_12(&module, &imm(0)).is_err());
        let scaled_memory = memory_operand(&mut module, Some(1), None, 2, Some(Expr::Integer(0)));
        assert!(super::memory_12(&module, &scaled_memory).is_err());
        let large_short_memory =
            memory_operand(&mut module, Some(1), None, 1, Some(Expr::Integer(0x1000)));
        assert!(super::memory_12(&module, &large_short_memory).is_err());
        let negative_short_memory =
            memory_operand(&mut module, Some(1), None, 1, Some(Expr::Integer(-1)));
        assert!(super::memory_12(&module, &negative_short_memory).is_err());

        let long_indexed =
            memory_operand(&mut module, Some(3), Some(4), 1, Some(Expr::Integer(-1)));
        assert_eq!(
            must(super::memory_20(&module, &long_indexed)),
            (4, 3, 0x000f_ffff)
        );
        assert!(super::memory_base_20(&module, &long_indexed).is_err());
        assert!(super::memory_20(&module, &imm(0)).is_err());
        let scaled_long_memory =
            memory_operand(&mut module, Some(1), None, 2, Some(Expr::Integer(0)));
        assert!(super::memory_20(&module, &scaled_long_memory).is_err());
        let large_long_memory =
            memory_operand(&mut module, Some(1), None, 1, Some(Expr::Integer(1 << 19)));
        assert!(super::memory_20(&module, &large_long_memory).is_err());
        assert_eq!(
            must(super::memory(&mut module, 0, Some(0), 7)),
            memory_operand(&mut module, None, None, 1, Some(Expr::Integer(7)))
        );
        assert_eq!(
            must(super::memory(&mut module, 0, Some(2), 7)),
            memory_operand(&mut module, None, Some(2), 1, Some(Expr::Integer(7)))
        );
        assert!(super::register_value(&mut module, 16).is_err());
        assert!(super::register_index(&module, &imm(0)).is_err());
        let named = Register {
            name: must(module.intern("%r15")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_number(&module, &named)), 15);
        let bad_named = Register {
            name: must(module.intern("x15")),
            class: None,
            index: None,
        };
        assert!(super::register_number(&module, &bad_named).is_err());
        let oversized = Register {
            name: must(module.intern("r1")),
            class: None,
            index: Some(300),
        };
        assert!(super::register_number(&module, &oversized).is_err());
        let too_large_gpr = Register {
            name: must(module.intern("r20")),
            class: None,
            index: Some(20),
        };
        assert!(super::register_number(&module, &too_large_gpr).is_err());
        let out_of_range_index = Register {
            name: must(module.intern("r15")),
            class: None,
            index: Some(20),
        };
        assert!(super::register_number(&module, &out_of_range_index).is_err());
        assert_eq!(super::parse_gpr_name("r16"), None);
        assert_eq!(super::parse_gpr_name("%r1"), Some(1));

        assert_eq!(
            must(super::unsigned_immediate(&module, &imm(255), 0xff, "u8")),
            255
        );
        assert!(super::unsigned_immediate(&module, &imm(-1), 0xff, "u8").is_err());
        assert!(super::unsigned_immediate(&module, &imm(256), 0xff, "u8").is_err());
        assert!(super::unsigned_immediate(&module, &imm(256), 0x1ff, "u8").is_err());
        assert_eq!(
            must(super::signed_immediate(&module, &imm(-1), 16, "i16")),
            0xffff
        );
        assert!(super::signed_field(-1, 127, "wide").is_err());
        assert!(super::branch_field(&module, &imm(1), 16, "branch").is_err());
        assert!(super::branch_field(&module, &imm(1 << 20), 16, "branch").is_err());
        let opaque = Operand::Opaque(must(module.intern("opaque")));
        assert!(super::immediate_value(&module, &opaque).is_err());
        assert!(super::operand(&[], 0).is_err());
        assert!(super::expect_operands(&[imm(0)], 0, "arity").is_err());

        for op in [UnaryOp::Neg, UnaryOp::BitNot, UnaryOp::LogicalNot] {
            assert!(super::eval_absolute(&Expr::unary(op, Expr::Integer(0))).is_ok());
        }
        for op in [
            BinaryOp::Add,
            BinaryOp::Sub,
            BinaryOp::Mul,
            BinaryOp::Div,
            BinaryOp::Rem,
            BinaryOp::BitAnd,
            BinaryOp::BitOr,
            BinaryOp::BitXor,
            BinaryOp::Shl,
            BinaryOp::Shr,
            BinaryOp::Eq,
            BinaryOp::Ne,
            BinaryOp::Lt,
            BinaryOp::Gt,
            BinaryOp::Le,
            BinaryOp::Ge,
        ] {
            assert!(
                super::eval_absolute(&Expr::binary(op, Expr::Integer(8), Expr::Integer(2))).is_ok()
            );
        }
        assert!(
            super::eval_absolute(&Expr::binary(
                BinaryOp::Div,
                Expr::Integer(1),
                Expr::Integer(0)
            ))
            .is_err()
        );
        assert!(
            super::eval_absolute(&Expr::binary(
                BinaryOp::Rem,
                Expr::Integer(1),
                Expr::Integer(0)
            ))
            .is_err()
        );
        assert!(super::eval_absolute(&Expr::Symbol(must(module.intern("symbol")))).is_err());
        assert!(super::checked_shift(1, -1, true).is_err());
        assert!(super::checked_shift(1, 200, true).is_err());
        assert!(super::checked_shift(1, 200, false).is_err());
        assert_eq!(super::sign_extend(0x8000, 16), -32768);
    }

    #[test]
    fn parsed_systemz_source_lowers_and_raises() {
        let module = stratum_asm_parser::parse(
            ".text\nnop\nlgr %r2, %r3\nlghi %r2, imm(42)\nstg %r14, mem(base=%r15,disp=152)\nlg %r14, mem(base=%r15,disp=152)\nbr %r14\n.data\n.byte 1\n",
            stratum_asm::AsmTarget::from_spec(TargetSpec::s390x()),
        )
        .unwrap();
        let bridge = ObjectLowering::new(backend());
        let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
        let (_, text) = some(object.sections().next());
        assert_eq!(
            text.data,
            [
                0x47, 0x00, 0x00, 0x00, 0xb9, 0x04, 0x00, 0x23, 0xa7, 0x29, 0x00, 0x2a, 0xe3, 0xe0,
                0xf0, 0x98, 0x00, 0x24, 0xe3, 0xe0, 0xf0, 0x98, 0x00, 0x04, 0x07, 0xfe,
            ]
        );

        let raised = must(bridge.raise_from_oir(&object));
        let mut mnemonics = Vec::new();
        for (_, item) in raised.items() {
            if let stratum_asm::AsmItem::Instruction(instruction) = item {
                mnemonics.push(must(raised.resolve(instruction.mnemonic)));
            }
        }
        assert_eq!(mnemonics, ["nop", "lgr", "lghi", "stg", "lg", "br"]);
    }

    #[test]
    fn table_forms_decode_and_structured_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());

        structured_round_trip(&mut module, &[0x07, 0x00]);
        structured_round_trip(&mut module, &[0x07, 0x05]);
        structured_round_trip(&mut module, &[0x07, 0x25]);
        structured_round_trip(&mut module, &[0x07, 0xf5]);
        structured_round_trip(&mut module, &[0xa7, 0x14, 0x00, 0x02]);
        structured_round_trip(&mut module, &[0xc0, 0x14, 0x00, 0x00, 0x00, 0x02]);
        structured_round_trip(&mut module, &[0xc0, 0xf4, 0x00, 0x00, 0x00, 0x02]);

        for alias in super::SHORT_BRANCH_ALIASES {
            structured_round_trip(
                &mut module,
                &[0xa7, super::nibble_pair(alias.mask, 4), 0, 2],
            );
        }
        for def in super::RR_DEFS {
            let second = match def.kind {
                super::RrKind::RegReg => super::nibble_pair(1, 2),
                super::RrKind::OneReg => super::nibble_pair(1, 0),
                super::RrKind::MaskReg => super::nibble_pair(3, 2),
                super::RrKind::Imm8 => 0x7f,
            };
            structured_round_trip(&mut module, &[def.opcode, second]);
        }
        for def in super::RRE_DEFS {
            structured_round_trip(
                &mut module,
                &[0xb9, def.opcode, 0, super::nibble_pair(1, 2)],
            );
        }
        for def in super::RI_DEFS {
            structured_round_trip(
                &mut module,
                &[0xa7, super::nibble_pair(1, def.opcode_low), 0, 2],
            );
        }
        for def in super::RIL_DEFS {
            structured_round_trip(
                &mut module,
                &[
                    def.opcode,
                    super::nibble_pair(1, def.opcode_low),
                    0,
                    0,
                    0,
                    2,
                ],
            );
        }
        for def in super::RX_DEFS {
            structured_round_trip(
                &mut module,
                &[
                    def.opcode,
                    super::nibble_pair(1, 0),
                    super::nibble_pair(2, 0),
                    4,
                ],
            );
        }
        for def in super::RS_DEFS {
            structured_round_trip(
                &mut module,
                &[
                    def.opcode,
                    super::nibble_pair(1, 2),
                    super::nibble_pair(3, 0),
                    4,
                ],
            );
        }
        for def in super::SI_DEFS {
            structured_round_trip(
                &mut module,
                &[def.opcode, 0x7f, super::nibble_pair(3, 0), 4],
            );
        }
        for def in super::RXY_DEFS {
            structured_round_trip(
                &mut module,
                &[
                    0xe3,
                    super::nibble_pair(1, 0),
                    super::nibble_pair(2, 0),
                    4,
                    0,
                    def.opcode_low,
                ],
            );
        }
        for def in super::RSY_DEFS {
            structured_round_trip(
                &mut module,
                &[
                    0xeb,
                    super::nibble_pair(1, 2),
                    super::nibble_pair(3, 0),
                    4,
                    0,
                    def.opcode_low,
                ],
            );
        }
        for def in super::SIY_DEFS {
            structured_round_trip(
                &mut module,
                &[0xeb, 0x7f, super::nibble_pair(3, 0), 4, 0, def.opcode_low],
            );
        }
    }

    #[test]
    fn every_halfword_is_exhaustively_classified_and_cache_free() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let mut structured = 0_u32;
        let mut raw_count = 0_u32;
        for word in 0_u16..=0x3fff {
            let raw = word.to_be_bytes();
            let (mut instruction, len) =
                some(must(backend().decode_instruction(&mut module, &raw)));
            assert_eq!(len, 2, "{word:04x}");
            let mnemonic = must(module.resolve(instruction.mnemonic));
            if mnemonic == "insn" {
                raw_count += 1;
                assert!(!some(instruction.encoding.as_ref()).canonical, "{word:04x}");
            } else {
                structured += 1;
                assert!(some(instruction.encoding.as_ref()).canonical, "{word:04x}");
            }
            instruction.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&module, &instruction)),
                raw,
                "{word:04x}"
            );
        }
        assert_eq!(structured, 5_136);
        assert_eq!(raw_count, 11_248);
    }

    #[test]
    fn primary_length_and_selector_partition_is_exhaustive() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        for first in 0_u8..=u8::MAX {
            for second in 0_u8..=u8::MAX {
                let len = super::instruction_len(first);
                let mut raw = alloc::vec![0_u8; len];
                *some(raw.get_mut(0)) = first;
                *some(raw.get_mut(1)) = second;
                structured_round_trip(&mut module, &raw);
            }
        }

        for opcode in [0xc0, 0xc2] {
            for second in 0_u8..=u8::MAX {
                for field in [0_u32, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                    let mut raw = alloc::vec![opcode, second];
                    raw.extend_from_slice(&field.to_be_bytes());
                    structured_round_trip(&mut module, &raw);
                }
            }
        }
        for opcode in [0xe3, 0xeb] {
            for final_opcode in 0_u8..=u8::MAX {
                structured_round_trip(&mut module, &[opcode, 0, 0, 0, 0, final_opcode]);
            }
        }
    }

    #[test]
    fn declared_format_fields_have_factorized_exhaustive_proofs() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());

        for def in super::RRE_DEFS {
            for reserved in [0_u8, 1, u8::MAX] {
                for registers in 0_u8..=u8::MAX {
                    structured_round_trip(&mut module, &[0xb9, def.opcode, reserved, registers]);
                }
            }
        }

        for second in 0_u8..=u8::MAX {
            for field in [0_u16, 1, 0x7fff, 0x8000, u16::MAX] {
                let [high, low] = field.to_be_bytes();
                structured_round_trip(&mut module, &[0xa7, second, high, low]);
            }
        }

        for opcode in super::RX_DEFS
            .iter()
            .map(|def| def.opcode)
            .chain(super::RS_DEFS.iter().map(|def| def.opcode))
            .chain(super::SI_DEFS.iter().map(|def| def.opcode))
        {
            for position in 1..4 {
                for value in 0_u8..=u8::MAX {
                    let mut raw = [opcode, 0, 0, 0];
                    *some(raw.get_mut(position)) = value;
                    structured_round_trip(&mut module, &raw);
                }
            }
            for second in [0_u8, 1, 0x0f, 0x10, 0x7f, 0x80, 0xf0, u8::MAX] {
                for third in [0_u8, 1, 0x0f, 0x10, 0x7f, 0x80, 0xf0, u8::MAX] {
                    for fourth in [0_u8, 1, 0x7f, 0x80, u8::MAX] {
                        structured_round_trip(&mut module, &[opcode, second, third, fourth]);
                    }
                }
            }
        }

        for def in super::RXY_DEFS {
            factorized_six_byte_fields(&mut module, 0xe3, def.opcode_low);
        }
        for def in super::RSY_DEFS {
            factorized_six_byte_fields(&mut module, 0xeb, def.opcode_low);
        }
        for def in super::SIY_DEFS {
            factorized_six_byte_fields(&mut module, 0xeb, def.opcode_low);
        }
    }

    fn factorized_six_byte_fields(module: &mut AsmModule, opcode: u8, final_opcode: u8) {
        for position in 1..5 {
            for value in 0_u8..=u8::MAX {
                let mut raw = [opcode, 0, 0, 0, 0, final_opcode];
                *some(raw.get_mut(position)) = value;
                structured_round_trip(module, &raw);
            }
        }
        for second in [0_u8, 1, 0x0f, 0x10, 0x7f, 0x80, 0xf0, u8::MAX] {
            for third in [0_u8, 1, 0x0f, 0x10, 0x7f, 0x80, 0xf0, u8::MAX] {
                for fourth in [0_u8, 1, 0x7f, 0x80, u8::MAX] {
                    for fifth in [0_u8, 1, 0x7f, 0x80, u8::MAX] {
                        structured_round_trip(
                            module,
                            &[opcode, second, third, fourth, fifth, final_opcode],
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn reserved_fields_and_register_identity_are_strict() {
        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let (instruction, _) = some(must(
            backend().decode_instruction(&mut module, &[0x04, 0x11]),
        ));
        assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
        assert!(!some(instruction.encoding.as_ref()).canonical);

        let bad_class = Register {
            name: must(module.intern("r1")),
            class: Some(must(module.intern("fpr"))),
            index: Some(1),
        };
        let r2 = reg(&mut module, 2);
        encode_err(
            &mut module,
            "lr",
            alloc::vec![Operand::Register(bad_class), r2],
        );
        let inconsistent = Register {
            name: must(module.intern("r1")),
            class: Some(must(module.intern("gpr"))),
            index: Some(2),
        };
        let r2 = reg(&mut module, 2);
        encode_err(
            &mut module,
            "lr",
            alloc::vec![Operand::Register(inconsistent), r2],
        );
        let r0_address = memory_operand(&mut module, Some(0), None, 1, Some(Expr::Integer(0)));
        let r1 = reg(&mut module, 1);
        encode_err(&mut module, "l", alloc::vec![r1.clone(), r0_address]);
        encode_err(
            &mut module,
            "algfi",
            alloc::vec![r1, Operand::Immediate(Expr::Integer(-1))],
        );
    }

    #[test]
    fn signed_field_bounds_and_comparison_operators_cover_all_outcomes() {
        assert!(super::signed_field(0, 0, "zero").is_err());
        assert!(super::signed_field(-32_769, 16, "i16").is_err());

        for (op, lhs, rhs, expected) in [
            (BinaryOp::Eq, 2, 2, -1),
            (BinaryOp::Ne, 2, 2, 0),
            (BinaryOp::Lt, 2, 8, -1),
            (BinaryOp::Gt, 2, 8, 0),
            (BinaryOp::Le, 2, 8, -1),
            (BinaryOp::Ge, 2, 8, 0),
        ] {
            assert_eq!(
                must(super::eval_absolute(&Expr::binary(
                    op,
                    Expr::Integer(lhs),
                    Expr::Integer(rhs)
                ))),
                expected
            );
        }
    }
}

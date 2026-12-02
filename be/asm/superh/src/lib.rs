#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, OperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const SH4_ASSIGNMENTS: usize = 234;

/// All 234 SH-4 manual assignments plus 2 SH-4A TBR forms and one lossless raw-word form.
pub const INSTRUCTION_FORMS: usize = SH4_ASSIGNMENTS + EXTRA_DEFS.len() + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Renesas SH-4 Software Manual, REJ09B0318-0600, Rev. 6.00",
        license: "Public specification terms; neutral facts only; source copyright and terms remain with the publisher",
        baseline: "Section 7 Tables 7.3 through 7.12; PDF SHA-256 577a998dd0f926a5dd9de756bd97c3c886b595a7892a960009b3bdbee895b1e7",
    },
    TableProvenance {
        source: "Stratum first-party SuperH backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "sh4",
    "integer",
    "system",
    "cache",
    "fpu-single",
    "fpu-double",
    "graphics",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0009,
        mnemonic: "nop",
        operands: &[],
        little: &[0x09, 0x00],
        big: Some(&[0x00, 0x09]),
    },
    StaticInstructionDef {
        opcode: 0x000b,
        mnemonic: "rts",
        operands: &[],
        little: &[0x0b, 0x00],
        big: Some(&[0x00, 0x0b]),
    },
    StaticInstructionDef {
        opcode: 0x6003,
        mnemonic: "mov",
        operands: &[OperandKind::Register, OperandKind::Register],
        little: &[0x03, 0x60],
        big: Some(&[0x60, 0x03]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Renesas `SuperH`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::SuperH,
    aliases: &["superh", "sh", "sh4", "sheb", "sh4eb"],
    modes: &["sh4"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Renesas `SuperH` assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::SuperH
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
        let words = encode_words(module, mnemonic, &instruction.operands)?;
        Ok(words_to_bytes(module, &words))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some((word, raw)) = read_word(module, bytes) else {
            return Ok(None);
        };
        Ok(Some((decode_word(module, word, raw)?, 2)))
    }
}

/// Constructs a new Renesas `SuperH` [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    N,
    M,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairField {
    N,
    M,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Special {
    Sr,
    Gbr,
    Vbr,
    Tbr,
    Ssr,
    Spc,
    Sgr,
    Dbr,
    Mach,
    Macl,
    Pr,
    Fpscr,
    Fpul,
    Pc,
    Xmtrx,
}

impl Special {
    const fn name(self) -> &'static str {
        match self {
            Self::Sr => "sr",
            Self::Gbr => "gbr",
            Self::Vbr => "vbr",
            Self::Tbr => "tbr",
            Self::Ssr => "ssr",
            Self::Spc => "spc",
            Self::Sgr => "sgr",
            Self::Dbr => "dbr",
            Self::Mach => "mach",
            Self::Macl => "macl",
            Self::Pr => "pr",
            Self::Fpscr => "fpscr",
            Self::Fpul => "fpul",
            Self::Pc => "pc",
            Self::Xmtrx => "xmtrx",
        }
    }

    const fn class(self) -> &'static str {
        match self {
            Self::Sr
            | Self::Gbr
            | Self::Vbr
            | Self::Tbr
            | Self::Ssr
            | Self::Spc
            | Self::Sgr
            | Self::Dbr => "control",
            Self::Mach | Self::Macl | Self::Pr | Self::Fpscr | Self::Fpul => "system",
            Self::Pc => "pc",
            Self::Xmtrx => "matrix",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispField {
    Low4,
    Low8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    Gpr(Field),
    Special(Special),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mem {
    Base(Field),
    PreDec(Field),
    PostInc(Field),
    R0Indexed(Field),
    R0Gbr,
    Disp {
        base: Base,
        disp: DispField,
        scale: i128,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Gpr(Field),
    Gpr0,
    Fpr(Field),
    Fpr0,
    Dr(Field),
    Xd(Field),
    Fv(PairField),
    Bank,
    Special(Special),
    Imm8 { signed: bool },
    Branch8,
    Branch12,
    Mem(Mem),
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    mask: u16,
    value: u16,
    operands: &'static [Op],
}

const fn def(mnemonic: &'static str, mask: u16, value: u16, operands: &'static [Op]) -> Def {
    Def {
        mnemonic,
        mask,
        value,
        operands,
    }
}

const N: Field = Field::N;
const M: Field = Field::M;
const PN: PairField = PairField::N;
const PM: PairField = PairField::M;
const R0: Op = Op::Gpr0;
const GN: Op = Op::Gpr(N);
const GM: Op = Op::Gpr(M);
const FN: Op = Op::Fpr(N);
const FM: Op = Op::Fpr(M);
const F0: Op = Op::Fpr0;
const DN: Op = Op::Dr(N);
const DM: Op = Op::Dr(M);
const XN: Op = Op::Xd(N);
const XM: Op = Op::Xd(M);
const IMM8S: Op = Op::Imm8 { signed: true };
const IMM8U: Op = Op::Imm8 { signed: false };
const B8: Op = Op::Branch8;
const B12: Op = Op::Branch12;
const MN: Op = Op::Mem(Mem::Base(N));
const MM: Op = Op::Mem(Mem::Base(M));
const PDEC_N: Op = Op::Mem(Mem::PreDec(N));
const PINC_N: Op = Op::Mem(Mem::PostInc(N));
const PINC_M: Op = Op::Mem(Mem::PostInc(M));
const R0N: Op = Op::Mem(Mem::R0Indexed(N));
const R0M: Op = Op::Mem(Mem::R0Indexed(M));
const BANK: Op = Op::Bank;

const fn spec(special: Special) -> Op {
    Op::Special(special)
}

const fn disp(base: Base, disp: DispField, scale: i128) -> Op {
    Op::Mem(Mem::Disp { base, disp, scale })
}

const DEFS: &[Def] = &[
    def("nop", 0xffff, 0x0009, &[]),
    def("rts", 0xffff, 0x000b, &[]),
    def("div0u", 0xffff, 0x0019, &[]),
    def("clrmac", 0xffff, 0x0028, &[]),
    def("clrs", 0xffff, 0x0048, &[]),
    def("clrt", 0xffff, 0x0008, &[]),
    def("sets", 0xffff, 0x0058, &[]),
    def("sett", 0xffff, 0x0018, &[]),
    def("sleep", 0xffff, 0x001b, &[]),
    def("rte", 0xffff, 0x002b, &[]),
    def("frchg", 0xffff, 0xfbfd, &[]),
    def("fschg", 0xffff, 0xf3fd, &[]),
    def("mov", 0xf000, 0xe000, &[IMM8S, GN]),
    def(
        "mov.w",
        0xf000,
        0x9000,
        &[disp(Base::Special(Special::Pc), DispField::Low8, 2), GN],
    ),
    def(
        "mov.l",
        0xf000,
        0xd000,
        &[disp(Base::Special(Special::Pc), DispField::Low8, 4), GN],
    ),
    def("mov", 0xf00f, 0x6003, &[GM, GN]),
    def("mov.b", 0xf00f, 0x2000, &[GM, MN]),
    def("mov.w", 0xf00f, 0x2001, &[GM, MN]),
    def("mov.l", 0xf00f, 0x2002, &[GM, MN]),
    def("mov.b", 0xf00f, 0x6000, &[MM, GN]),
    def("mov.w", 0xf00f, 0x6001, &[MM, GN]),
    def("mov.l", 0xf00f, 0x6002, &[MM, GN]),
    def("mov.b", 0xf00f, 0x2004, &[GM, PDEC_N]),
    def("mov.w", 0xf00f, 0x2005, &[GM, PDEC_N]),
    def("mov.l", 0xf00f, 0x2006, &[GM, PDEC_N]),
    def("mov.b", 0xf00f, 0x6004, &[PINC_M, GN]),
    def("mov.w", 0xf00f, 0x6005, &[PINC_M, GN]),
    def("mov.l", 0xf00f, 0x6006, &[PINC_M, GN]),
    def(
        "mov.b",
        0xff00,
        0x8000,
        &[R0, disp(Base::Gpr(M), DispField::Low4, 1)],
    ),
    def(
        "mov.w",
        0xff00,
        0x8100,
        &[R0, disp(Base::Gpr(M), DispField::Low4, 2)],
    ),
    def(
        "mov.l",
        0xf000,
        0x1000,
        &[GM, disp(Base::Gpr(N), DispField::Low4, 4)],
    ),
    def(
        "mov.b",
        0xff00,
        0x8400,
        &[disp(Base::Gpr(M), DispField::Low4, 1), R0],
    ),
    def(
        "mov.w",
        0xff00,
        0x8500,
        &[disp(Base::Gpr(M), DispField::Low4, 2), R0],
    ),
    def(
        "mov.l",
        0xf000,
        0x5000,
        &[disp(Base::Gpr(M), DispField::Low4, 4), GN],
    ),
    def("mov.b", 0xf00f, 0x0004, &[GM, R0N]),
    def("mov.w", 0xf00f, 0x0005, &[GM, R0N]),
    def("mov.l", 0xf00f, 0x0006, &[GM, R0N]),
    def("mov.b", 0xf00f, 0x000c, &[R0M, GN]),
    def("mov.w", 0xf00f, 0x000d, &[R0M, GN]),
    def("mov.l", 0xf00f, 0x000e, &[R0M, GN]),
    def(
        "mov.b",
        0xff00,
        0xc000,
        &[R0, disp(Base::Special(Special::Gbr), DispField::Low8, 1)],
    ),
    def(
        "mov.w",
        0xff00,
        0xc100,
        &[R0, disp(Base::Special(Special::Gbr), DispField::Low8, 2)],
    ),
    def(
        "mov.l",
        0xff00,
        0xc200,
        &[R0, disp(Base::Special(Special::Gbr), DispField::Low8, 4)],
    ),
    def(
        "mov.b",
        0xff00,
        0xc400,
        &[disp(Base::Special(Special::Gbr), DispField::Low8, 1), R0],
    ),
    def(
        "mov.w",
        0xff00,
        0xc500,
        &[disp(Base::Special(Special::Gbr), DispField::Low8, 2), R0],
    ),
    def(
        "mov.l",
        0xff00,
        0xc600,
        &[disp(Base::Special(Special::Gbr), DispField::Low8, 4), R0],
    ),
    def(
        "mova",
        0xff00,
        0xc700,
        &[disp(Base::Special(Special::Pc), DispField::Low8, 4), R0],
    ),
    def("movt", 0xf0ff, 0x0029, &[GN]),
    def("swap.b", 0xf00f, 0x6008, &[GM, GN]),
    def("swap.w", 0xf00f, 0x6009, &[GM, GN]),
    def("xtrct", 0xf00f, 0x200d, &[GM, GN]),
    def("add", 0xf00f, 0x300c, &[GM, GN]),
    def("add", 0xf000, 0x7000, &[IMM8S, GN]),
    def("addc", 0xf00f, 0x300e, &[GM, GN]),
    def("addv", 0xf00f, 0x300f, &[GM, GN]),
    def("cmp/eq", 0xff00, 0x8800, &[IMM8S, R0]),
    def("cmp/eq", 0xf00f, 0x3000, &[GM, GN]),
    def("cmp/hs", 0xf00f, 0x3002, &[GM, GN]),
    def("cmp/ge", 0xf00f, 0x3003, &[GM, GN]),
    def("cmp/hi", 0xf00f, 0x3006, &[GM, GN]),
    def("cmp/gt", 0xf00f, 0x3007, &[GM, GN]),
    def("cmp/pz", 0xf0ff, 0x4011, &[GN]),
    def("cmp/pl", 0xf0ff, 0x4015, &[GN]),
    def("cmp/str", 0xf00f, 0x200c, &[GM, GN]),
    def("div1", 0xf00f, 0x3004, &[GM, GN]),
    def("div0s", 0xf00f, 0x2007, &[GM, GN]),
    def("dmuls.l", 0xf00f, 0x300d, &[GM, GN]),
    def("dmulu.l", 0xf00f, 0x3005, &[GM, GN]),
    def("dt", 0xf0ff, 0x4010, &[GN]),
    def("exts.b", 0xf00f, 0x600e, &[GM, GN]),
    def("exts.w", 0xf00f, 0x600f, &[GM, GN]),
    def("extu.b", 0xf00f, 0x600c, &[GM, GN]),
    def("extu.w", 0xf00f, 0x600d, &[GM, GN]),
    def("mac.l", 0xf00f, 0x000f, &[PINC_M, Op::Mem(Mem::PostInc(N))]),
    def("mac.w", 0xf00f, 0x400f, &[PINC_M, Op::Mem(Mem::PostInc(N))]),
    def("mul.l", 0xf00f, 0x0007, &[GM, GN]),
    def("muls.w", 0xf00f, 0x200f, &[GM, GN]),
    def("mulu.w", 0xf00f, 0x200e, &[GM, GN]),
    def("neg", 0xf00f, 0x600b, &[GM, GN]),
    def("negc", 0xf00f, 0x600a, &[GM, GN]),
    def("sub", 0xf00f, 0x3008, &[GM, GN]),
    def("subc", 0xf00f, 0x300a, &[GM, GN]),
    def("subv", 0xf00f, 0x300b, &[GM, GN]),
    def("and", 0xf00f, 0x2009, &[GM, GN]),
    def("and", 0xff00, 0xc900, &[IMM8U, R0]),
    def("and.b", 0xff00, 0xcd00, &[IMM8U, Op::Mem(Mem::R0Gbr)]),
    def("not", 0xf00f, 0x6007, &[GM, GN]),
    def("or", 0xf00f, 0x200b, &[GM, GN]),
    def("or", 0xff00, 0xcb00, &[IMM8U, R0]),
    def("or.b", 0xff00, 0xcf00, &[IMM8U, Op::Mem(Mem::R0Gbr)]),
    def("tas.b", 0xf0ff, 0x401b, &[MN]),
    def("tst", 0xf00f, 0x2008, &[GM, GN]),
    def("tst", 0xff00, 0xc800, &[IMM8U, R0]),
    def("tst.b", 0xff00, 0xcc00, &[IMM8U, Op::Mem(Mem::R0Gbr)]),
    def("xor", 0xf00f, 0x200a, &[GM, GN]),
    def("xor", 0xff00, 0xca00, &[IMM8U, R0]),
    def("xor.b", 0xff00, 0xce00, &[IMM8U, Op::Mem(Mem::R0Gbr)]),
    def("rotl", 0xf0ff, 0x4004, &[GN]),
    def("rotr", 0xf0ff, 0x4005, &[GN]),
    def("rotcl", 0xf0ff, 0x4024, &[GN]),
    def("rotcr", 0xf0ff, 0x4025, &[GN]),
    def("shad", 0xf00f, 0x400c, &[GM, GN]),
    def("shal", 0xf0ff, 0x4020, &[GN]),
    def("shar", 0xf0ff, 0x4021, &[GN]),
    def("shld", 0xf00f, 0x400d, &[GM, GN]),
    def("shll", 0xf0ff, 0x4000, &[GN]),
    def("shlr", 0xf0ff, 0x4001, &[GN]),
    def("shll2", 0xf0ff, 0x4008, &[GN]),
    def("shlr2", 0xf0ff, 0x4009, &[GN]),
    def("shll8", 0xf0ff, 0x4018, &[GN]),
    def("shlr8", 0xf0ff, 0x4019, &[GN]),
    def("shll16", 0xf0ff, 0x4028, &[GN]),
    def("shlr16", 0xf0ff, 0x4029, &[GN]),
    def("bf", 0xff00, 0x8b00, &[B8]),
    def("bf/s", 0xff00, 0x8f00, &[B8]),
    def("bt", 0xff00, 0x8900, &[B8]),
    def("bt/s", 0xff00, 0x8d00, &[B8]),
    def("bra", 0xf000, 0xa000, &[B12]),
    def("braf", 0xf0ff, 0x0023, &[GN]),
    def("bsr", 0xf000, 0xb000, &[B12]),
    def("bsrf", 0xf0ff, 0x0003, &[GN]),
    def("jmp", 0xf0ff, 0x402b, &[MN]),
    def("jsr", 0xf0ff, 0x400b, &[MN]),
    def("ldc", 0xf0ff, 0x400e, &[GN, spec(Special::Sr)]),
    def("ldc", 0xf0ff, 0x401e, &[GN, spec(Special::Gbr)]),
    def("ldc", 0xf0ff, 0x402e, &[GN, spec(Special::Vbr)]),
    def("ldc", 0xf0ff, 0x403e, &[GN, spec(Special::Ssr)]),
    def("ldc", 0xf0ff, 0x404e, &[GN, spec(Special::Spc)]),
    def("ldc", 0xf0ff, 0x40fa, &[GN, spec(Special::Dbr)]),
    def("ldc", 0xf08f, 0x408e, &[GN, BANK]),
    def("ldc.l", 0xf0ff, 0x4007, &[PINC_N, spec(Special::Sr)]),
    def("ldc.l", 0xf0ff, 0x4017, &[PINC_N, spec(Special::Gbr)]),
    def("ldc.l", 0xf0ff, 0x4027, &[PINC_N, spec(Special::Vbr)]),
    def("ldc.l", 0xf0ff, 0x4037, &[PINC_N, spec(Special::Ssr)]),
    def("ldc.l", 0xf0ff, 0x4047, &[PINC_N, spec(Special::Spc)]),
    def("ldc.l", 0xf0ff, 0x40f6, &[PINC_N, spec(Special::Dbr)]),
    def("ldc.l", 0xf08f, 0x4087, &[PINC_N, BANK]),
    def("lds", 0xf0ff, 0x400a, &[GN, spec(Special::Mach)]),
    def("lds", 0xf0ff, 0x401a, &[GN, spec(Special::Macl)]),
    def("lds", 0xf0ff, 0x402a, &[GN, spec(Special::Pr)]),
    def("lds", 0xf0ff, 0x406a, &[GN, spec(Special::Fpscr)]),
    def("lds", 0xf0ff, 0x405a, &[GN, spec(Special::Fpul)]),
    def("lds.l", 0xf0ff, 0x4006, &[PINC_N, spec(Special::Mach)]),
    def("lds.l", 0xf0ff, 0x4016, &[PINC_N, spec(Special::Macl)]),
    def("lds.l", 0xf0ff, 0x4026, &[PINC_N, spec(Special::Pr)]),
    def("lds.l", 0xf0ff, 0x4066, &[PINC_N, spec(Special::Fpscr)]),
    def("lds.l", 0xf0ff, 0x4056, &[PINC_N, spec(Special::Fpul)]),
    def("ldtlb", 0xffff, 0x0038, &[]),
    def("movca.l", 0xf0ff, 0x00c3, &[R0, MN]),
    def("ocbi", 0xf0ff, 0x0093, &[MN]),
    def("ocbp", 0xf0ff, 0x00a3, &[MN]),
    def("ocbwb", 0xf0ff, 0x00b3, &[MN]),
    def("pref", 0xf0ff, 0x0083, &[MN]),
    def("stc", 0xf0ff, 0x0002, &[spec(Special::Sr), GN]),
    def("stc", 0xf0ff, 0x0012, &[spec(Special::Gbr), GN]),
    def("stc", 0xf0ff, 0x0022, &[spec(Special::Vbr), GN]),
    def("stc", 0xf0ff, 0x0032, &[spec(Special::Ssr), GN]),
    def("stc", 0xf0ff, 0x0042, &[spec(Special::Spc), GN]),
    def("stc", 0xf0ff, 0x003a, &[spec(Special::Sgr), GN]),
    def("stc", 0xf0ff, 0x00fa, &[spec(Special::Dbr), GN]),
    def("stc", 0xf08f, 0x0082, &[BANK, GN]),
    def("stc.l", 0xf0ff, 0x4003, &[spec(Special::Sr), PDEC_N]),
    def("stc.l", 0xf0ff, 0x4013, &[spec(Special::Gbr), PDEC_N]),
    def("stc.l", 0xf0ff, 0x4023, &[spec(Special::Vbr), PDEC_N]),
    def("stc.l", 0xf0ff, 0x4033, &[spec(Special::Ssr), PDEC_N]),
    def("stc.l", 0xf0ff, 0x4043, &[spec(Special::Spc), PDEC_N]),
    def("stc.l", 0xf0ff, 0x4032, &[spec(Special::Sgr), PDEC_N]),
    def("stc.l", 0xf0ff, 0x40f2, &[spec(Special::Dbr), PDEC_N]),
    def("stc.l", 0xf08f, 0x4083, &[BANK, PDEC_N]),
    def("sts", 0xf0ff, 0x000a, &[spec(Special::Mach), GN]),
    def("sts", 0xf0ff, 0x001a, &[spec(Special::Macl), GN]),
    def("sts", 0xf0ff, 0x002a, &[spec(Special::Pr), GN]),
    def("sts", 0xf0ff, 0x006a, &[spec(Special::Fpscr), GN]),
    def("sts", 0xf0ff, 0x005a, &[spec(Special::Fpul), GN]),
    def("sts.l", 0xf0ff, 0x4002, &[spec(Special::Mach), PDEC_N]),
    def("sts.l", 0xf0ff, 0x4012, &[spec(Special::Macl), PDEC_N]),
    def("sts.l", 0xf0ff, 0x4022, &[spec(Special::Pr), PDEC_N]),
    def("sts.l", 0xf0ff, 0x4062, &[spec(Special::Fpscr), PDEC_N]),
    def("sts.l", 0xf0ff, 0x4052, &[spec(Special::Fpul), PDEC_N]),
    def("trapa", 0xff00, 0xc300, &[IMM8U]),
    def("fldi0", 0xf0ff, 0xf08d, &[FN]),
    def("fldi1", 0xf0ff, 0xf09d, &[FN]),
    def("fmov", 0xf00f, 0xf00c, &[FM, FN]),
    def("fmov.s", 0xf00f, 0xf008, &[MM, FN]),
    def("fmov.s", 0xf00f, 0xf006, &[R0M, FN]),
    def("fmov.s", 0xf00f, 0xf009, &[PINC_M, FN]),
    def("fmov.s", 0xf00f, 0xf00a, &[FM, MN]),
    def("fmov.s", 0xf00f, 0xf00b, &[FM, PDEC_N]),
    def("fmov.s", 0xf00f, 0xf007, &[FM, R0N]),
    def("flds", 0xf0ff, 0xf01d, &[FN, spec(Special::Fpul)]),
    def("fsts", 0xf0ff, 0xf00d, &[spec(Special::Fpul), FN]),
    def("fabs", 0xf0ff, 0xf05d, &[FN]),
    def("fadd", 0xf00f, 0xf000, &[FM, FN]),
    def("fcmp/eq", 0xf00f, 0xf004, &[FM, FN]),
    def("fcmp/gt", 0xf00f, 0xf005, &[FM, FN]),
    def("fdiv", 0xf00f, 0xf003, &[FM, FN]),
    def("float", 0xf0ff, 0xf02d, &[spec(Special::Fpul), FN]),
    def("fmac", 0xf00f, 0xf00e, &[F0, FM, FN]),
    def("fmul", 0xf00f, 0xf002, &[FM, FN]),
    def("fneg", 0xf0ff, 0xf04d, &[FN]),
    def("fsqrt", 0xf0ff, 0xf06d, &[FN]),
    def("fsub", 0xf00f, 0xf001, &[FM, FN]),
    def("ftrc", 0xf0ff, 0xf03d, &[FN, spec(Special::Fpul)]),
    def("fmov", 0xf11f, 0xf00c, &[DM, DN]),
    def("fmov", 0xf11f, 0xf10c, &[DM, XN]),
    def("fmov", 0xf11f, 0xf01c, &[XM, DN]),
    def("fmov", 0xf11f, 0xf11c, &[XM, XN]),
    def("fmov", 0xf10f, 0xf008, &[MM, DN]),
    def("fmov", 0xf10f, 0xf006, &[R0M, DN]),
    def("fmov", 0xf10f, 0xf009, &[PINC_M, DN]),
    def("fmov", 0xf01f, 0xf00a, &[DM, MN]),
    def("fmov", 0xf01f, 0xf00b, &[DM, PDEC_N]),
    def("fmov", 0xf01f, 0xf007, &[DM, R0N]),
    def("fmov", 0xf10f, 0xf108, &[MM, XN]),
    def("fmov", 0xf10f, 0xf109, &[PINC_M, XN]),
    def("fmov", 0xf10f, 0xf106, &[R0M, XN]),
    def("fmov", 0xf01f, 0xf01a, &[XM, MN]),
    def("fmov", 0xf01f, 0xf01b, &[XM, PDEC_N]),
    def("fmov", 0xf01f, 0xf017, &[XM, R0N]),
    def("fadd", 0xf11f, 0xf000, &[DM, DN]),
    def("fabs", 0xf1ff, 0xf05d, &[DN]),
    def("fcmp/eq", 0xf11f, 0xf004, &[DM, DN]),
    def("fcmp/gt", 0xf11f, 0xf005, &[DM, DN]),
    def("fdiv", 0xf11f, 0xf003, &[DM, DN]),
    def("fmul", 0xf11f, 0xf002, &[DM, DN]),
    def("float", 0xf1ff, 0xf02d, &[spec(Special::Fpul), DN]),
    def("fneg", 0xf1ff, 0xf04d, &[DN]),
    def("fsqrt", 0xf1ff, 0xf06d, &[DN]),
    def("fsub", 0xf11f, 0xf001, &[DM, DN]),
    def("ftrc", 0xf1ff, 0xf03d, &[DN, spec(Special::Fpul)]),
    def("fcnvds", 0xf1ff, 0xf0bd, &[DN, spec(Special::Fpul)]),
    def("fcnvsd", 0xf1ff, 0xf0ad, &[spec(Special::Fpul), DN]),
    def("fipr", 0xf0ff, 0xf0ed, &[Op::Fv(PM), Op::Fv(PN)]),
    def("ftrv", 0xf3ff, 0xf1fd, &[spec(Special::Xmtrx), Op::Fv(PN)]),
];

const EXTRA_DEFS: &[Def] = &[
    def("stc", 0xf0ff, 0x004a, &[spec(Special::Tbr), GN]),
    def("ldc", 0xf0ff, 0x404a, &[GN, spec(Special::Tbr)]),
];

fn encode_words(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u16>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }

    for def in DEFS.iter().chain(EXTRA_DEFS) {
        if !mnemonic.eq_ignore_ascii_case(def.mnemonic) || def.operands.len() != operands.len() {
            continue;
        }
        if let Ok(word) = encode_def(module, *def, operands) {
            return Ok(vec![word]);
        }
    }

    Err(Error::Unsupported("superh instruction encoding"))
}

fn encode_def(module: &AsmModule, def: Def, operands: &[Operand]) -> Result<u16> {
    let mut word = def.value;
    for (spec, operand) in def.operands.iter().zip(operands) {
        encode_operand(module, *spec, operand, &mut word)?;
    }
    if word & def.mask == def.value {
        Ok(word)
    } else {
        Err(Error::Malformed("superh instruction definition"))
    }
}

fn encode_operand(module: &AsmModule, spec: Op, operand: &Operand, word: &mut u16) -> Result<()> {
    match spec {
        Op::Gpr(field) => set_field(word, field, register_index(module, operand, RegKind::Gpr)?),
        Op::Gpr0 => {
            let reg = register_index(module, operand, RegKind::Gpr)?;
            if reg == 0 {
                Ok(())
            } else {
                Err(Error::ValueOutOfRange("superh r0 operand"))
            }
        }
        Op::Fpr(field) => set_field(word, field, register_index(module, operand, RegKind::Fpr)?),
        Op::Fpr0 => {
            let reg = register_index(module, operand, RegKind::Fpr)?;
            if reg == 0 {
                Ok(())
            } else {
                Err(Error::ValueOutOfRange("superh fr0 operand"))
            }
        }
        Op::Dr(field) => set_field(word, field, register_index(module, operand, RegKind::Dr)?),
        Op::Xd(field) => {
            let reg = register_index(module, operand, RegKind::Xd)?;
            set_field(word, field, reg | 1)
        }
        Op::Fv(field) => set_pair_field(word, field, fv_index(module, operand)?),
        Op::Bank => set_bank_field(word, bank_index(module, operand)?),
        Op::Special(special) => expect_special(module, operand, special),
        Op::Imm8 { signed } => {
            let value = operand_value(operand, "superh 8-bit immediate")?;
            let byte = if signed {
                signed_scaled(value, 8, 1, "superh 8-bit immediate")?
            } else {
                unsigned_scaled(value, 8, 1, "superh 8-bit immediate")?
            };
            *word |= byte;
            Ok(())
        }
        Op::Branch8 => {
            let value = operand_value(operand, "superh 8-bit branch")?;
            *word |= signed_scaled(value, 8, 2, "superh 8-bit branch")?;
            Ok(())
        }
        Op::Branch12 => {
            let value = operand_value(operand, "superh 12-bit branch")?;
            *word |= signed_scaled(value, 12, 2, "superh 12-bit branch")?;
            Ok(())
        }
        Op::Mem(mem) => encode_memory(module, mem, operand, word),
    }
}

fn decode_word(module: &mut AsmModule, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    for def in DEFS.iter().chain(EXTRA_DEFS) {
        if word & def.mask == def.value {
            return decode_def(module, *def, word, raw);
        }
    }
    decoded_raw(module, word, raw)
}

fn decode_def(module: &mut AsmModule, def: Def, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    let mnemonic = module.intern(def.mnemonic)?;
    let mut instruction = Instruction::new(u32::from(word), mnemonic);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    for spec in def.operands {
        instruction
            .operands
            .push(decode_operand(module, *spec, word)?);
    }
    Ok(instruction)
}

fn decode_operand(module: &mut AsmModule, spec: Op, word: u16) -> Result<Operand> {
    match spec {
        Op::Gpr(field) => decoded_register(module, RegKind::Gpr, field_value(word, field)),
        Op::Gpr0 => decoded_register(module, RegKind::Gpr, 0),
        Op::Fpr(field) => decoded_register(module, RegKind::Fpr, field_value(word, field)),
        Op::Fpr0 => decoded_register(module, RegKind::Fpr, 0),
        Op::Dr(field) => decoded_register(module, RegKind::Dr, field_value(word, field)),
        Op::Xd(field) => decoded_register(module, RegKind::Xd, field_value(word, field) & 0x0e),
        Op::Fv(field) => decoded_fv(module, pair_field_value(word, field) * 4),
        Op::Bank => decoded_bank(module, u8::try_from((word >> 4) & 0x7).unwrap_or(0)),
        Op::Special(special) => decoded_special(module, special),
        Op::Imm8 { signed } => {
            let value = word & 0x00ff;
            let value = if signed {
                sign_extend(u32::from(value), 8)
            } else {
                i128::from(value)
            };
            Ok(Operand::Immediate(Expr::Integer(value)))
        }
        Op::Branch8 => {
            let value = sign_extend(u32::from(word & 0x00ff), 8) * 2;
            Ok(Operand::Immediate(Expr::Integer(value)))
        }
        Op::Branch12 => {
            let value = sign_extend(u32::from(word & 0x0fff), 12) * 2;
            Ok(Operand::Immediate(Expr::Integer(value)))
        }
        Op::Mem(mem) => decode_memory(module, mem, word),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegKind {
    Gpr,
    Fpr,
    Dr,
    Xd,
}

impl RegKind {
    const fn class(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::Fpr => "fpr",
            Self::Dr => "dr",
            Self::Xd => "xd",
        }
    }

    const fn names(self) -> &'static [(&'static str, u8)] {
        match self {
            Self::Gpr => &[
                ("r0", 0),
                ("r1", 1),
                ("r2", 2),
                ("r3", 3),
                ("r4", 4),
                ("r5", 5),
                ("r6", 6),
                ("r7", 7),
                ("r8", 8),
                ("r9", 9),
                ("r10", 10),
                ("r11", 11),
                ("r12", 12),
                ("r13", 13),
                ("r14", 14),
                ("r15", 15),
            ],
            Self::Fpr => &[
                ("fr0", 0),
                ("fr1", 1),
                ("fr2", 2),
                ("fr3", 3),
                ("fr4", 4),
                ("fr5", 5),
                ("fr6", 6),
                ("fr7", 7),
                ("fr8", 8),
                ("fr9", 9),
                ("fr10", 10),
                ("fr11", 11),
                ("fr12", 12),
                ("fr13", 13),
                ("fr14", 14),
                ("fr15", 15),
            ],
            Self::Dr => &[
                ("dr0", 0),
                ("dr2", 2),
                ("dr4", 4),
                ("dr6", 6),
                ("dr8", 8),
                ("dr10", 10),
                ("dr12", 12),
                ("dr14", 14),
            ],
            Self::Xd => &[
                ("xd0", 0),
                ("xd2", 2),
                ("xd4", 4),
                ("xd6", 6),
                ("xd8", 8),
                ("xd10", 10),
                ("xd12", 12),
                ("xd14", 14),
            ],
        }
    }
}

fn register_index(module: &AsmModule, operand: &Operand, kind: RegKind) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("superh register operand"));
    };
    check_register_class(module, register, kind.class())?;
    if let Some(index) = register.index {
        let index =
            u8::try_from(index).map_err(|_| Error::ValueOutOfRange("superh register index"))?;
        validate_register_index(index, kind)?;
        return Ok(index);
    }
    let name = module.resolve(register.name)?;
    if kind == RegKind::Gpr {
        if name.eq_ignore_ascii_case("sp") {
            return Ok(15);
        }
        if name.eq_ignore_ascii_case("fp") {
            return Ok(14);
        }
    }
    for (candidate, index) in kind.names() {
        if name.eq_ignore_ascii_case(candidate) {
            return Ok(*index);
        }
    }
    Err(Error::Unsupported("superh register name"))
}

fn validate_register_index(index: u8, kind: RegKind) -> Result<()> {
    match kind {
        RegKind::Gpr | RegKind::Fpr if index < 16 => Ok(()),
        RegKind::Dr | RegKind::Xd if index < 16 && index.is_multiple_of(2) => Ok(()),
        _ => Err(Error::ValueOutOfRange("superh register index")),
    }
}

fn check_register_class(module: &AsmModule, register: &Register, expected: &str) -> Result<()> {
    if let Some(class) = register.class {
        let class = module.resolve(class)?;
        if !class.eq_ignore_ascii_case(expected) {
            return Err(Error::Unsupported("superh register class"));
        }
    }
    Ok(())
}

fn expect_special(module: &AsmModule, operand: &Operand, special: Special) -> Result<()> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("superh special register"));
    };
    check_register_class(module, register, special.class())?;
    let name = module.resolve(register.name)?;
    if name.eq_ignore_ascii_case(special.name()) {
        return Ok(());
    }
    Err(Error::Unsupported("superh special register"))
}

fn bank_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("superh bank register"));
    };
    check_register_class(module, register, "bank")?;
    if let Some(index) = register.index {
        let index =
            u8::try_from(index).map_err(|_| Error::ValueOutOfRange("superh bank register"))?;
        if index < 8 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("superh bank register"));
    }
    let name = module.resolve(register.name)?;
    for (candidate, index) in BANK_NAMES {
        if name.eq_ignore_ascii_case(candidate) {
            return Ok(*index);
        }
    }
    Err(Error::Unsupported("superh bank register"))
}

fn fv_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("superh fv register"));
    };
    check_register_class(module, register, "fv")?;
    if let Some(index) = register.index {
        let index =
            u8::try_from(index).map_err(|_| Error::ValueOutOfRange("superh fv register"))?;
        if matches!(index, 0 | 4 | 8 | 12) {
            return Ok(index / 4);
        }
        return Err(Error::ValueOutOfRange("superh fv register"));
    }
    let name = module.resolve(register.name)?;
    for (candidate, index) in FV_NAMES {
        if name.eq_ignore_ascii_case(candidate) {
            return Ok(*index / 4);
        }
    }
    Err(Error::Unsupported("superh fv register"))
}

const BANK_NAMES: &[(&str, u8)] = &[
    ("r0_bank", 0),
    ("r1_bank", 1),
    ("r2_bank", 2),
    ("r3_bank", 3),
    ("r4_bank", 4),
    ("r5_bank", 5),
    ("r6_bank", 6),
    ("r7_bank", 7),
];

const FV_NAMES: &[(&str, u8)] = &[("fv0", 0), ("fv4", 4), ("fv8", 8), ("fv12", 12)];

fn set_field(word: &mut u16, field: Field, value: u8) -> Result<()> {
    if value >= 16 {
        return Err(Error::ValueOutOfRange("superh register field"));
    }
    let shift = match field {
        Field::N => 8,
        Field::M => 4,
    };
    *word |= u16::from(value) << shift;
    Ok(())
}

fn set_pair_field(word: &mut u16, field: PairField, value: u8) -> Result<()> {
    if value >= 4 {
        return Err(Error::ValueOutOfRange("superh register pair field"));
    }
    let shift = match field {
        PairField::N => 10,
        PairField::M => 8,
    };
    *word |= u16::from(value) << shift;
    Ok(())
}

fn set_bank_field(word: &mut u16, value: u8) -> Result<()> {
    if value >= 8 {
        return Err(Error::ValueOutOfRange("superh bank register"));
    }
    *word |= u16::from(value) << 4;
    Ok(())
}

fn field_value(word: u16, field: Field) -> u8 {
    let raw = match field {
        Field::N => (word >> 8) & 0x0f,
        Field::M => (word >> 4) & 0x0f,
    };
    u8::try_from(raw).unwrap_or(0)
}

fn pair_field_value(word: u16, field: PairField) -> u8 {
    let raw = match field {
        PairField::N => (word >> 10) & 0x03,
        PairField::M => (word >> 8) & 0x03,
    };
    u8::try_from(raw).unwrap_or(0)
}

fn encode_memory(module: &AsmModule, mem: Mem, operand: &Operand, word: &mut u16) -> Result<()> {
    match mem {
        Mem::Base(field) => set_field(word, field, memory_base(module, operand)?),
        Mem::PreDec(field) => set_field(word, field, target_register(module, operand, "predec")?),
        Mem::PostInc(field) => set_field(word, field, target_register(module, operand, "postinc")?),
        Mem::R0Indexed(field) => set_field(word, field, r0_indexed_base(module, operand)?),
        Mem::R0Gbr => r0_gbr(module, operand),
        Mem::Disp { base, disp, scale } => {
            set_base_field(module, base, operand, word)?;
            let displacement = memory_displacement(operand)?;
            let encoded = unsigned_scaled(displacement, disp.bits(), scale, "superh displacement")?;
            *word |= match disp {
                DispField::Low4 | DispField::Low8 => encoded,
            };
            Ok(())
        }
    }
}

fn set_base_field(module: &AsmModule, base: Base, operand: &Operand, word: &mut u16) -> Result<()> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("superh memory operand"));
    };
    match base {
        Base::Gpr(field) => {
            let Some(register) = &memory.base else {
                return Err(Error::Unsupported("superh memory base"));
            };
            check_register_class(module, register, "gpr")?;
            let reg = register_index(module, &Operand::Register(*register), RegKind::Gpr)?;
            set_field(word, field, reg)
        }
        Base::Special(special) => {
            let Some(register) = &memory.base else {
                return Err(Error::Unsupported("superh memory base"));
            };
            expect_special(module, &Operand::Register(*register), special)
        }
    }
}

fn memory_base(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("superh memory operand"));
    };
    if memory.index.is_some() || memory.displacement.is_some() {
        return Err(Error::Unsupported("superh memory operand"));
    }
    let Some(register) = &memory.base else {
        return Err(Error::Unsupported("superh memory base"));
    };
    register_index(module, &Operand::Register(*register), RegKind::Gpr)
}

fn r0_indexed_base(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("superh indexed memory operand"));
    };
    let Some(index) = &memory.index else {
        return Err(Error::Unsupported("superh indexed memory operand"));
    };
    let index = register_index(module, &Operand::Register(*index), RegKind::Gpr)?;
    if index != 0 {
        return Err(Error::Unsupported("superh indexed memory operand"));
    }
    if memory.displacement.is_some() {
        return Err(Error::Unsupported("superh indexed memory operand"));
    }
    let Some(base) = &memory.base else {
        return Err(Error::Unsupported("superh indexed memory operand"));
    };
    register_index(module, &Operand::Register(*base), RegKind::Gpr)
}

fn r0_gbr(module: &AsmModule, operand: &Operand) -> Result<()> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("superh indexed gbr memory operand"));
    };
    let Some(index) = &memory.index else {
        return Err(Error::Unsupported("superh indexed gbr memory operand"));
    };
    let index = register_index(module, &Operand::Register(*index), RegKind::Gpr)?;
    if index != 0 || memory.displacement.is_some() {
        return Err(Error::Unsupported("superh indexed gbr memory operand"));
    }
    let Some(base) = &memory.base else {
        return Err(Error::Unsupported("superh indexed gbr memory operand"));
    };
    expect_special(module, &Operand::Register(*base), Special::Gbr)
}

fn target_register(module: &AsmModule, operand: &Operand, expected: &str) -> Result<u8> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("superh target memory operand"));
    };
    let kind = module.resolve(*kind)?;
    if !kind.eq_ignore_ascii_case(expected) || fields.len() != 1 {
        return Err(Error::Unsupported("superh target memory operand"));
    }
    register_index(
        module,
        fields
            .first()
            .ok_or(Error::Malformed("superh target memory operand"))?,
        RegKind::Gpr,
    )
}

fn memory_displacement(operand: &Operand) -> Result<i128> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("superh memory operand"));
    };
    let Some(displacement) = &memory.displacement else {
        return Err(Error::Unsupported("superh displacement"));
    };
    expr_value(displacement, "superh displacement")
}

impl DispField {
    const fn bits(self) -> u8 {
        match self {
            Self::Low4 => 4,
            Self::Low8 => 8,
        }
    }
}

fn decode_memory(module: &mut AsmModule, mem: Mem, word: u16) -> Result<Operand> {
    match mem {
        Mem::Base(field) => {
            let base = register(module, RegKind::Gpr, field_value(word, field))?;
            Ok(Operand::Memory(memory(Some(base), None, None)))
        }
        Mem::PreDec(field) => target_memory(module, "predec", field_value(word, field)),
        Mem::PostInc(field) => target_memory(module, "postinc", field_value(word, field)),
        Mem::R0Indexed(field) => {
            let base = register(module, RegKind::Gpr, field_value(word, field))?;
            let index = register(module, RegKind::Gpr, 0)?;
            Ok(Operand::Memory(memory(Some(base), Some(index), None)))
        }
        Mem::R0Gbr => {
            let base = special_register(module, Special::Gbr)?;
            let index = register(module, RegKind::Gpr, 0)?;
            Ok(Operand::Memory(memory(Some(base), Some(index), None)))
        }
        Mem::Disp { base, disp, scale } => {
            let base = match base {
                Base::Gpr(field) => register(module, RegKind::Gpr, field_value(word, field))?,
                Base::Special(special) => special_register(module, special)?,
            };
            let displacement = i128::from(disp_value(word, disp)) * scale;
            Ok(Operand::Memory(memory(
                Some(base),
                None,
                Some(displacement),
            )))
        }
    }
}

fn disp_value(word: u16, field: DispField) -> u16 {
    match field {
        DispField::Low4 => word & 0x000f,
        DispField::Low8 => word & 0x00ff,
    }
}

fn memory(
    base: Option<Register>,
    index: Option<Register>,
    displacement: Option<i128>,
) -> MemoryOperand {
    let mut memory = MemoryOperand::new();
    memory.base = base;
    memory.index = index;
    memory.displacement = displacement.map(Expr::Integer);
    memory
}

fn target_memory(module: &mut AsmModule, kind: &str, register_index: u8) -> Result<Operand> {
    let kind = module.intern(kind)?;
    let register = register(module, RegKind::Gpr, register_index)?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![Operand::Register(register)],
    })
}

fn decoded_register(module: &mut AsmModule, kind: RegKind, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register(module, kind, index)?))
}

fn decoded_special(module: &mut AsmModule, special: Special) -> Result<Operand> {
    Ok(Operand::Register(special_register(module, special)?))
}

fn decoded_bank(module: &mut AsmModule, index: u8) -> Result<Operand> {
    let name = name_for_index(BANK_NAMES, index)?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("bank")?),
        index: Some(u16::from(index)),
    }))
}

fn decoded_fv(module: &mut AsmModule, index: u8) -> Result<Operand> {
    let name = name_for_index(FV_NAMES, index)?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("fv")?),
        index: Some(u16::from(index)),
    }))
}

fn register(module: &mut AsmModule, kind: RegKind, index: u8) -> Result<Register> {
    validate_register_index(index, kind)?;
    let name = name_for_index(kind.names(), index)?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(kind.class())?),
        index: Some(u16::from(index)),
    })
}

fn special_register(module: &mut AsmModule, special: Special) -> Result<Register> {
    Ok(Register {
        name: module.intern(special.name())?,
        class: Some(module.intern(special.class())?),
        index: None,
    })
}

fn name_for_index(names: &[(&'static str, u8)], index: u8) -> Result<&'static str> {
    names
        .iter()
        .find(|(_, candidate)| *candidate == index)
        .map(|(name, _)| *name)
        .ok_or(Error::ValueOutOfRange("superh register index"))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn signed_scaled(value: i128, bits: u8, scale: i128, what: &'static str) -> Result<u16> {
    if scale == 0 || value % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = value / scale;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u16::try_from(scaled & mask).map_err(|_| Error::ValueOutOfRange(what))
}

fn unsigned_scaled(value: i128, bits: u8, scale: i128, what: &'static str) -> Result<u16> {
    if value < 0 || scale == 0 || value % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = value / scale;
    let max = (1_i128 << bits) - 1;
    if scaled > max {
        return Err(Error::ValueOutOfRange(what));
    }
    u16::try_from(scaled).map_err(|_| Error::ValueOutOfRange(what))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 32 - u32::from(bits);
    i128::from((value << shift).cast_signed() >> shift)
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u16>> {
    if operands.is_empty() {
        return Err(Error::Malformed("superh raw instruction"));
    }
    let mut words = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "superh raw instruction")?;
        let word = unsigned_scaled(value, 16, 1, "superh raw instruction")?;
        words.push(word);
    }
    Ok(words)
}

fn decoded_raw(module: &mut AsmModule, word: u16, raw: [u8; 2]) -> Result<Instruction> {
    let mnemonic = module.intern("insn")?;
    let mut instruction = Instruction::new(u32::from(word), mnemonic);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches!(mnemonic, "insn" | ".word" | ".short" | ".inst")
}

fn read_word(module: &AsmModule, bytes: &[u8]) -> Option<(u16, [u8; 2])> {
    let first = *bytes.first()?;
    let second = *bytes.get(1)?;
    let raw = [first, second];
    let word = match endian(module) {
        Endianness::Little => u16::from_le_bytes(raw),
        Endianness::Big => u16::from_be_bytes(raw),
    };
    Some((word, raw))
}

fn words_to_bytes(module: &AsmModule, words: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 2);
    for word in words {
        let raw = match endian(module) {
            Endianness::Little => word.to_le_bytes(),
            Endianness::Big => word.to_be_bytes(),
        };
        bytes.extend_from_slice(&raw);
    }
    bytes
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

#[cfg(test)]
mod tests {
    use super::{Backend, DEFS, Def, Op, RegKind, Special};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    #[cfg(coverage)]
    fn must<T, E>(result: Result<T, E>) -> T {
        result.ok().unwrap()
    }

    #[cfg(not(coverage))]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => std::process::abort(),
        }
    }

    #[cfg(coverage)]
    fn some<T>(option: Option<T>) -> T {
        option.unwrap()
    }

    #[cfg(not(coverage))]
    fn some<T>(option: Option<T>) -> T {
        match option {
            Some(value) => value,
            None => std::process::abort(),
        }
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::superh())
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Operand {
        Operand::Register(register_value(module, name, class, index))
    }

    fn register_value(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Register {
        Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern(class))),
            index: Some(index),
        }
    }

    fn special(module: &mut AsmModule, special: Special) -> Operand {
        Operand::Register(special_value(module, special))
    }

    fn special_value(module: &mut AsmModule, special: Special) -> Register {
        Register {
            name: must(module.intern(special.name())),
            class: Some(must(module.intern(special.class()))),
            index: None,
        }
    }

    fn mem_base(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_value(module, name, "gpr", index));
        Operand::Memory(memory)
    }

    fn mem_disp(base: Register, displacement: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(base);
        memory.displacement = Some(Expr::Integer(displacement));
        Operand::Memory(memory)
    }

    fn mem_index(module: &mut AsmModule, base: &str, index: u16) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_value(module, base, "gpr", index));
        memory.index = Some(register_value(module, "r0", "gpr", 0));
        Operand::Memory(memory)
    }

    fn mem_r0_gbr(module: &mut AsmModule) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: must(module.intern("gbr")),
            class: Some(must(module.intern("control"))),
            index: None,
        });
        memory.index = Some(register_value(module, "r0", "gpr", 0));
        Operand::Memory(memory)
    }

    fn target_reg(module: &mut AsmModule, kind: &str, name: &str, index: u16) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: vec![reg(module, name, "gpr", index)],
        }
    }

    fn sample_operand(module: &mut AsmModule, spec: Op) -> Operand {
        match spec {
            Op::Gpr(super::Field::N) => reg(module, "r2", "gpr", 2),
            Op::Gpr(super::Field::M) => reg(module, "r3", "gpr", 3),
            Op::Gpr0 => reg(module, "r0", "gpr", 0),
            Op::Fpr(super::Field::N) => reg(module, "fr2", "fpr", 2),
            Op::Fpr(super::Field::M) => reg(module, "fr4", "fpr", 4),
            Op::Fpr0 => reg(module, "fr0", "fpr", 0),
            Op::Dr(super::Field::N) => reg(module, "dr2", "dr", 2),
            Op::Dr(super::Field::M) => reg(module, "dr4", "dr", 4),
            Op::Xd(super::Field::N) => reg(module, "xd2", "xd", 2),
            Op::Xd(super::Field::M) => reg(module, "xd4", "xd", 4),
            Op::Fv(super::PairField::N) => reg(module, "fv4", "fv", 4),
            Op::Fv(super::PairField::M) => reg(module, "fv8", "fv", 8),
            Op::Bank => reg(module, "r3_bank", "bank", 3),
            Op::Special(special_reg) => special(module, special_reg),
            Op::Imm8 { signed } => imm(if signed { -4 } else { 0x34 }),
            Op::Branch8 => imm(-6),
            Op::Branch12 => imm(14),
            Op::Mem(super::Mem::Base(super::Field::N)) => mem_base(module, "r2", 2),
            Op::Mem(super::Mem::Base(super::Field::M)) => mem_base(module, "r3", 3),
            Op::Mem(super::Mem::PreDec(super::Field::N)) => target_reg(module, "predec", "r2", 2),
            Op::Mem(super::Mem::PreDec(super::Field::M)) => target_reg(module, "predec", "r3", 3),
            Op::Mem(super::Mem::PostInc(super::Field::N)) => target_reg(module, "postinc", "r2", 2),
            Op::Mem(super::Mem::PostInc(super::Field::M)) => target_reg(module, "postinc", "r3", 3),
            Op::Mem(super::Mem::R0Indexed(super::Field::N)) => mem_index(module, "r2", 2),
            Op::Mem(super::Mem::R0Indexed(super::Field::M)) => mem_index(module, "r3", 3),
            Op::Mem(super::Mem::R0Gbr) => mem_r0_gbr(module),
            Op::Mem(super::Mem::Disp { base, scale, .. }) => {
                let base = match base {
                    super::Base::Gpr(super::Field::N) => register_value(module, "r2", "gpr", 2),
                    super::Base::Gpr(super::Field::M) => register_value(module, "r3", "gpr", 3),
                    super::Base::Special(special) => special_value(module, special),
                };
                mem_disp(base, scale * 3)
            }
        }
    }

    fn sample_operands(module: &mut AsmModule, def: Def) -> Vec<Operand> {
        def.operands
            .iter()
            .copied()
            .map(|operand| sample_operand(module, operand))
            .collect()
    }

    fn boundary_operand(module: &mut AsmModule, spec: Op, high: bool) -> Operand {
        let gpr = if high { ("r15", 15) } else { ("r0", 0) };
        match spec {
            Op::Gpr(_) => reg(module, gpr.0, "gpr", gpr.1),
            Op::Gpr0 => reg(module, "r0", "gpr", 0),
            Op::Fpr(_) => {
                let (name, index) = if high { ("fr15", 15) } else { ("fr0", 0) };
                reg(module, name, "fpr", index)
            }
            Op::Fpr0 => reg(module, "fr0", "fpr", 0),
            Op::Dr(_) => {
                let (name, index) = if high { ("dr14", 14) } else { ("dr0", 0) };
                reg(module, name, "dr", index)
            }
            Op::Xd(_) => {
                let (name, index) = if high { ("xd14", 14) } else { ("xd0", 0) };
                reg(module, name, "xd", index)
            }
            Op::Fv(_) => {
                let (name, index) = if high { ("fv12", 12) } else { ("fv0", 0) };
                reg(module, name, "fv", index)
            }
            Op::Bank => {
                let (name, index) = if high { ("r7_bank", 7) } else { ("r0_bank", 0) };
                reg(module, name, "bank", index)
            }
            Op::Special(special_reg) => special(module, special_reg),
            Op::Imm8 { signed: true } => imm(if high { 127 } else { -128 }),
            Op::Imm8 { signed: false } => imm(if high { 255 } else { 0 }),
            Op::Branch8 => imm(if high { 254 } else { -256 }),
            Op::Branch12 => imm(if high { 4094 } else { -4096 }),
            Op::Mem(super::Mem::Base(_)) => mem_base(module, gpr.0, gpr.1),
            Op::Mem(super::Mem::PreDec(_)) => target_reg(module, "predec", gpr.0, gpr.1),
            Op::Mem(super::Mem::PostInc(_)) => target_reg(module, "postinc", gpr.0, gpr.1),
            Op::Mem(super::Mem::R0Indexed(_)) => mem_index(module, gpr.0, gpr.1),
            Op::Mem(super::Mem::R0Gbr) => mem_r0_gbr(module),
            Op::Mem(super::Mem::Disp { base, disp, scale }) => {
                let base = match base {
                    super::Base::Gpr(_) => register_value(module, gpr.0, "gpr", gpr.1),
                    super::Base::Special(special) => special_value(module, special),
                };
                let maximum = match disp {
                    super::DispField::Low4 => 15,
                    super::DispField::Low8 => 255,
                };
                mem_disp(base, if high { scale * maximum } else { 0 })
            }
        }
    }

    #[test]
    fn metadata_reports_raw_lossless_superh_backend() {
        let backend = Backend;
        let helper_backend = super::backend();
        assert_eq!(backend.family(), IsaFamily::SuperH);
        assert_eq!(helper_backend.family(), IsaFamily::SuperH);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::SuperH);
        assert_eq!(
            backend.metadata().instruction_forms,
            super::INSTRUCTION_FORMS
        );
    }

    #[test]
    fn official_sh4_assignment_manifest_matches_definitions_exactly() {
        use alloc::collections::BTreeSet;

        let actual: BTreeSet<_> = DEFS
            .iter()
            .map(|def| (def.mnemonic, def.mask, def.value))
            .collect();
        assert_eq!(DEFS.len(), super::SH4_ASSIGNMENTS);
        assert_eq!(actual.len(), super::SH4_ASSIGNMENTS);

        let mut expected = BTreeSet::new();
        for line in include_str!("../tests/sh4-assignments.tsv").lines() {
            if line.starts_with('#') {
                continue;
            }
            let (mnemonic, pattern) = line.split_once('\t').unwrap();
            assert_eq!(pattern.len(), 16, "{line}");
            let mut mask = 0_u16;
            let mut value = 0_u16;
            for character in pattern.bytes() {
                mask <<= 1;
                value <<= 1;
                match character {
                    b'0' => mask |= 1,
                    b'1' => {
                        mask |= 1;
                        value |= 1;
                    }
                    _ => assert!(matches!(character, b'n' | b'm' | b'i' | b'd' | b'r' | b's')),
                }
            }
            assert!(expected.insert((mnemonic, mask, value)), "{line}");
        }
        assert_eq!(expected.len(), super::SH4_ASSIGNMENTS);
        assert_eq!(actual, expected);
    }

    #[test]
    fn seed_forms_encode_and_decode() {
        let backend = Backend;
        let mut module = module();
        for (mnemonic, bytes) in [
            ("nop", &[0x09, 0x00][..]),
            ("rts", &[0x0b, 0x00][..]),
            ("mov", &[0x03, 0x62][..]),
        ] {
            let symbol = must(module.intern(mnemonic));
            let operands = if mnemonic == "mov" {
                vec![
                    reg(&mut module, "r0", "gpr", 0),
                    reg(&mut module, "r2", "gpr", 2),
                ]
            } else {
                Vec::new()
            };
            let mut instruction = Instruction::new(0, symbol);
            instruction.operands = operands;
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, bytes);
            let (decoded, len) = some(must(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, 2);
            assert_eq!(must(module.resolve(decoded.mnemonic)), mnemonic);
        }
    }

    #[test]
    fn every_definition_encodes_and_decodes() {
        let backend = Backend;
        for def in DEFS {
            let mut module = module();
            let operands = sample_operands(&mut module, *def);
            let mnemonic = must(module.intern(def.mnemonic));
            let mut instruction = Instruction::new(0, mnemonic);
            instruction.operands = operands;
            let encoded = backend.encode_instruction(&module, &instruction);
            assert!(
                encoded.is_ok(),
                "{} mask={:04x} value={:04x}",
                def.mnemonic,
                def.mask,
                def.value
            );
            let encoded = must(encoded);
            assert_eq!(encoded.len(), 2);
            let encoded_word = must(<[u8; 2]>::try_from(encoded.as_slice()));
            let word = u16::from_le_bytes(encoded_word);
            assert_eq!(word & def.mask, def.value, "{}", def.mnemonic);

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(len, 2);
            assert_ne!(must(module.resolve(decoded.mnemonic)), "");
        }
    }

    #[test]
    fn every_definition_encodes_field_boundaries() {
        let backend = Backend;
        for def in DEFS {
            for high in [false, true] {
                let mut module = module();
                let operands = def
                    .operands
                    .iter()
                    .copied()
                    .map(|operand| boundary_operand(&mut module, operand, high))
                    .collect();
                let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
                instruction.operands = operands;
                let encoded = must(backend.encode_instruction(&module, &instruction));
                let word = u16::from_le_bytes(must(<[u8; 2]>::try_from(encoded.as_slice())));
                assert_eq!(word & def.mask, def.value, "{} high={high}", def.mnemonic);
                let (mut decoded, len) =
                    some(must(backend.decode_instruction(&mut module, &encoded)));
                assert_eq!(len, 2);
                decoded.encoding = None;
                assert_eq!(
                    must(backend.encode_instruction(&module, &decoded)),
                    encoded,
                    "{} high={high}",
                    def.mnemonic
                );
            }
        }
    }

    #[test]
    fn exhaustive_word_decode_is_lossless() {
        let backend = Backend;
        for big_endian in [false, true] {
            let mut module = if big_endian {
                AsmModule::from_target_spec(TargetSpec::superheb())
            } else {
                module()
            };
            for word in 0_u32..=u32::from(u16::MAX) {
                let word16 = u16::try_from(word).unwrap_or(0);
                let raw = if big_endian {
                    word16.to_be_bytes()
                } else {
                    word16.to_le_bytes()
                };
                let decoded = backend.decode_instruction(&mut module, &raw);
                assert!(decoded.is_ok());
                let (mut instruction, len) = some(must(decoded));
                assert_eq!(len, 2);
                assert_eq!(
                    some(instruction.encoding.as_ref()).bytes,
                    raw,
                    "word {word:04x} big={big_endian}"
                );
                instruction.encoding = None;
                assert_eq!(
                    must(backend.encode_instruction(&module, &instruction)),
                    raw,
                    "word {word:04x} big={big_endian}"
                );
            }
        }
    }

    #[test]
    fn raw_words_and_endianness_round_trip() {
        let backend = Backend;
        let mut little = module();
        let insn = must(little.intern("insn"));
        let mut instruction = Instruction::new(0, insn);
        instruction.operands = vec![imm(0x1234), imm(0xabcd)];
        assert_eq!(
            must(backend.encode_instruction(&little, &instruction)),
            [0x34, 0x12, 0xcd, 0xab]
        );

        let mut big = AsmModule::from_target_spec(TargetSpec::superheb());
        let insn = must(big.intern(".word"));
        let mut instruction = Instruction::new(0, insn);
        instruction.operands = vec![imm(0x1234)];
        assert_eq!(
            must(backend.encode_instruction(&big, &instruction)),
            [0x12, 0x34]
        );
        let (decoded, len) = some(must(backend.decode_instruction(&mut big, &[0x12, 0x34])));
        assert_eq!(len, 2);
        assert_eq!(decoded.opcode, 0x1234);
    }

    #[test]
    fn preserved_encoding_is_honoured() {
        let backend = Backend;
        let mut module = module();
        let nop = must(module.intern("nop"));
        let mut instruction = Instruction::new(0, nop);
        instruction.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0xff, 0xff],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [0xff, 0xff]
        );
    }

    #[test]
    fn decode_waits_for_a_complete_word() {
        let backend = Backend;
        let mut module = module();
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x09])).is_none());
    }

    #[test]
    fn invalid_operands_are_rejected() {
        let backend = Backend;
        let mut module = module();
        let mov = must(module.intern("mov"));
        let mut instruction = Instruction::new(0, mov);
        instruction.operands = vec![
            reg(&mut module, "fr1", "fpr", 1),
            reg(&mut module, "r2", "gpr", 2),
        ];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let bra = must(module.intern("bra"));
        let mut instruction = Instruction::new(0, bra);
        instruction.operands = vec![imm(3)];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let raw = must(module.intern(".short"));
        let mut instruction = Instruction::new(0, raw);
        instruction.operands = vec![imm(-1)];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let unknown = must(module.intern("unknown"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, unknown))
                .is_err()
        );
    }

    #[test]
    fn register_helpers_reject_bad_shapes() {
        let mut module = module();
        let bad_class = reg(&mut module, "r1", "fpr", 1);
        assert!(super::register_index(&module, &bad_class, RegKind::Gpr).is_err());
        let bad_index = reg(&mut module, "dr1", "dr", 1);
        assert!(super::register_index(&module, &bad_index, RegKind::Dr).is_err());
        let bad_bank = reg(&mut module, "r9_bank", "bank", 9);
        assert!(super::bank_index(&module, &bad_bank).is_err());
        let bad_fv = reg(&mut module, "fv1", "fv", 1);
        assert!(super::fv_index(&module, &bad_fv).is_err());
    }

    #[test]
    fn memory_helpers_reject_bad_shapes() {
        let mut module = module();
        let mut memory = MemoryOperand::new();
        memory.displacement = Some(Expr::Integer(1));
        assert!(super::memory_base(&module, &Operand::Memory(memory)).is_err());
        assert!(super::target_register(&module, &imm(0), "postinc").is_err());
        let base = mem_base(&mut module, "r1", 1);
        assert!(super::r0_indexed_base(&module, &base).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SuperH private helper coverage keeps edge cases in one fixture"
    )]
    fn private_helper_error_edges_are_covered() {
        let mut module = module();
        let mut word = 0_u16;

        let custom = super::def(
            core::hint::black_box("custom"),
            core::hint::black_box(0xffff),
            core::hint::black_box(0),
            core::hint::black_box(&[Op::Gpr(super::Field::N)]),
        );
        assert_eq!(custom.mnemonic, "custom");
        let custom_operands = vec![reg(&mut module, "r1", "gpr", 1)];
        assert!(super::encode_def(&module, custom, &custom_operands).is_err());
        assert_eq!(
            core::mem::discriminant(&super::spec(core::hint::black_box(Special::Sr))),
            core::mem::discriminant(&Op::Special(Special::Sr))
        );
        assert_eq!(
            core::mem::discriminant(&super::disp(
                core::hint::black_box(super::Base::Gpr(super::Field::N)),
                core::hint::black_box(super::DispField::Low4),
                core::hint::black_box(2)
            )),
            core::mem::discriminant(&Op::Mem(super::Mem::R0Gbr))
        );

        let named_xd = Operand::Register(Register {
            name: must(module.intern("xd12")),
            class: Some(must(module.intern("xd"))),
            index: None,
        });
        assert_eq!(
            must(super::register_index(&module, &named_xd, RegKind::Xd)),
            12
        );
        let named_bank = Operand::Register(Register {
            name: must(module.intern("r4_bank")),
            class: Some(must(module.intern("bank"))),
            index: None,
        });
        assert_eq!(must(super::bank_index(&module, &named_bank)), 4);
        let named_fv = Operand::Register(Register {
            name: must(module.intern("fv12")),
            class: Some(must(module.intern("fv"))),
            index: None,
        });
        assert_eq!(must(super::fv_index(&module, &named_fv)), 3);
        let unknown_gpr = Operand::Register(Register {
            name: must(module.intern("not_a_register")),
            class: Some(must(module.intern("gpr"))),
            index: None,
        });
        assert!(super::register_index(&module, &unknown_gpr, RegKind::Gpr).is_err());
        let r1_value = register_value(&mut module, "r1", "gpr", 1);
        assert!(super::check_register_class(&module, &r1_value, "gpr").is_ok());
        let unclassified = Register {
            name: must(module.intern("r1")),
            class: None,
            index: Some(1),
        };
        assert!(super::check_register_class(&module, &unclassified, "gpr").is_ok());
        assert!(super::bank_index(&module, &imm(0)).is_err());
        let unknown_bank = Operand::Register(Register {
            name: must(module.intern("not_a_bank")),
            class: Some(must(module.intern("bank"))),
            index: None,
        });
        assert!(super::bank_index(&module, &unknown_bank).is_err());
        assert!(super::fv_index(&module, &imm(0)).is_err());
        let unknown_fv = Operand::Register(Register {
            name: must(module.intern("not_an_fv")),
            class: Some(must(module.intern("fv"))),
            index: None,
        });
        assert!(super::fv_index(&module, &unknown_fv).is_err());

        assert!(super::expect_special(&module, &imm(0), Special::Sr).is_err());
        assert!(super::set_field(&mut word, super::Field::N, 16).is_err());
        assert!(super::set_pair_field(&mut word, super::PairField::N, 4).is_err());
        assert!(super::set_bank_field(&mut word, 8).is_err());
        let fr1 = reg(&mut module, "fr1", "fpr", 1);
        assert!(super::encode_operand(&module, Op::Fpr0, &fr1, &mut word).is_err());

        let mut empty_memory = MemoryOperand::new();
        assert!(
            super::set_base_field(
                &module,
                super::Base::Gpr(super::Field::N),
                &Operand::Memory(empty_memory.clone()),
                &mut word
            )
            .is_err()
        );
        assert!(
            super::set_base_field(
                &module,
                super::Base::Special(Special::Gbr),
                &Operand::Memory(empty_memory.clone()),
                &mut word
            )
            .is_err()
        );
        assert!(super::memory_base(&module, &Operand::Memory(empty_memory.clone())).is_err());

        empty_memory.base = Some(register_value(&mut module, "r2", "gpr", 2));
        empty_memory.index = Some(register_value(&mut module, "r1", "gpr", 1));
        assert!(super::r0_indexed_base(&module, &Operand::Memory(empty_memory.clone())).is_err());
        empty_memory.index = Some(register_value(&mut module, "r0", "gpr", 0));
        empty_memory.displacement = Some(Expr::Integer(1));
        assert!(super::r0_indexed_base(&module, &Operand::Memory(empty_memory.clone())).is_err());
        empty_memory.base = None;
        empty_memory.displacement = None;
        assert!(super::r0_indexed_base(&module, &Operand::Memory(empty_memory)).is_err());

        assert!(super::r0_gbr(&module, &imm(0)).is_err());
        assert!(super::r0_gbr(&module, &Operand::Memory(MemoryOperand::new())).is_err());
        let mut indexed_gbr = MemoryOperand::new();
        indexed_gbr.index = Some(register_value(&mut module, "r1", "gpr", 1));
        assert!(super::r0_gbr(&module, &Operand::Memory(indexed_gbr.clone())).is_err());
        indexed_gbr.index = Some(register_value(&mut module, "r0", "gpr", 0));
        assert!(super::r0_gbr(&module, &Operand::Memory(indexed_gbr)).is_err());

        let malformed_target = Operand::TargetSpecific {
            kind: must(module.intern("postinc")),
            fields: Vec::new(),
        };
        assert!(super::target_register(&module, &malformed_target, "postinc").is_err());
        assert!(super::memory_displacement(&imm(0)).is_err());
        assert!(super::expr_value(&Expr::Symbol(must(module.intern("sym"))), "expr").is_err());
        assert!(super::signed_scaled(128, 8, 1, "scaled").is_err());
        assert!(super::signed_scaled(70_000, 32, 1, "scaled").is_err());
        assert!(super::unsigned_scaled(16, 4, 1, "scaled").is_err());
        assert!(super::unsigned_scaled(70_000, 32, 1, "scaled").is_err());
        assert_eq!(super::sign_extend(0xff, 8), -1);
        assert!(super::encode_raw(&[]).is_err());

        assert!(super::decode_operand(&mut module, Op::Xd(super::Field::N), 0x0e00).is_ok());
        let _ = sample_operand(&mut module, Op::Mem(super::Mem::PreDec(super::Field::M)));
    }

    #[test]
    fn target_without_object_spec_defaults_little_endian() {
        let backend = Backend;
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::SuperH));
        let nop = must(module.intern("nop"));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, nop))),
            [0x09, 0x00]
        );
    }

    #[test]
    fn sp_fp_and_tbr_forms_encode_and_decode() {
        let backend = Backend;
        let mut module = module();
        let sp = Operand::Register(Register {
            name: must(module.intern("sp")),
            class: Some(must(module.intern("gpr"))),
            index: None,
        });
        let fp = Operand::Register(Register {
            name: must(module.intern("fp")),
            class: Some(must(module.intern("gpr"))),
            index: None,
        });
        let mut mov = Instruction::new(0, must(module.intern("mov")));
        mov.operands = vec![sp, fp];
        assert_eq!(
            must(backend.encode_instruction(&module, &mov)),
            [0xf3, 0x6e]
        );

        let tbr = special(&mut module, Special::Tbr);
        let r3 = reg(&mut module, "r3", "gpr", 3);
        let mut stc = Instruction::new(0, must(module.intern("stc")));
        stc.operands = vec![tbr.clone(), r3.clone()];
        let stc_bytes = must(backend.encode_instruction(&module, &stc));
        assert_eq!(stc_bytes, [0x4a, 0x03]);
        let (mut dec_stc, _) = some(must(backend.decode_instruction(&mut module, &stc_bytes)));
        dec_stc.encoding = None;
        assert_eq!(
            must(backend.encode_instruction(&module, &dec_stc)),
            stc_bytes
        );

        let mut ldc = Instruction::new(0, must(module.intern("ldc")));
        ldc.operands = vec![r3, tbr];
        let ldc_bytes = must(backend.encode_instruction(&module, &ldc));
        assert_eq!(ldc_bytes, [0x4a, 0x43]);

        let wide_gpr = reg(&mut module, "r0", "gpr", 256);
        assert!(super::register_index(&module, &wide_gpr, RegKind::Gpr).is_err());
        let wide_bank = reg(&mut module, "r0_bank", "bank", 256);
        assert!(super::bank_index(&module, &wide_bank).is_err());
        let wide_fv = reg(&mut module, "fv0", "fv", 256);
        assert!(super::fv_index(&module, &wide_fv).is_err());
    }

    #[test]
    fn rejects_operand_arity_register_range_memory_and_scale_errors() {
        let backend = Backend;
        let mut module = module();

        let mut wrong_arity = Instruction::new(0, must(module.intern("nop")));
        wrong_arity.operands = vec![imm(0)];
        assert!(backend.encode_instruction(&module, &wrong_arity).is_err());

        assert!(super::validate_register_index(16, RegKind::Gpr).is_err());
        assert!(super::validate_register_index(16, RegKind::Dr).is_err());

        let mut indexed_gbr = MemoryOperand::new();
        indexed_gbr.index = Some(register_value(&mut module, "r0", "gpr", 0));
        indexed_gbr.displacement = Some(Expr::Integer(1));
        assert!(super::r0_gbr(&module, &Operand::Memory(indexed_gbr)).is_err());

        let wrong_target = Operand::TargetSpecific {
            kind: must(module.intern("postinc")),
            fields: vec![reg(&mut module, "r0", "gpr", 0)],
        };
        assert!(super::target_register(&module, &wrong_target, "predec").is_err());

        assert!(super::signed_scaled(0, 8, 0, "scaled").is_err());
        assert!(super::unsigned_scaled(0, 4, 0, "scaled").is_err());
        assert!(super::unsigned_scaled(3, 4, 2, "scaled").is_err());
    }
}

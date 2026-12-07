#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind as StaticOperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", ".insn", ".word", ".long", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of instruction forms exposed by the MMIX backend.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Donald E. Knuth, MMIXware 1.0 and official MMIX opcode documentation",
        license: "Public-domain MMIXware source; opcode documentation neutral facts only",
        baseline: "MMIXware 2013-10-17 archive SHA-256 aa64c4b9dc3cf51f07b330791f8ce542b0ae8a1132e098fa95a19b31350050b4; official opcode page SHA-256 1efcf02f295230c543080330c85c949023640db7fd30e2353ab290a2f009dd8e; all 256 opcode bytes",
    },
    TableProvenance {
        source: "Stratum first-party MMIX backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "special_register",
    "rounding_mode",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "raw",
    "branch",
    "memory",
    "floating-point",
    "system",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xfd01_0203,
        mnemonic: "swym",
        operands: &[
            StaticOperandKind::Immediate,
            StaticOperandKind::Immediate,
            StaticOperandKind::Immediate,
        ],
        little: &[0x03, 0x02, 0x01, 0xfd],
        big: Some(&[0xfd, 0x01, 0x02, 0x03]),
    },
    StaticInstructionDef {
        opcode: 0xe301_1234,
        mnemonic: "setl",
        operands: &[StaticOperandKind::Register, StaticOperandKind::Immediate],
        little: &[0x34, 0x12, 0x01, 0xe3],
        big: Some(&[0xe3, 0x01, 0x12, 0x34]),
    },
    StaticInstructionDef {
        opcode: 0xfe08_0004,
        mnemonic: "get",
        operands: &[
            StaticOperandKind::Register,
            StaticOperandKind::TargetSpecific("special_register"),
        ],
        little: &[0x04, 0x00, 0x08, 0xfe],
        big: Some(&[0xfe, 0x08, 0x00, 0x04]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for MMIX.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mmix,
    aliases: &["mmix", "mmix-unknown-elf"],
    modes: &["mmix"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized MMIX assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mmix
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
        if RAW_MNEMONICS.contains(&mnemonic) {
            return encode_raw(&instruction.operands);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("mmix instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        let Some(raw_word) = bytes.get(..4) else {
            return Ok(None);
        };
        let word = u32::from_be_bytes(
            raw_word
                .try_into()
                .ok()
                .ok_or(Error::Malformed("mmix instruction word"))?,
        );
        if let Some(def) = decode_def(word) {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(def.match_bits, mnemonic);
            instruction.operands = decode_operands(module, def, word)?;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw_word.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
        }
        let mnemonic = module.intern("insn")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw_word.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 4)))
    }
}

/// Constructs a new MMIX [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperandKind {
    Regs,
    RegYz,
    RegsZOpt,
    RegsZ,
    Jmp,
    Pushgo,
    RoundRegsZ,
    Pop,
    RoundRegs,
    Sync,
    XRegsZ,
    Neg,
    RegAddr,
    Pushj,
    Get,
    Put,
    Set,
    Save,
    Unsave,
    XyzOpt,
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InsnType {
    Normal,
    Branch,
    CondBranch,
    MemByte,
    MemWyde,
    MemTetra,
    MemOcta,
    MemBlock,
    Jsr,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    match_bits: u32,
    lose_bits: u32,
    operands: OperandKind,
    insn_type: InsnType,
}

const fn def(
    mnemonic: &'static str,
    match_bits: u32,
    lose_bits: u32,
    operands: OperandKind,
    insn_type: InsnType,
) -> Def {
    Def {
        mnemonic,
        match_bits,
        lose_bits,
        operands,
        insn_type,
    }
}

const DEFS: &[Def] = &[
    def(
        "trap",
        0x0000_0000,
        0xff00_0000,
        OperandKind::XyzOpt,
        InsnType::Jsr,
    ),
    def(
        "fcmp",
        0x0100_0000,
        0xfe00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "flot",
        0x0800_0000,
        0xf600_0000,
        OperandKind::RoundRegsZ,
        InsnType::Normal,
    ),
    def(
        "fun",
        0x0200_0000,
        0xfd00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "feql",
        0x0300_0000,
        0xfc00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "flotu",
        0x0a00_0000,
        0xf400_0000,
        OperandKind::RoundRegsZ,
        InsnType::Normal,
    ),
    def(
        "fadd",
        0x0400_0000,
        0xfb00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "fix",
        0x0500_0000,
        0xfa00_0000,
        OperandKind::RoundRegs,
        InsnType::Normal,
    ),
    def(
        "sflot",
        0x0c00_0000,
        0xf200_0000,
        OperandKind::RoundRegsZ,
        InsnType::Normal,
    ),
    def(
        "fsub",
        0x0600_0000,
        0xf900_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "fixu",
        0x0700_0000,
        0xf800_0000,
        OperandKind::RoundRegs,
        InsnType::Normal,
    ),
    def(
        "sflotu",
        0x0e00_0000,
        0xf000_0000,
        OperandKind::RoundRegsZ,
        InsnType::Normal,
    ),
    def(
        "fmul",
        0x1000_0000,
        0xef00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "fcmpe",
        0x1100_0000,
        0xee00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "mul",
        0x1800_0000,
        0xe600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "fune",
        0x1200_0000,
        0xed00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "feqle",
        0x1300_0000,
        0xec00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "mulu",
        0x1a00_0000,
        0xe400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "fdiv",
        0x1400_0000,
        0xeb00_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "fsqrt",
        0x1500_0000,
        0xea00_0000,
        OperandKind::RoundRegs,
        InsnType::Normal,
    ),
    def(
        "div",
        0x1c00_0000,
        0xe200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "frem",
        0x1600_0000,
        0xe900_0000,
        OperandKind::Regs,
        InsnType::Normal,
    ),
    def(
        "fint",
        0x1700_0000,
        0xe800_0000,
        OperandKind::RoundRegs,
        InsnType::Normal,
    ),
    def(
        "divu",
        0x1e00_0000,
        0xe000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "add",
        0x2000_0000,
        0xde00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "2addu",
        0x2800_0000,
        0xd600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "addu",
        0x2200_0000,
        0xdc00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "lda",
        0x2200_0000,
        0xdc00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemBlock,
    ),
    def(
        "4addu",
        0x2a00_0000,
        0xd400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "sub",
        0x2400_0000,
        0xda00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "8addu",
        0x2c00_0000,
        0xd200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "subu",
        0x2600_0000,
        0xd800_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "16addu",
        0x2e00_0000,
        0xd000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "cmp",
        0x3000_0000,
        0xce00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "sl",
        0x3800_0000,
        0xc600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "cmpu",
        0x3200_0000,
        0xcc00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "slu",
        0x3a00_0000,
        0xc400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "neg",
        0x3400_0000,
        0xca00_0000,
        OperandKind::Neg,
        InsnType::Normal,
    ),
    def(
        "sr",
        0x3c00_0000,
        0xc200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "negu",
        0x3600_0000,
        0xc800_0000,
        OperandKind::Neg,
        InsnType::Normal,
    ),
    def(
        "sru",
        0x3e00_0000,
        0xc000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "bn",
        0x4000_0000,
        0xbe00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bnn",
        0x4800_0000,
        0xb600_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bz",
        0x4200_0000,
        0xbc00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bnz",
        0x4a00_0000,
        0xb400_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bp",
        0x4400_0000,
        0xba00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bnp",
        0x4c00_0000,
        0xb200_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bod",
        0x4600_0000,
        0xb800_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "bev",
        0x4e00_0000,
        0xb000_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbn",
        0x5000_0000,
        0xae00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbnn",
        0x5800_0000,
        0xa600_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbz",
        0x5200_0000,
        0xac00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbnz",
        0x5a00_0000,
        0xa400_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbp",
        0x5400_0000,
        0xaa00_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbnp",
        0x5c00_0000,
        0xa200_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbod",
        0x5600_0000,
        0xa800_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "pbev",
        0x5e00_0000,
        0xa000_0000,
        OperandKind::RegAddr,
        InsnType::CondBranch,
    ),
    def(
        "csn",
        0x6000_0000,
        0x9e00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csnn",
        0x6800_0000,
        0x9600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csz",
        0x6200_0000,
        0x9c00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csnz",
        0x6a00_0000,
        0x9400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csp",
        0x6400_0000,
        0x9a00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csnp",
        0x6c00_0000,
        0x9200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csod",
        0x6600_0000,
        0x9800_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "csev",
        0x6e00_0000,
        0x9000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsn",
        0x7000_0000,
        0x8e00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsnn",
        0x7800_0000,
        0x8600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsz",
        0x7200_0000,
        0x8c00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsnz",
        0x7a00_0000,
        0x8400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsp",
        0x7400_0000,
        0x8a00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsnp",
        0x7c00_0000,
        0x8200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsod",
        0x7600_0000,
        0x8800_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "zsev",
        0x7e00_0000,
        0x8000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "ldb",
        0x8000_0000,
        0x7e00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemByte,
    ),
    def(
        "ldt",
        0x8800_0000,
        0x7600_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "ldbu",
        0x8200_0000,
        0x7c00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemByte,
    ),
    def(
        "ldtu",
        0x8a00_0000,
        0x7400_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "ldw",
        0x8400_0000,
        0x7a00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemWyde,
    ),
    def(
        "ldo",
        0x8c00_0000,
        0x7200_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "ldwu",
        0x8600_0000,
        0x7800_0000,
        OperandKind::RegsZOpt,
        InsnType::MemWyde,
    ),
    def(
        "ldou",
        0x8e00_0000,
        0x7000_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "ldsf",
        0x9000_0000,
        0x6e00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "ldvts",
        0x9800_0000,
        0x6600_0000,
        OperandKind::RegsZOpt,
        InsnType::MemBlock,
    ),
    def(
        "ldht",
        0x9200_0000,
        0x6c00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "preld",
        0x9a00_0000,
        0x6400_0000,
        OperandKind::XRegsZ,
        InsnType::Normal,
    ),
    def(
        "cswap",
        0x9400_0000,
        0x6a00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "prego",
        0x9c00_0000,
        0x6200_0000,
        OperandKind::XRegsZ,
        InsnType::Normal,
    ),
    def(
        "ldunc",
        0x9600_0000,
        0x6800_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "go",
        0x9e00_0000,
        0x6000_0000,
        OperandKind::RegsZOpt,
        InsnType::Branch,
    ),
    def(
        "stb",
        0xa000_0000,
        0x5e00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemByte,
    ),
    def(
        "stt",
        0xa800_0000,
        0x5600_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "stbu",
        0xa200_0000,
        0x5c00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemByte,
    ),
    def(
        "sttu",
        0xaa00_0000,
        0x5400_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "stw",
        0xa400_0000,
        0x5a00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemWyde,
    ),
    def(
        "sto",
        0xac00_0000,
        0x5200_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "stwu",
        0xa600_0000,
        0x5800_0000,
        OperandKind::RegsZOpt,
        InsnType::MemWyde,
    ),
    def(
        "stou",
        0xae00_0000,
        0x5000_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "stsf",
        0xb000_0000,
        0x4e00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "syncd",
        0xb800_0000,
        0x4600_0000,
        OperandKind::XRegsZ,
        InsnType::MemBlock,
    ),
    def(
        "stht",
        0xb200_0000,
        0x4c00_0000,
        OperandKind::RegsZOpt,
        InsnType::MemTetra,
    ),
    def(
        "prest",
        0xba00_0000,
        0x4400_0000,
        OperandKind::XRegsZ,
        InsnType::MemBlock,
    ),
    def(
        "stco",
        0xb400_0000,
        0x4a00_0000,
        OperandKind::XRegsZ,
        InsnType::MemOcta,
    ),
    def(
        "syncid",
        0xbc00_0000,
        0x4200_0000,
        OperandKind::XRegsZ,
        InsnType::MemBlock,
    ),
    def(
        "stunc",
        0xb600_0000,
        0x4800_0000,
        OperandKind::RegsZOpt,
        InsnType::MemOcta,
    ),
    def(
        "pushgo",
        0xbe00_0000,
        0x4000_0000,
        OperandKind::Pushgo,
        InsnType::Jsr,
    ),
    def(
        "set",
        0xc100_0000,
        0x3e00_00ff,
        OperandKind::Set,
        InsnType::Normal,
    ),
    def(
        "or",
        0xc000_0000,
        0x3e00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "and",
        0xc800_0000,
        0x3600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "orn",
        0xc200_0000,
        0x3c00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "andn",
        0xca00_0000,
        0x3400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "nor",
        0xc400_0000,
        0x3a00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "nand",
        0xcc00_0000,
        0x3200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "xor",
        0xc600_0000,
        0x3800_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "nxor",
        0xce00_0000,
        0x3000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "bdif",
        0xd000_0000,
        0x2e00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "mux",
        0xd800_0000,
        0x2600_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "wdif",
        0xd200_0000,
        0x2c00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "sadd",
        0xda00_0000,
        0x2400_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "tdif",
        0xd400_0000,
        0x2a00_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "mor",
        0xdc00_0000,
        0x2200_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "odif",
        0xd600_0000,
        0x2800_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "mxor",
        0xde00_0000,
        0x2000_0000,
        OperandKind::RegsZ,
        InsnType::Normal,
    ),
    def(
        "seth",
        0xe000_0000,
        0x1f00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "setmh",
        0xe100_0000,
        0x1e00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "orh",
        0xe800_0000,
        0x1700_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "ormh",
        0xe900_0000,
        0x1600_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "setml",
        0xe200_0000,
        0x1d00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "setl",
        0xe300_0000,
        0x1c00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "orml",
        0xea00_0000,
        0x1500_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "orl",
        0xeb00_0000,
        0x1400_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "inch",
        0xe400_0000,
        0x1b00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "incmh",
        0xe500_0000,
        0x1a00_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "andnh",
        0xec00_0000,
        0x1300_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "andnmh",
        0xed00_0000,
        0x1200_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "incml",
        0xe600_0000,
        0x1900_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "incl",
        0xe700_0000,
        0x1800_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "andnml",
        0xee00_0000,
        0x1100_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "andnl",
        0xef00_0000,
        0x1000_0000,
        OperandKind::RegYz,
        InsnType::Normal,
    ),
    def(
        "jmp",
        0xf000_0000,
        0x0e00_0000,
        OperandKind::Jmp,
        InsnType::Branch,
    ),
    def(
        "pop",
        0xf800_0000,
        0x0700_0000,
        OperandKind::Pop,
        InsnType::Branch,
    ),
    def(
        "resume",
        0xf900_0000,
        0x06ff_ff00,
        OperandKind::Resume,
        InsnType::Branch,
    ),
    def(
        "pushj",
        0xf200_0000,
        0x0c00_0000,
        OperandKind::Pushj,
        InsnType::Jsr,
    ),
    def(
        "save",
        0xfa00_0000,
        0x0500_ffff,
        OperandKind::Save,
        InsnType::MemBlock,
    ),
    def(
        "unsave",
        0xfb00_0000,
        0x04ff_ff00,
        OperandKind::Unsave,
        InsnType::MemBlock,
    ),
    def(
        "geta",
        0xf400_0000,
        0x0a00_0000,
        OperandKind::RegAddr,
        InsnType::Normal,
    ),
    def(
        "sync",
        0xfc00_0000,
        0x0300_0000,
        OperandKind::Sync,
        InsnType::Normal,
    ),
    def(
        "swym",
        0xfd00_0000,
        0x0200_0000,
        OperandKind::XyzOpt,
        InsnType::Normal,
    ),
    def(
        "put",
        0xf600_0000,
        0x08e0_ff00,
        OperandKind::Put,
        InsnType::Normal,
    ),
    def(
        "get",
        0xfe00_0000,
        0x0100_ffe0,
        OperandKind::Get,
        InsnType::Normal,
    ),
    def(
        "trip",
        0xff00_0000,
        0x0000_0000,
        OperandKind::XyzOpt,
        InsnType::Jsr,
    ),
];

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter().find(|def| def.mnemonic == mnemonic)
}
fn decode_def(word: u32) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| matches_def(word, def) && valid_operand_bits(word, def))
}
fn matches_def(word: u32, def: &Def) -> bool {
    (word & def.match_bits) == def.match_bits && (word & def.lose_bits) == 0
}

fn valid_operand_bits(word: u32, def: &Def) -> bool {
    if matches!(
        def.operands,
        OperandKind::RoundRegs | OperandKind::RoundRegsZ
    ) {
        word.to_be_bytes()[2] <= 4
    } else {
        true
    }
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let mut bytes = def.match_bits.to_be_bytes();
    match def.operands {
        OperandKind::Regs => encode_regs(module, operands, &mut bytes, false)?,
        OperandKind::RegYz => encode_reg_yz(module, operands, &mut bytes)?,
        OperandKind::RegsZ => encode_regs(module, operands, &mut bytes, true)?,
        OperandKind::RegsZOpt => encode_regs_z_opt(module, def, operands, &mut bytes)?,
        OperandKind::Jmp => encode_jmp(operands, &mut bytes)?,
        OperandKind::Pushgo => encode_pushgo(module, operands, &mut bytes)?,
        OperandKind::XRegsZ => encode_x_regs_z(module, operands, &mut bytes)?,
        OperandKind::RoundRegsZ => encode_roundregs(module, operands, &mut bytes, true)?,
        OperandKind::Pop => encode_pop(operands, &mut bytes)?,
        OperandKind::RoundRegs => encode_roundregs(module, operands, &mut bytes, false)?,
        OperandKind::Sync => encode_sync(operands, &mut bytes)?,
        OperandKind::Neg => encode_neg(module, operands, &mut bytes)?,
        OperandKind::RegAddr => encode_reg_addr(module, operands, &mut bytes)?,
        OperandKind::Pushj => encode_pushj(module, operands, &mut bytes)?,
        OperandKind::Get => encode_get(module, operands, &mut bytes)?,
        OperandKind::Put => encode_put(module, operands, &mut bytes)?,
        OperandKind::Set => encode_set(module, operands, &mut bytes)?,
        OperandKind::Save => encode_save(module, operands, &mut bytes)?,
        OperandKind::Unsave => encode_unsave(module, operands, &mut bytes)?,
        OperandKind::XyzOpt => encode_xyz_opt(module, operands, &mut bytes)?,
        OperandKind::Resume => encode_resume(operands, &mut bytes)?,
    }
    Ok(bytes.to_vec())
}

fn decode_operands(module: &mut AsmModule, def: &Def, word: u32) -> Result<Vec<Operand>> {
    let [op, x, y, z] = word.to_be_bytes();
    let z_immediate = (op & 1) != 0;
    match def.operands {
        OperandKind::Regs => Ok(vec![reg(module, x)?, reg(module, y)?, reg(module, z)?]),
        OperandKind::RegYz => Ok(vec![reg(module, x)?, imm(u16::from_be_bytes([y, z]))]),
        OperandKind::RegAddr => Ok(vec![
            reg(module, x)?,
            imm(decode_relative(
                u32::from(u16::from_be_bytes([y, z])),
                16,
                op,
            )),
        ]),
        OperandKind::RegsZ | OperandKind::RegsZOpt => Ok(vec![
            reg(module, x)?,
            reg(module, y)?,
            z_reg_or_imm(module, z, z_immediate)?,
        ]),
        OperandKind::Jmp => Ok(vec![imm(decode_relative(
            u32::from_be_bytes([0, x, y, z]),
            24,
            op,
        ))]),
        OperandKind::Sync => Ok(vec![imm(u32::from_be_bytes([0, x, y, z]))]),
        OperandKind::Pushgo | OperandKind::XRegsZ => Ok(vec![
            imm(x),
            reg(module, y)?,
            z_reg_or_imm(module, z, z_immediate)?,
        ]),
        OperandKind::RoundRegsZ => decode_roundregs(module, y, z, z_immediate, true, x),
        OperandKind::Pop => Ok(vec![imm(x), imm(u16::from_be_bytes([y, z]))]),
        OperandKind::Pushj => Ok(vec![
            imm(x),
            imm(decode_relative(
                u32::from(u16::from_be_bytes([y, z])),
                16,
                op,
            )),
        ]),
        OperandKind::RoundRegs => decode_roundregs(module, y, z, false, false, x),
        OperandKind::Neg => {
            if y == 0 {
                Ok(vec![reg(module, x)?, z_reg_or_imm(module, z, z_immediate)?])
            } else {
                Ok(vec![
                    reg(module, x)?,
                    imm(y),
                    z_reg_or_imm(module, z, z_immediate)?,
                ])
            }
        }
        OperandKind::Get => Ok(vec![reg(module, x)?, special(module, z)?]),
        OperandKind::Put => Ok(vec![
            special(module, x)?,
            z_reg_or_imm(module, z, z_immediate)?,
        ]),
        OperandKind::Set => Ok(vec![reg(module, x)?, reg(module, y)?]),
        OperandKind::Save => Ok(vec![reg(module, x)?, imm(0_u8)]),
        OperandKind::Unsave => Ok(vec![reg(module, z)?]),
        OperandKind::XyzOpt => Ok(vec![imm(x), imm(y), imm(z)]),
        OperandKind::Resume => Ok(vec![imm(z)]),
    }
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = exact_operands::<1>(operands)?;
    let value = unsigned_value(operand)?;
    let word = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("mmix raw word"))?;
    Ok(word.to_be_bytes().to_vec())
}

fn exact_operands<const N: usize>(operands: &[Operand]) -> Result<&[Operand; N]> {
    operands
        .try_into()
        .map_err(|_| Error::Malformed("mmix operand count"))
}

fn one_field<'a>(fields: &'a [Operand], what: &'static str) -> Result<&'a Operand> {
    match fields {
        [field] => Ok(field),
        _ => Err(Error::Malformed(what)),
    }
}

fn encode_regs(
    module: &AsmModule,
    operands: &[Operand],
    bytes: &mut [u8; 4],
    allow_imm_z: bool,
) -> Result<()> {
    let [x, y, z] = exact_operands::<3>(operands)?;
    bytes[1] = register_index(module, x)?;
    bytes[2] = register_index(module, y)?;
    if allow_imm_z {
        set_z(module, z, bytes)?;
    } else {
        bytes[3] = register_index(module, z)?;
    }
    Ok(())
}

fn encode_regs_z_opt(
    module: &AsmModule,
    def: &Def,
    operands: &[Operand],
    bytes: &mut [u8; 4],
) -> Result<()> {
    match operands {
        [x, y] => {
            bytes[1] = register_index(module, x)?;
            bytes[2] = register_index(module, y)?;
            bytes[0] |= 1;
            bytes[3] = 0;
            Ok(())
        }
        [x, y, z] => {
            bytes[1] = register_index(module, x)?;
            bytes[2] = register_index(module, y)?;
            let _allows_base_offset = matches!(
                def.insn_type,
                InsnType::MemOcta
                    | InsnType::MemTetra
                    | InsnType::MemWyde
                    | InsnType::MemByte
                    | InsnType::MemBlock
                    | InsnType::Jsr
                    | InsnType::Branch
            );
            set_z(module, z, bytes)
        }
        _ => Err(Error::Malformed("mmix operand count")),
    }
}

fn encode_reg_yz(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, yz] = exact_operands::<2>(operands)?;
    bytes[1] = register_index(module, x)?;
    bytes[2..4].copy_from_slice(&immediate_u16(yz)?.to_be_bytes());
    Ok(())
}

fn encode_jmp(operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [addr] = exact_operands::<1>(operands)?;
    let (backward, value) = relative_field(addr, 24, "mmix relative tetrabyte offset")?;
    bytes[0] |= u8::from(backward);
    bytes[1] = ((value >> 16) & 0xff) as u8;
    bytes[2] = ((value >> 8) & 0xff) as u8;
    bytes[3] = (value & 0xff) as u8;
    Ok(())
}

fn encode_x_regs_z(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, y, z] = exact_operands::<3>(operands)?;
    bytes[1] = immediate_byte(x)?;
    bytes[2] = register_index(module, y)?;
    set_z(module, z, bytes)
}

fn encode_pushgo(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, y, z] = exact_operands::<3>(operands)?;
    bytes[1] = first_byte(module, x)?;
    bytes[2] = register_index(module, y)?;
    set_z(module, z, bytes)
}

fn encode_roundregs(
    module: &AsmModule,
    operands: &[Operand],
    bytes: &mut [u8; 4],
    allow_imm_z: bool,
) -> Result<()> {
    let (x, z) = match operands {
        [x, z] => (x, z),
        [x, round, z] => {
            bytes[2] = rounding_mode(module, round)?;
            (x, z)
        }
        _ => return Err(Error::Malformed("mmix operand count")),
    };
    bytes[1] = register_index(module, x)?;
    if allow_imm_z {
        set_z(module, z, bytes)?;
    } else {
        bytes[3] = register_index(module, z)?;
    }
    Ok(())
}

fn encode_pop(operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, yz] = exact_operands::<2>(operands)?;
    bytes[1] = immediate_byte(x)?;
    bytes[2..4].copy_from_slice(&immediate_u16(yz)?.to_be_bytes());
    Ok(())
}

fn encode_sync(operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    encode_jmp(operands, bytes)
}

fn encode_neg(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    match operands {
        [x, z] => {
            bytes[1] = register_index(module, x)?;
            set_z(module, z, bytes)
        }
        [x, y, z] => {
            bytes[1] = register_index(module, x)?;
            bytes[2] = immediate_byte(y)?;
            set_z(module, z, bytes)
        }
        _ => Err(Error::Malformed("mmix operand count")),
    }
}

fn encode_reg_addr(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, yz] = exact_operands::<2>(operands)?;
    bytes[1] = register_index(module, x)?;
    let (backward, value) = relative_field(yz, 16, "mmix relative tetrabyte offset")?;
    bytes[0] |= u8::from(backward);
    bytes[2..4].copy_from_slice(
        &u16::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("mmix relative tetrabyte offset"))?
            .to_be_bytes(),
    );
    Ok(())
}

fn encode_pushj(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, yz] = exact_operands::<2>(operands)?;
    bytes[1] = first_byte(module, x)?;
    let (backward, value) = relative_field(yz, 16, "mmix relative tetrabyte offset")?;
    bytes[0] |= u8::from(backward);
    bytes[2..4].copy_from_slice(
        &u16::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("mmix relative tetrabyte offset"))?
            .to_be_bytes(),
    );
    Ok(())
}

fn encode_get(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, z] = exact_operands::<2>(operands)?;
    bytes[1] = register_index(module, x)?;
    bytes[3] = special_index(module, z)?;
    Ok(())
}

fn encode_put(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, z] = exact_operands::<2>(operands)?;
    bytes[1] = special_index(module, x)?;
    set_z(module, z, bytes)
}

fn encode_set(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, y] = exact_operands::<2>(operands)?;
    bytes[1] = register_index(module, x)?;
    if let Ok(value) = immediate_u16(y) {
        bytes[0] = 0xe3;
        bytes[2..4].copy_from_slice(&value.to_be_bytes());
    } else {
        bytes[2] = register_index(module, y)?;
        bytes[3] = 0;
    }
    Ok(())
}

fn encode_save(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [x, y] = exact_operands::<2>(operands)?;
    if immediate_byte(y)? != 0 {
        return Err(Error::Malformed("mmix operand count"));
    }
    bytes[1] = register_index(module, x)?;
    Ok(())
}

fn encode_unsave(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let z = match operands {
        [z] => z,
        [zero, z] => {
            if immediate_byte(zero)? != 0 {
                return Err(Error::Malformed("mmix operand count"));
            }
            z
        }
        _ => return Err(Error::Malformed("mmix operand count")),
    };
    bytes[3] = register_index(module, z)?;
    Ok(())
}

fn encode_xyz_opt(module: &AsmModule, operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    match operands {
        [] => {}
        [xyz] => {
            let value = immediate_u24(xyz)?;
            bytes[1] = ((value >> 16) & 0xff) as u8;
            bytes[2] = ((value >> 8) & 0xff) as u8;
            bytes[3] = (value & 0xff) as u8;
        }
        [x, yz] => {
            bytes[1] = first_byte(module, x)?;
            bytes[2..4].copy_from_slice(&immediate_u16(yz)?.to_be_bytes());
        }
        [x, y, z] => {
            bytes[1] = first_byte(module, x)?;
            bytes[2] = first_byte(module, y)?;
            bytes[3] = first_byte(module, z)?;
        }
        _ => return Err(Error::Malformed("mmix operand count")),
    }
    Ok(())
}

fn encode_resume(operands: &[Operand], bytes: &mut [u8; 4]) -> Result<()> {
    let [z] = exact_operands::<1>(operands)?;
    bytes[3] = immediate_byte(z)?;
    Ok(())
}

fn set_z(module: &AsmModule, operand: &Operand, bytes: &mut [u8; 4]) -> Result<()> {
    if let Ok(index) = register_index(module, operand) {
        bytes[3] = index;
    } else {
        bytes[0] |= 1;
        bytes[3] = immediate_byte(operand)?;
    }
    Ok(())
}

fn first_byte(module: &AsmModule, operand: &Operand) -> Result<u8> {
    register_index(module, operand).or_else(|_| immediate_byte(operand))
}

fn register_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(register) => {
            u8::try_from(register.index.ok_or(Error::Malformed("mmix register"))?)
                .map_err(|_| Error::ValueOutOfRange("mmix register"))
        }
        Operand::Opaque(name) => module
            .resolve(*name)?
            .strip_prefix('$')
            .and_then(|value| value.parse::<u8>().ok())
            .ok_or(Error::Malformed("mmix register")),
        _ => Err(Error::Malformed("mmix register")),
    }
}

fn special_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let index = match operand {
        Operand::TargetSpecific { kind, fields }
            if module.resolve(*kind)? == "special_register" =>
        {
            immediate_byte(one_field(fields, "mmix special register")?)
        }
        Operand::Opaque(name) => {
            special_by_name(module.resolve(*name)?).ok_or(Error::Malformed("mmix special register"))
        }
        _ => Err(Error::Malformed("mmix special register")),
    }?;
    (index < 32)
        .then_some(index)
        .ok_or(Error::ValueOutOfRange("mmix special register"))
}

fn rounding_mode(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let mode = match operand {
        Operand::TargetSpecific { kind, fields } if module.resolve(*kind)? == "rounding_mode" => {
            immediate_byte(one_field(fields, "mmix rounding mode")?)
        }
        Operand::Opaque(name) => {
            rounding_by_name(module.resolve(*name)?).ok_or(Error::Malformed("mmix rounding mode"))
        }
        _ => immediate_byte(operand),
    };
    let mode = mode?;
    (mode <= 4)
        .then_some(mode)
        .ok_or(Error::ValueOutOfRange("mmix rounding mode"))
}

fn special_by_name(name: &str) -> Option<u8> {
    Some(match name.strip_prefix(':').unwrap_or(name) {
        "rB" => 0,
        "rD" => 1,
        "rE" => 2,
        "rH" => 3,
        "rJ" => 4,
        "rM" => 5,
        "rR" => 6,
        "rBB" => 7,
        "rC" => 8,
        "rN" => 9,
        "rO" => 10,
        "rS" => 11,
        "rI" => 12,
        "rT" => 13,
        "rTT" => 14,
        "rK" => 15,
        "rQ" => 16,
        "rU" => 17,
        "rV" => 18,
        "rG" => 19,
        "rL" => 20,
        "rA" => 21,
        "rF" => 22,
        "rP" => 23,
        "rW" => 24,
        "rX" => 25,
        "rY" => 26,
        "rZ" => 27,
        "rWW" => 28,
        "rXX" => 29,
        "rYY" => 30,
        "rZZ" => 31,
        _ => return None,
    })
}

fn rounding_by_name(name: &str) -> Option<u8> {
    Some(match name {
        "ROUND_CURRENT" => 0,
        "ROUND_OFF" => 1,
        "ROUND_UP" => 2,
        "ROUND_DOWN" => 3,
        "ROUND_NEAR" => 4,
        _ => return None,
    })
}

fn immediate_byte(operand: &Operand) -> Result<u8> {
    u8::try_from(unsigned_value(operand)?).map_err(|_| Error::ValueOutOfRange("mmix byte"))
}
fn immediate_u16(operand: &Operand) -> Result<u16> {
    u16::try_from(unsigned_value(operand)?).map_err(|_| Error::ValueOutOfRange("mmix wyde"))
}
fn immediate_u24(operand: &Operand) -> Result<u32> {
    let value = unsigned_value(operand)?;
    if value > 0x00ff_ffff {
        return Err(Error::ValueOutOfRange("mmix tetra24"));
    }
    u32::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange("mmix tetra24"))
}

fn relative_field(operand: &Operand, bits: u32, what: &'static str) -> Result<(bool, u32)> {
    let value = signed_value(operand)?;
    let limit = 1_i128 << bits;
    if !(-limit..limit).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let backward = value < 0;
    let encoded = if backward { value + limit } else { value };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the checked range makes the relative field nonnegative and at most 24 bits"
    )]
    let encoded = encoded as u32;
    Ok((backward, encoded))
}

fn decode_relative(field: u32, bits: u32, opcode: u8) -> i128 {
    let value = i128::from(field);
    if (opcode & 1) == 0 {
        value
    } else {
        value - (1_i128 << bits)
    }
}

fn unsigned_value(operand: &Operand) -> Result<u128> {
    let value = signed_value(operand)?;
    u128::try_from(value).map_err(|_| Error::ValueOutOfRange("mmix immediate"))
}

fn signed_value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_integer(expr),
        _ => Err(Error::Malformed("mmix immediate")),
    }
}
fn expr_integer(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("mmix expression")),
    }
}

fn reg(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&register_name(index))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}
fn register_name(index: u8) -> alloc::string::String {
    use alloc::format;
    format!("${index}")
}
fn imm<T: Into<i128>>(value: T) -> Operand {
    Operand::Immediate(Expr::Integer(value.into()))
}
fn z_reg_or_imm(module: &mut AsmModule, value: u8, immediate: bool) -> Result<Operand> {
    if immediate {
        Ok(imm(value))
    } else {
        reg(module, value)
    }
}
fn special(module: &mut AsmModule, value: u8) -> Result<Operand> {
    let kind = module.intern("special_register")?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![imm(value)],
    })
}

fn decode_roundregs(
    module: &mut AsmModule,
    y: u8,
    z: u8,
    z_immediate: bool,
    allow_imm_z: bool,
    x: u8,
) -> Result<Vec<Operand>> {
    let mut operands = vec![reg(module, x)?];
    if y != 0 {
        let kind = module.intern("rounding_mode")?;
        operands.push(Operand::TargetSpecific {
            kind,
            fields: vec![imm(y)],
        });
    }
    if allow_imm_z {
        operands.push(z_reg_or_imm(module, z, z_immediate)?);
    } else {
        operands.push(reg(module, z)?);
    }
    Ok(operands)
}

#[cfg(test)]
mod tests {
    use super::{OperandKind, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{AsmModule, Expr, Instruction, Operand, TargetBackend};
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
            }
        };
    }
    macro_rules! some {
        ($option:expr) => {
            match $option {
                Some(value) => value,
                None => std::process::abort(),
            }
        };
    }

    fn enc(mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        let mnemonic = must!(module.intern(mnemonic));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        must!(backend().encode_instruction(&module, &instruction))
    }

    fn try_enc(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mnemonic = module.intern(mnemonic)?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }

    #[test]
    fn encodes_representative_forms() {
        assert_eq!(
            enc("swym", vec![imm(1_u8), imm(2_u8), imm(3_u8)]),
            [0xfd, 0x01, 0x02, 0x03]
        );
        assert_eq!(
            enc("setl", vec![reg(1), imm(0x1234_u16)]),
            [0xe3, 0x01, 0x12, 0x34]
        );
        assert_eq!(
            enc("jmp", vec![imm(0x12_3456_u32)]),
            [0xf0, 0x12, 0x34, 0x56]
        );
        assert_eq!(
            enc("insn", vec![imm(0xffff_ffff_u32)]),
            [0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn decodes_known_words() {
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        let (instruction, len) = some!(must!(
            backend().decode_instruction(&mut module, &[0xfd, 1, 2, 3])
        ));
        assert_eq!(len, 4);
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "swym");
        assert_eq!(instruction.operands.len(), 3);
        let (instruction, len) = some!(must!(
            backend().decode_instruction(&mut module, &[0x0f, 0xff, 0x04, 0xff])
        ));
        assert_eq!(len, 4);
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "sflotu");
        assert!(must!(backend().decode_instruction(&mut module, &[0xfd, 1, 2])).is_none());
    }

    fn reg_in(module: &mut AsmModule, index: u8) -> Operand {
        must!(super::reg(module, index))
    }

    fn special(module: &mut AsmModule, index: u8) -> Operand {
        let kind = must!(module.intern("special_register"));
        Operand::TargetSpecific {
            kind,
            fields: vec![imm(index)],
        }
    }

    fn rounding(module: &mut AsmModule, mode: u8) -> Operand {
        let kind = must!(module.intern("rounding_mode"));
        Operand::TargetSpecific {
            kind,
            fields: vec![imm(mode)],
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one visible match accounts for every MMIX operand grammar"
    )]
    fn operands_for(module: &mut AsmModule, kind: OperandKind, high: bool) -> Vec<Operand> {
        let x = if high { 255 } else { 0 };
        let y = if high { 254 } else { 1 };
        let z = if high { 253 } else { 2 };
        match kind {
            OperandKind::Regs => vec![reg_in(module, x), reg_in(module, y), reg_in(module, z)],
            OperandKind::RegYz => vec![reg_in(module, x), imm(if high { u16::MAX } else { 0 })],
            OperandKind::RegsZ | OperandKind::RegsZOpt => vec![
                reg_in(module, x),
                reg_in(module, y),
                if high {
                    imm(u8::MAX)
                } else {
                    reg_in(module, z)
                },
            ],
            OperandKind::Jmp | OperandKind::Sync => {
                vec![imm(if high { 0x00ff_ffff_u32 } else { 0 })]
            }
            OperandKind::Pushgo => vec![
                if high { reg_in(module, x) } else { imm(0_u8) },
                reg_in(module, y),
                if high {
                    imm(u8::MAX)
                } else {
                    reg_in(module, z)
                },
            ],
            OperandKind::RoundRegsZ => {
                let mut operands = vec![reg_in(module, x)];
                if high {
                    operands.push(rounding(module, 4));
                    operands.push(imm(u8::MAX));
                } else {
                    operands.push(reg_in(module, z));
                }
                operands
            }
            OperandKind::Pop => vec![
                imm(if high { u8::MAX } else { 0 }),
                imm(if high { u16::MAX } else { 0 }),
            ],
            OperandKind::RoundRegs => {
                let mut operands = vec![reg_in(module, x)];
                if high {
                    operands.push(rounding(module, 4));
                }
                operands.push(reg_in(module, z));
                operands
            }
            OperandKind::XRegsZ => vec![
                imm(if high { u8::MAX } else { 0 }),
                reg_in(module, y),
                if high {
                    imm(u8::MAX)
                } else {
                    reg_in(module, z)
                },
            ],
            OperandKind::Neg => {
                let mut operands = vec![reg_in(module, x)];
                if high {
                    operands.push(imm(u8::MAX));
                    operands.push(imm(u8::MAX));
                } else {
                    operands.push(reg_in(module, z));
                }
                operands
            }
            OperandKind::RegAddr => vec![
                reg_in(module, x),
                imm(if high { i128::from(u16::MAX) } else { 0 }),
            ],
            OperandKind::Pushj => vec![
                if high { reg_in(module, x) } else { imm(0_u8) },
                imm(if high { i128::from(u16::MAX) } else { 0 }),
            ],
            OperandKind::Get => vec![
                reg_in(module, x),
                special(module, if high { 31 } else { 0 }),
            ],
            OperandKind::Put => vec![
                special(module, if high { 31 } else { 0 }),
                if high {
                    imm(u8::MAX)
                } else {
                    reg_in(module, z)
                },
            ],
            OperandKind::Set => vec![
                reg_in(module, x),
                if high {
                    imm(u16::MAX)
                } else {
                    reg_in(module, y)
                },
            ],
            OperandKind::Save => vec![reg_in(module, x), imm(0_u8)],
            OperandKind::Unsave => vec![reg_in(module, z)],
            OperandKind::XyzOpt => {
                if high {
                    vec![imm(0x00ff_ffff_u32)]
                } else {
                    vec![]
                }
            }
            OperandKind::Resume => vec![imm(if high { u8::MAX } else { 0 })],
        }
    }

    #[test]
    fn all_256_opcodes_and_all_150_symbolic_forms_are_accounted_for() {
        assert_eq!(super::DEFS.len(), 150);
        assert_eq!(super::INSTRUCTION_FORMS, 151);
        for (index, def) in super::DEFS.iter().enumerate() {
            assert!(
                super::DEFS
                    .iter()
                    .take(index)
                    .all(|earlier| earlier.mnemonic != def.mnemonic),
                "duplicate {}",
                def.mnemonic
            );
        }
        for opcode in 0_u8..=u8::MAX {
            assert!(
                super::decode_def(u32::from(opcode) << 24).is_some(),
                "missing opcode {opcode:#04x}"
            );
        }
    }

    #[test]
    fn every_symbolic_form_round_trips_at_field_boundaries() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        for def in super::DEFS {
            for high in [false, true] {
                let operands = operands_for(&mut module, def.operands, high);
                let bytes = must!(try_enc(&mut module, def.mnemonic, operands));
                assert_eq!(bytes.len(), 4, "{}", def.mnemonic);
                let word = u32::from_be_bytes(must!(bytes.as_slice().try_into()));
                if def.mnemonic != "set" || !high {
                    assert!(
                        super::matches_def(word, def),
                        "{} {word:#010x}",
                        def.mnemonic
                    );
                }

                let (mut decoded, consumed) =
                    some!(must!(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(consumed, 4);
                decoded.encoding = None;
                assert_eq!(
                    must!(backend.encode_instruction(&module, &decoded)),
                    bytes,
                    "{}",
                    def.mnemonic
                );
            }
        }
    }

    #[test]
    fn backward_relative_special_and_idiosyncratic_edges_are_exact() {
        assert_eq!(enc("bn", vec![reg(1), imm(-65_536_i32)]), [0x41, 1, 0, 0]);
        assert_eq!(enc("bn", vec![reg(1), imm(-1_i8)]), [0x41, 1, 0xff, 0xff]);
        assert_eq!(
            enc("bn", vec![reg(1), imm(65_535_u16)]),
            [0x40, 1, 0xff, 0xff]
        );
        assert_eq!(enc("jmp", vec![imm(-16_777_216_i32)]), [0xf1, 0, 0, 0]);
        assert_eq!(enc("jmp", vec![imm(-1_i8)]), [0xf1, 0xff, 0xff, 0xff]);
        assert_eq!(enc("resume", vec![imm(0x56_u8)]), [0xf9, 0, 0, 0x56]);
        assert_eq!(enc("unsave", vec![reg(7)]), [0xfb, 0, 0, 7]);
        assert_eq!(enc("unsave", vec![imm(0_u8), reg(11)]), [0xfb, 0, 0, 11]);
        {
            let mut m = AsmModule::from_target_spec(TargetSpec::mmix());
            let mut unsave_bad = Instruction::new(0, must!(m.intern("unsave")));
            unsave_bad.operands = vec![imm(1_u8), reg(11)];
            assert!(backend().encode_instruction(&m, &unsave_bad).is_err());
            unsave_bad.operands = vec![];
            assert!(backend().encode_instruction(&m, &unsave_bad).is_err());
        }
        assert_eq!(enc("trap", vec![]), [0, 0, 0, 0]);

        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        for bytes in [
            [0x41, 1, 0xff, 0xff],
            [0xf1, 0xff, 0xff, 0xff],
            [0xf3, 2, 0xff, 0xff],
            [0xf9, 0, 0, 0x56],
            [0xfb, 0, 0, 7],
        ] {
            let (mut decoded, consumed) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, 4);
            decoded.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                bytes
            );
        }

        let register0 = reg_in(&mut module, 0);
        assert!(try_enc(&mut module, "bn", vec![register0, imm(-65_537_i32)]).is_err());
        assert!(try_enc(&mut module, "jmp", vec![imm(16_777_216_u32)]).is_err());
        let invalid_special = special(&mut module, 32);
        let register0 = reg_in(&mut module, 0);
        assert!(try_enc(&mut module, "get", vec![register0, invalid_special]).is_err());
        let invalid_rounding = rounding(&mut module, 5);
        let register0 = reg_in(&mut module, 0);
        let register1 = reg_in(&mut module, 1);
        assert!(
            try_enc(
                &mut module,
                "flot",
                vec![register0, invalid_rounding, register1]
            )
            .is_err()
        );
        let register0 = reg_in(&mut module, 0);
        let register1 = reg_in(&mut module, 1);
        let register2 = reg_in(&mut module, 2);
        assert!(try_enc(&mut module, "preld", vec![register0, register1, register2]).is_err());

        for invalid in [[0x08, 0, 5, 0], [0xf6, 32, 0, 0]] {
            let (decoded, _) = some!(must!(backend().decode_instruction(&mut module, &invalid)));
            assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
        }
    }

    #[test]
    fn metadata_cached_bytes_and_runtime_definition_paths_are_covered() {
        use stratum_asm::{InstructionEncoding, IsaFamily};

        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Mmix);
        assert_eq!(backend.metadata().family, IsaFamily::Mmix);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);

        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        assert!(must!(backend.decode_instruction(&mut module, &[0, 1, 2])).is_none());
        let mut cached = Instruction::new(0, must!(module.intern("swym")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &cached)),
            [1, 2, 3, 4]
        );

        let definition = super::def(
            core::hint::black_box("coverage"),
            core::hint::black_box(1),
            core::hint::black_box(2),
            core::hint::black_box(OperandKind::Resume),
            core::hint::black_box(super::InsnType::Normal),
        );
        assert_eq!(definition.mnemonic, "coverage");
    }

    #[test]
    fn optional_forms_and_malformed_shapes_are_explicit() {
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        assert!(super::one_field(&[], "test").is_err());

        let lda = some!(super::def_by_name("lda"));
        let mut bytes = lda.match_bits.to_be_bytes();
        let r1 = reg_in(&mut module, 1);
        let r2 = reg_in(&mut module, 2);
        must!(super::encode_regs_z_opt(
            &module,
            lda,
            &[r1.clone(), r2.clone()],
            &mut bytes
        ));
        assert_eq!(bytes, [0x23, 1, 2, 0]);
        assert!(super::encode_regs_z_opt(&module, lda, &[], &mut bytes).is_err());
        assert!(super::encode_roundregs(&module, &[], &mut bytes, true).is_err());
        assert!(super::encode_neg(&module, &[], &mut bytes).is_err());

        assert!(super::encode_save(&module, &[r1.clone(), imm(1_u8)], &mut bytes).is_err());
        must!(super::encode_xyz_opt(
            &module,
            &[r1.clone(), imm(0x1234_u16)],
            &mut bytes
        ));
        assert_eq!(&bytes[1..], &[1, 0x12, 0x34]);
        assert!(
            super::encode_xyz_opt(&module, &[r1, r2, imm(3_u8), imm(4_u8)], &mut bytes).is_err()
        );
        assert!(super::encode_raw(&[]).is_err());
        assert!(super::exact_operands::<2>(&[]).is_err());
        assert!(super::exact_operands::<3>(&[]).is_err());
    }

    #[test]
    fn textual_register_special_rounding_and_expression_paths_are_complete() {
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        let opaque_register = Operand::Opaque(must!(module.intern("$17")));
        assert_eq!(must!(super::register_index(&module, &opaque_register)), 17);
        let invalid_register = Operand::Opaque(must!(module.intern("r17")));
        assert!(super::register_index(&module, &invalid_register).is_err());
        assert!(super::register_index(&module, &imm(0_u8)).is_err());

        let names = [
            "rB", "rD", "rE", "rH", "rJ", "rM", "rR", "rBB", "rC", "rN", "rO", "rS", "rI", "rT",
            "rTT", "rK", "rQ", "rU", "rV", "rG", "rL", "rA", "rF", "rP", "rW", "rX", "rY", "rZ",
            "rWW", "rXX", "rYY", "rZZ",
        ];
        for (index, name) in names.into_iter().enumerate() {
            assert_eq!(super::special_by_name(name), u8::try_from(index).ok());
            let prefixed = alloc::format!(":{name}");
            assert_eq!(super::special_by_name(&prefixed), u8::try_from(index).ok());
        }
        assert_eq!(super::special_by_name("unknown"), None);
        let opaque_special = Operand::Opaque(must!(module.intern(":rK")));
        assert_eq!(must!(super::special_index(&module, &opaque_special)), 15);
        assert!(super::special_index(&module, &imm(0_u8)).is_err());
        let wrong_target_specific = Operand::TargetSpecific {
            kind: must!(module.intern("other")),
            fields: vec![imm(0_u8)],
        };
        assert!(super::special_index(&module, &wrong_target_specific).is_err());

        for (name, index) in [
            ("ROUND_CURRENT", 0),
            ("ROUND_OFF", 1),
            ("ROUND_UP", 2),
            ("ROUND_DOWN", 3),
            ("ROUND_NEAR", 4),
        ] {
            assert_eq!(super::rounding_by_name(name), Some(index));
            let operand = Operand::Opaque(must!(module.intern(name)));
            assert_eq!(must!(super::rounding_mode(&module, &operand)), index);
        }
        assert_eq!(super::rounding_by_name("unknown"), None);
        assert_eq!(must!(super::rounding_mode(&module, &imm(3_u8))), 3);
        assert!(super::rounding_mode(&module, &wrong_target_specific).is_err());

        assert!(super::immediate_u24(&imm(0x0100_0000_u32)).is_err());
        assert!(super::encode_raw(&[imm(i128::from(u32::MAX) + 1)]).is_err());
        let oob_register = Operand::Register(stratum_asm::Register {
            name: must!(module.intern("$256")),
            class: Some(must!(module.intern("gpr"))),
            index: Some(256),
        });
        assert!(super::register_index(&module, &oob_register).is_err());
        assert!(super::immediate_byte(&imm(256_u16)).is_err());
        assert!(super::immediate_u16(&imm(0x1_0000_u32)).is_err());
        assert!(super::unsigned_value(&imm(-1_i8)).is_err());
        let symbol = must!(module.intern("symbol"));
        assert!(super::expr_integer(&Expr::Symbol(symbol)).is_err());
        assert!(super::signed_value(&opaque_register).is_err());
    }

    fn reg(index: u8) -> Operand {
        let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
        must!(super::reg(&mut module, index))
    }
    fn imm<T: Into<i128>>(value: T) -> Operand {
        Operand::Immediate(Expr::Integer(value.into()))
    }
}

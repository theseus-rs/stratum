#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const ALIASES: &[&str] = &["iq2000", "iq10", "iq2000-unknown-elf"];
const RAW_FORMS: usize = 2;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Vitesse IQ2000/IQ10 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Fixed 32-bit big-endian IQ2000 ISA: R-type ALU/shift/bit-merge/ram, I-type ALU, memory loads/stores, PC-relative/bit-test branches, jumps, CP0-CP3 coprocessor/lookup/SRAM/packet-buffer instructions, and raw preservation fallback",
    },
    TableProvenance {
        source: "Stratum first-party IQ2000 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Independent clean-room Rust encoder and decoder with cache-free round-trip verification",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &[
    "base",
    "shift-mask",
    "memory",
    "branch",
    "coprocessor",
    "packet",
    "raw",
];

/// Total number of declared IQ2000 instruction forms (structured forms plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0000_000C,
        mnemonic: "syscall",
        operands: &[],
        little: &[0x0C, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x0C]),
    },
    StaticInstructionDef {
        opcode: 0x4200_0010,
        mnemonic: "rfe",
        operands: &[],
        little: &[0x10, 0x00, 0x00, 0x42],
        big: Some(&[0x42, 0x00, 0x00, 0x10]),
    },
];

/// Metadata for the structured IQ2000 backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Iq2000,
    aliases: ALIASES,
    modes: &["iq2000", "iq10"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// IQ2000 structured encoder and decoder backend.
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
        IsaFamily::Iq2000
    }

    /// Returns the total declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the IQ2000 backend metadata.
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
        if matches!(
            mnemonic,
            "insn32" | "insn" | ".insn" | ".word" | ".long" | ".int"
        ) {
            let word = expect_single_u32(&instruction.operands)?;
            return Ok(word.to_be_bytes().to_vec());
        }
        if matches!(mnemonic, "insn8" | ".byte") {
            let byte = expect_single_u8(&instruction.operands)?;
            return Ok(vec![byte]);
        }
        let def = find_def(mnemonic).ok_or(Error::Unsupported("iq2000 instruction"))?;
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
            let byte = *bytes.first().ok_or(Error::Malformed("iq2000 byte"))?;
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
        if let Some(def) = decode_def(word) {
            let ops = decode_operands(module, def, word)?;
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

/// Returns the IQ2000 backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed,
    Rrr,
    ShiftImm,
    ShiftVar,
    ShiftMask,
    Mrgb,
    Ram,
    RegRs,
    Jalr,
    PseudoRdRt,
    Imm3,
    Imm2Rt,
    Mem { even_rt: bool },
    Br2,
    Bbi,
    Br1,
    Br0,
    Jump16,
    CpRtRd,
    CpRdRt,
    CpRt,
    CpPktImm,
}

impl Form {
    const fn fixed_mask(self) -> u32 {
        match self {
            Self::Fixed => 0xFFFF_FFFF,
            Self::Rrr | Self::ShiftVar => 0xFC00_07FF,
            Self::ShiftImm => 0xFFE0_003F,
            Self::ShiftMask => 0xFC00_003F,
            Self::Mrgb => 0xFC00_043F,
            Self::Ram => 0xFC00_0020,
            Self::RegRs => 0xFC1F_FFFF,
            Self::Jalr => 0xFC1F_07FF,
            Self::PseudoRdRt | Self::CpRtRd | Self::CpRdRt => 0xFFE0_07FF,
            Self::Imm3 | Self::Mem { .. } | Self::Br2 | Self::Bbi => 0xFC00_0000,
            Self::Imm2Rt | Self::CpPktImm => 0xFFE0_0000,
            Self::Br1 => 0xFC1F_0000,
            Self::Br0 | Self::Jump16 => 0xFFFF_0000,
            Self::CpRt => 0xFFE0_FFFF,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    base: u32,
    form: Form,
    alias: bool,
}

macro_rules! def {
    ($m:expr, $b:expr, $f:expr) => {
        Def {
            mnemonic: $m,
            base: $b,
            form: $f,
            alias: false,
        }
    };
}

macro_rules! alias_def {
    ($m:expr, $b:expr, $f:expr) => {
        Def {
            mnemonic: $m,
            base: $b,
            form: $f,
            alias: true,
        }
    };
}

const DEFS: &[Def] = &[
    // Place nop before sll so 0x0000_0000 decodes canonically as nop
    def!("nop", 0x0000_0000, Form::Fixed),
    // Three-register ALU (op6 = 0)
    def!("add", 0x0000_0020, Form::Rrr),
    def!("addu", 0x0000_0021, Form::Rrr),
    def!("sub", 0x0000_0022, Form::Rrr),
    def!("subu", 0x0000_0023, Form::Rrr),
    def!("and", 0x0000_0024, Form::Rrr),
    def!("or", 0x0000_0025, Form::Rrr),
    def!("xor", 0x0000_0026, Form::Rrr),
    def!("nor", 0x0000_0027, Form::Rrr),
    def!("ado16", 0x0000_0029, Form::Rrr),
    def!("slt", 0x0000_002A, Form::Rrr),
    def!("sltu", 0x0000_002B, Form::Rrr),
    // Shifts, masked shifts, byte merge
    def!("sll", 0x0000_0000, Form::ShiftImm),
    def!("srl", 0x0000_0002, Form::ShiftImm),
    def!("sra", 0x0000_0003, Form::ShiftImm),
    def!("sllv", 0x0000_0004, Form::ShiftVar),
    def!("srlv", 0x0000_0006, Form::ShiftVar),
    def!("srav", 0x0000_0007, Form::ShiftVar),
    def!("slmv", 0x0000_0001, Form::ShiftMask),
    def!("srmv", 0x0000_0005, Form::ShiftMask),
    def!("mrgb", 0x0000_002D, Form::Mrgb),
    // Rotate and mask
    def!("ram", 0x9C00_0000, Form::Ram),
    // Register jumps & system specials
    def!("jr", 0x0000_0008, Form::RegRs),
    def!("jalr", 0x0000_0009, Form::Jalr),
    def!("jcr", 0x0000_000A, Form::RegRs),
    def!("syscall", 0x0000_000C, Form::Fixed),
    def!("break", 0x0000_000D, Form::Fixed),
    def!("sleep", 0x0000_000E, Form::Fixed),
    // Single-instruction pseudo-operations (encode-only aliases)
    alias_def!("move", 0x0000_0025, Form::PseudoRdRt),
    alias_def!("not", 0x0000_0027, Form::PseudoRdRt),
    alias_def!("neg", 0x0000_0022, Form::PseudoRdRt),
    alias_def!("li", 0x3400_0000, Form::Imm2Rt),
    // Immediate ALU & load-upper
    def!("addi", 0x2000_0000, Form::Imm3),
    def!("addiu", 0x2400_0000, Form::Imm3),
    def!("slti", 0x2800_0000, Form::Imm3),
    def!("sltiu", 0x2C00_0000, Form::Imm3),
    def!("andi", 0x3000_0000, Form::Imm3),
    def!("ori", 0x3400_0000, Form::Imm3),
    def!("xori", 0x3800_0000, Form::Imm3),
    def!("lui", 0x3C00_0000, Form::Imm2Rt),
    def!("andoi", 0xB000_0000, Form::Imm3),
    def!("orui", 0xBC00_0000, Form::Imm3),
    def!("andoui", 0xFC00_0000, Form::Imm3),
    // Load & store
    def!("lb", 0x8000_0000, Form::Mem { even_rt: false }),
    def!("lh", 0x8400_0000, Form::Mem { even_rt: false }),
    def!("lw", 0x8C00_0000, Form::Mem { even_rt: false }),
    def!("lbu", 0x9000_0000, Form::Mem { even_rt: false }),
    def!("lhu", 0x9400_0000, Form::Mem { even_rt: false }),
    def!("sb", 0xA000_0000, Form::Mem { even_rt: false }),
    def!("sh", 0xA400_0000, Form::Mem { even_rt: false }),
    def!("sw", 0xAC00_0000, Form::Mem { even_rt: false }),
    def!("ldw", 0xC000_0000, Form::Mem { even_rt: true }),
    def!("sdw", 0xE000_0000, Form::Mem { even_rt: true }),
    // Two-register branches
    def!("beq", 0x1000_0000, Form::Br2),
    def!("bne", 0x1400_0000, Form::Br2),
    def!("beql", 0x5000_0000, Form::Br2),
    def!("bnel", 0x5400_0000, Form::Br2),
    def!("bmb0", 0x6000_0000, Form::Br2),
    def!("bmb1", 0x6400_0000, Form::Br2),
    def!("bmb2", 0x6800_0000, Form::Br2),
    def!("bmb3", 0x6C00_0000, Form::Br2),
    def!("bmb", 0xB400_0000, Form::Br2),
    def!("bbv", 0x7400_0000, Form::Br2),
    def!("bbvn", 0x7C00_0000, Form::Br2),
    // Bit-immediate branches
    def!("bbi", 0x7000_0000, Form::Bbi),
    def!("bbin", 0x7800_0000, Form::Bbi),
    // Single-register branches
    def!("bltz", 0x0400_0000, Form::Br1),
    def!("bgez", 0x0401_0000, Form::Br1),
    def!("bltzl", 0x0402_0000, Form::Br1),
    def!("bgezl", 0x0403_0000, Form::Br1),
    def!("bctxt", 0x0406_0000, Form::Br1),
    def!("bltzal", 0x0410_0000, Form::Br1),
    def!("bgezal", 0x0411_0000, Form::Br1),
    def!("bltzall", 0x0412_0000, Form::Br1),
    def!("bgezall", 0x0413_0000, Form::Br1),
    def!("blez", 0x1800_0000, Form::Br1),
    def!("bgtz", 0x1C00_0000, Form::Br1),
    def!("blezl", 0x5800_0000, Form::Br1),
    def!("bgtzl", 0x5C00_0000, Form::Br1),
    // Coprocessor condition branches
    def!("bc0f", 0x4100_0000, Form::Br0),
    def!("bc0t", 0x4101_0000, Form::Br0),
    def!("bc0fl", 0x4102_0000, Form::Br0),
    def!("bc0tl", 0x4103_0000, Form::Br0),
    def!("bc3f", 0x4D00_0000, Form::Br0),
    def!("bc3t", 0x4D01_0000, Form::Br0),
    def!("bc3fl", 0x4D02_0000, Form::Br0),
    def!("bc3tl", 0x4D03_0000, Form::Br0),
    // Direct jumps
    def!("j", 0x0800_0000, Form::Jump16),
    def!("jal", 0x0C00_0000, Form::Jump16),
    // Coprocessor register transfers & rfe
    def!("mfc0", 0x4000_0000, Form::CpRtRd),
    def!("cfc0", 0x4040_0000, Form::CpRtRd),
    def!("mtc0", 0x4080_0000, Form::CpRtRd),
    def!("ctc0", 0x40C0_0000, Form::CpRtRd),
    def!("mfc1", 0x4400_0000, Form::CpRtRd),
    def!("cfc1", 0x4440_0000, Form::CpRtRd),
    def!("mtc1", 0x4480_0000, Form::CpRtRd),
    def!("ctc1", 0x44C0_0000, Form::CpRtRd),
    def!("mfc2", 0x4800_0000, Form::CpRtRd),
    def!("cfc2", 0x4840_0000, Form::CpRtRd),
    def!("mtc2", 0x4880_0000, Form::CpRtRd),
    def!("ctc2", 0x48C0_0000, Form::CpRtRd),
    def!("mfc3", 0x4C00_0000, Form::CpRtRd),
    def!("cfc3", 0x4C40_0000, Form::CpRtRd),
    def!("mtc3", 0x4C80_0000, Form::CpRtRd),
    def!("ctc3", 0x4CC0_0000, Form::CpRtRd),
    def!("rfe", 0x4200_0010, Form::Fixed),
    // CP2 lookup engine & SRAM
    def!("luulck", 0x4820_0000, Form::CpRt),
    def!("lur", 0x4820_0001, Form::CpRtRd),
    def!("lum32", 0x4820_0002, Form::CpRtRd),
    def!("luc32", 0x4820_0003, Form::CpRtRd),
    def!("lulck", 0x4820_0004, Form::CpRt),
    def!("lurl", 0x4820_0005, Form::CpRtRd),
    def!("lum32l", 0x4820_0006, Form::CpRtRd),
    def!("luc32l", 0x4820_0007, Form::CpRtRd),
    def!("luk", 0x4820_0008, Form::CpRtRd),
    def!("lum64", 0x4820_000A, Form::CpRtRd),
    def!("luc64", 0x4820_000B, Form::CpRtRd),
    def!("lum64l", 0x4820_000E, Form::CpRtRd),
    def!("luc64l", 0x4820_000F, Form::CpRtRd),
    def!("srrd", 0x4820_0010, Form::CpRt),
    def!("srwr", 0x4820_0011, Form::CpRtRd),
    def!("srrdl", 0x4820_0014, Form::CpRt),
    def!("srwru", 0x4820_0015, Form::CpRtRd),
    def!("srulck", 0x4820_0016, Form::CpRt),
    // CP3 packet buffer & header register forms
    def!("wb", 0x4C20_0000, Form::CpRdRt),
    def!("wbu", 0x4C20_0001, Form::CpRdRt),
    def!("wx", 0x4C20_0002, Form::CpRdRt),
    def!("wxu", 0x4C20_0003, Form::CpRdRt),
    def!("rb", 0x4C20_0004, Form::CpRdRt),
    def!("rx", 0x4C20_0006, Form::CpRdRt),
    def!("pkrl", 0x4C20_0007, Form::CpRdRt),
    def!("trapqfl", 0x4C20_0008, Form::Fixed),
    def!("trapqne", 0x4C20_0009, Form::Fixed),
    def!("traprel", 0x4C20_000A, Form::CpRt),
    def!("chkhdr", 0x4D20_0000, Form::CpRdRt),
    // CP3 immediate-offset packet buffer forms
    def!("wbr1", 0x4E00_0000, Form::CpPktImm),
    def!("wbr1u", 0x4E20_0000, Form::CpPktImm),
    def!("wbr30", 0x4E40_0000, Form::CpPktImm),
    def!("wbr30u", 0x4E60_0000, Form::CpPktImm),
    def!("wxr1", 0x4E80_0000, Form::CpPktImm),
    def!("wxr1u", 0x4EA0_0000, Form::CpPktImm),
    def!("wxr30", 0x4EC0_0000, Form::CpPktImm),
    def!("wxr30u", 0x4EE0_0000, Form::CpPktImm),
    def!("rbr1", 0x4F00_0000, Form::CpPktImm),
    def!("rbr30", 0x4F40_0000, Form::CpPktImm),
    def!("rxr1", 0x4F80_0000, Form::CpPktImm),
    def!("pkrlr1", 0x4FA0_0000, Form::CpPktImm),
    def!("rxr30", 0x4FC0_0000, Form::CpPktImm),
    def!("pkrlr30", 0x4FE0_0000, Form::CpPktImm),
];

const REG_NAMES: [&str; 32] = [
    "%0", "%1", "%2", "%3", "%4", "%5", "%6", "%7", "%8", "%9", "%10", "%11", "%12", "%13", "%14",
    "%15", "%16", "%17", "%18", "%19", "%20", "%21", "%22", "%23", "%24", "%25", "%26", "%27",
    "%28", "%29", "%30", "%31",
];

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn decode_def(word: u32) -> Option<&'static Def> {
    DEFS.iter().find(|def| {
        if def.alias {
            return false;
        }
        if (word & def.form.fixed_mask()) != def.base {
            return false;
        }
        if def.form == (Form::Mem { even_rt: true }) {
            return (((word >> 16) & 0x1F) & 1) == 0;
        }
        true
    })
}

fn parse_reg_name(name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix('%')
        .or_else(|| name.strip_prefix('r'))
        .or_else(|| name.strip_prefix('R'))?;
    let idx: u32 = digits.parse().ok()?;
    (idx < 32).then_some(idx)
}

fn reg_operand(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected iq2000 register"));
    };
    reg_index(module, reg)
}

fn reg_index(module: &AsmModule, reg: &Register) -> Result<u32> {
    if let Some(index) = reg.index {
        let index = u32::from(index);
        if index < 32 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("iq2000 register index"));
    }
    let name = module.resolve(reg.name)?;
    parse_reg_name(name).ok_or(Error::Malformed("unknown iq2000 register"))
}

fn imm_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Malformed("expected iq2000 immediate")),
    }
}

fn encode_unsigned(value: i128, max: i128) -> Result<u32> {
    if value < 0 || value > max {
        return Err(Error::ValueOutOfRange("iq2000 unsigned immediate"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to non-negative value <= u32::MAX"
    )]
    Ok(value as u32)
}

fn encode_imm16(value: i128) -> Result<u32> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange("iq2000 imm16"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to 16-bit signed or unsigned value"
    )]
    Ok((value as u32) & 0xFFFF)
}

fn encode_signed16(value: i128) -> Result<u32> {
    if !(-32_768..=32_767).contains(&value) {
        return Err(Error::ValueOutOfRange("iq2000 signed offset"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to signed 16-bit value"
    )]
    Ok((value as u32) & 0xFFFF)
}

fn encode_branch_target(operand: &Operand) -> Result<u32> {
    if matches!(operand, Operand::Expression(Expr::Symbol(_))) {
        return Ok(0);
    }
    encode_branch_disp(imm_operand(operand)?)
}

fn encode_branch_disp(byte_disp: i128) -> Result<u32> {
    if (byte_disp & 3) != 0 || !(-131_072..=131_068).contains(&byte_disp) {
        return Err(Error::ValueOutOfRange("iq2000 branch displacement"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked word-aligned signed 16-bit displacement"
    )]
    Ok(((byte_disp >> 2) as u32) & 0xFFFF)
}

fn encode_jump16(byte_addr: i128) -> Result<u32> {
    if (byte_addr & 3) != 0 || !(0..=0x3_FFFC).contains(&byte_addr) {
        return Err(Error::ValueOutOfRange("iq2000 jump target"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked word-aligned 16-bit jump target"
    )]
    Ok(((byte_addr >> 2) as u32) & 0xFFFF)
}

fn expect_single_u32(operands: &[Operand]) -> Result<u32> {
    let [first] = operands else {
        return Err(Error::Malformed("iq2000 operand count"));
    };
    u32::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("iq2000 raw word"))
}

fn expect_single_u8(operands: &[Operand]) -> Result<u8> {
    let [first] = operands else {
        return Err(Error::Malformed("iq2000 operand count"));
    };
    u8::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("iq2000 raw byte"))
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("iq2000 operand count"));
            }
            Ok(def.base)
        }
        Form::Rrr => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rs = reg_operand(module, o1)?;
            let rt = reg_operand(module, o2)?;
            Ok(def.base | (rs << 21) | (rt << 16) | (rd << 11))
        }
        Form::ShiftImm => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            let sa = encode_unsigned(imm_operand(o2)?, 31)?;
            Ok(def.base | (rt << 16) | (rd << 11) | (sa << 6))
        }
        Form::ShiftVar => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            let rs = reg_operand(module, o2)?;
            Ok(def.base | (rs << 21) | (rt << 16) | (rd << 11))
        }
        Form::ShiftMask => {
            let [o0, o1, o2, o3] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            let rs = reg_operand(module, o2)?;
            let mask5 = encode_unsigned(imm_operand(o3)?, 31)?;
            Ok(def.base | (rs << 21) | (rt << 16) | (rd << 11) | (mask5 << 6))
        }
        Form::Mrgb => {
            let [o0, o1, o2, o3] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rs = reg_operand(module, o1)?;
            let rt = reg_operand(module, o2)?;
            let mask4 = encode_unsigned(imm_operand(o3)?, 15)?;
            Ok(def.base | (rs << 21) | (rt << 16) | (rd << 11) | (mask4 << 6))
        }
        Form::Ram => {
            let [o0, o1, o2, o3, o4] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            let shamt = encode_unsigned(imm_operand(o2)?, 31)?;
            let left_mask = encode_unsigned(imm_operand(o3)?, 31)?;
            let right_mask = encode_unsigned(imm_operand(o4)?, 31)?;
            Ok(def.base | (right_mask << 21) | (rt << 16) | (rd << 11) | (shamt << 6) | left_mask)
        }
        Form::RegRs => {
            let [o0] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            Ok(def.base | (reg_operand(module, o0)? << 21))
        }
        Form::Jalr => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rs = reg_operand(module, o1)?;
            Ok(def.base | (rs << 21) | (rd << 11))
        }
        Form::PseudoRdRt | Form::CpRdRt => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rd = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            Ok(def.base | (rt << 16) | (rd << 11))
        }
        _ => encode_imm_mem_br_cp(module, def, operands),
    }
}

fn encode_imm_mem_br_cp(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Imm3 => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rt = reg_operand(module, o0)?;
            let rs = reg_operand(module, o1)?;
            let imm = encode_imm16(imm_operand(o2)?)?;
            Ok(def.base | (rs << 21) | (rt << 16) | imm)
        }
        Form::Imm2Rt => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rt = reg_operand(module, o0)?;
            let imm = encode_imm16(imm_operand(o1)?)?;
            Ok(def.base | (rt << 16) | imm)
        }
        Form::Mem { even_rt } => encode_mem(module, def.base, even_rt, operands),
        Form::Br2 => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rs = reg_operand(module, o0)?;
            let rt = reg_operand(module, o1)?;
            let disp = encode_branch_target(o2)?;
            Ok(def.base | (rs << 21) | (rt << 16) | disp)
        }
        Form::Bbi => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rs = reg_operand(module, o0)?;
            let bit5 = encode_unsigned(imm_operand(o1)?, 31)?;
            let disp = encode_branch_target(o2)?;
            Ok(def.base | (rs << 21) | (bit5 << 16) | disp)
        }
        Form::Br1 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rs = reg_operand(module, o0)?;
            let disp = encode_branch_target(o1)?;
            Ok(def.base | (rs << 21) | disp)
        }
        Form::Br0 => {
            let [o0] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            Ok(def.base | encode_branch_target(o0)?)
        }
        Form::Jump16 => {
            let [o0] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            Ok(def.base | encode_jump16(imm_operand(o0)?)?)
        }
        Form::CpRtRd => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rt = reg_operand(module, o0)?;
            let rd = reg_operand(module, o1)?;
            Ok(def.base | (rt << 16) | (rd << 11))
        }
        Form::CpRt => {
            let [o0] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            Ok(def.base | (reg_operand(module, o0)? << 16))
        }
        _ => {
            let [o0, o1, o2] = operands else {
                return Err(Error::Malformed("iq2000 operand count"));
            };
            let rt = reg_operand(module, o0)?;
            let uimm9 = encode_unsigned(imm_operand(o1)?, 511)?;
            let uimm7 = encode_unsigned(imm_operand(o2)?, 127)?;
            Ok(def.base | (rt << 16) | (uimm7 << 9) | uimm9)
        }
    }
}

fn encode_mem(
    module: &AsmModule,
    base_word: u32,
    even_rt: bool,
    operands: &[Operand],
) -> Result<u32> {
    let [o0, o1] = operands else {
        return Err(Error::Malformed("iq2000 operand count"));
    };
    let rt = reg_operand(module, o0)?;
    if even_rt && (rt & 1) != 0 {
        return Err(Error::Malformed("iq2000 doubleword register must be even"));
    }
    let Operand::Memory(mem) = o1 else {
        return Err(Error::Malformed("expected iq2000 memory operand"));
    };
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Malformed("missing iq2000 base register"))?;
    let rs = reg_index(module, base)?;
    let disp = match &mem.displacement {
        None => 0,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Malformed("non-integer memory displacement")),
    };
    let offset = encode_signed16(disp)?;
    Ok(base_word | (rs << 21) | (rt << 16) | offset)
}

fn make_reg(module: &mut AsmModule, index: u32) -> Result<Register> {
    let idx = usize::try_from(index)
        .ok()
        .ok_or(Error::ValueOutOfRange("iq2000 reg"))?;
    let name = *REG_NAMES
        .get(idx)
        .ok_or(Error::ValueOutOfRange("iq2000 reg"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(
            u16::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("iq2000 reg"))?,
        ),
    })
}

fn sign_extend16(raw: u32) -> i128 {
    let bits = raw & 0xFFFF;
    if (bits & 0x8000) != 0 {
        i128::from(bits) - 0x1_0000
    } else {
        i128::from(bits)
    }
}

fn decode_operands(module: &mut AsmModule, def: &Def, word: u32) -> Result<Vec<Operand>> {
    let rs = (word >> 21) & 0x1F;
    let rt = (word >> 16) & 0x1F;
    let rd = (word >> 11) & 0x1F;
    let sa = (word >> 6) & 0x1F;
    let imm16 = word & 0xFFFF;

    match def.form {
        Form::Fixed => Ok(Vec::new()),
        Form::Rrr => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rs)?),
            Operand::Register(make_reg(module, rt)?),
        ]),
        Form::ShiftImm => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Immediate(Expr::Integer(i128::from(sa))),
        ]),
        Form::ShiftVar => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Register(make_reg(module, rs)?),
        ]),
        Form::ShiftMask => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Register(make_reg(module, rs)?),
            Operand::Immediate(Expr::Integer(i128::from(sa))),
        ]),
        Form::Mrgb => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rs)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Immediate(Expr::Integer(i128::from(sa & 0xF))),
        ]),
        Form::Ram => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Immediate(Expr::Integer(i128::from(sa))),
            Operand::Immediate(Expr::Integer(i128::from(word & 0x1F))),
            Operand::Immediate(Expr::Integer(i128::from(rs))),
        ]),
        Form::RegRs => Ok(vec![Operand::Register(make_reg(module, rs)?)]),
        Form::Jalr => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rs)?),
        ]),
        Form::Imm3 => Ok(vec![
            Operand::Register(make_reg(module, rt)?),
            Operand::Register(make_reg(module, rs)?),
            Operand::Immediate(Expr::Integer(i128::from(imm16))),
        ]),
        Form::Imm2Rt => Ok(vec![
            Operand::Register(make_reg(module, rt)?),
            Operand::Immediate(Expr::Integer(i128::from(imm16))),
        ]),
        Form::Mem { .. } => Ok(vec![
            Operand::Register(make_reg(module, rt)?),
            Operand::Memory(MemoryOperand {
                base: Some(make_reg(module, rs)?),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(sign_extend16(imm16))),
            }),
        ]),
        Form::Br2 => Ok(vec![
            Operand::Register(make_reg(module, rs)?),
            Operand::Register(make_reg(module, rt)?),
            Operand::Expression(Expr::Integer(sign_extend16(imm16) << 2)),
        ]),
        Form::Bbi => Ok(vec![
            Operand::Register(make_reg(module, rs)?),
            Operand::Immediate(Expr::Integer(i128::from(rt))),
            Operand::Expression(Expr::Integer(sign_extend16(imm16) << 2)),
        ]),
        Form::Br1 => Ok(vec![
            Operand::Register(make_reg(module, rs)?),
            Operand::Expression(Expr::Integer(sign_extend16(imm16) << 2)),
        ]),
        Form::Br0 => Ok(vec![Operand::Expression(Expr::Integer(
            sign_extend16(imm16) << 2,
        ))]),
        Form::Jump16 => Ok(vec![Operand::Expression(Expr::Integer(
            i128::from(imm16) << 2,
        ))]),
        Form::CpRtRd => Ok(vec![
            Operand::Register(make_reg(module, rt)?),
            Operand::Register(make_reg(module, rd)?),
        ]),
        Form::CpRdRt | Form::PseudoRdRt => Ok(vec![
            Operand::Register(make_reg(module, rd)?),
            Operand::Register(make_reg(module, rt)?),
        ]),
        Form::CpRt => Ok(vec![Operand::Register(make_reg(module, rt)?)]),
        Form::CpPktImm => Ok(vec![
            Operand::Register(make_reg(module, rt)?),
            Operand::Immediate(Expr::Integer(i128::from(word & 0x1FF))),
            Operand::Immediate(Expr::Integer(i128::from((word >> 9) & 0x7F))),
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_asm::AsmTarget;

    fn sample_operands(module: &mut AsmModule, form: Form) -> Vec<Operand> {
        let r2 = Operand::Register(make_reg(module, 2).unwrap());
        let r3 = Operand::Register(make_reg(module, 3).unwrap());
        let r4 = Operand::Register(make_reg(module, 4).unwrap());
        match form {
            Form::Fixed => Vec::new(),
            Form::Rrr | Form::ShiftVar => vec![r2, r3, r4],
            Form::ShiftImm => vec![r2, r3, Operand::Immediate(Expr::Integer(5))],
            Form::ShiftMask => vec![r2, r3, r4, Operand::Immediate(Expr::Integer(7))],
            Form::Mrgb => vec![r2, r3, r4, Operand::Immediate(Expr::Integer(9))],
            Form::Ram => vec![
                r2,
                r3,
                Operand::Immediate(Expr::Integer(4)),
                Operand::Immediate(Expr::Integer(8)),
                Operand::Immediate(Expr::Integer(12)),
            ],
            Form::RegRs | Form::CpRt => vec![r2],
            Form::Jalr | Form::PseudoRdRt | Form::CpRtRd | Form::CpRdRt => vec![r2, r3],
            Form::Imm3 => vec![r2, r3, Operand::Immediate(Expr::Integer(0x2468))],
            Form::Imm2Rt => vec![r2, Operand::Immediate(Expr::Integer(0x1357))],
            Form::Mem { .. } => vec![
                r2,
                Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, 4).unwrap()),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(-16)),
                }),
            ],
            Form::Br2 => vec![r2, r3, Operand::Expression(Expr::Integer(-8))],
            Form::Bbi => vec![
                r2,
                Operand::Immediate(Expr::Integer(15)),
                Operand::Expression(Expr::Integer(12)),
            ],
            Form::Br1 => vec![r2, Operand::Expression(Expr::Integer(16))],
            Form::Br0 => vec![Operand::Expression(Expr::Integer(-4))],
            Form::Jump16 => vec![Operand::Expression(Expr::Integer(0x100))],
            Form::CpPktImm => vec![
                r2,
                Operand::Immediate(Expr::Integer(100)),
                Operand::Immediate(Expr::Integer(25)),
            ],
        }
    }

    #[test]
    fn metadata_and_smoke_table_are_consistent() {
        let b = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Iq2000);
        assert_eq!(Backend.family(), IsaFamily::Iq2000);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);
        const { assert!(INSTRUCTION_FORMS > 1) };
        assert_eq!(INSTRUCTIONS.len(), 3);
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Iq2000));
        assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn roundtrips_every_defined_instruction_without_cached_bytes() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Iq2000));
        for def in DEFS {
            let sym = module.intern(def.mnemonic).unwrap();
            let mut insn = Instruction::new(0, sym);
            insn.operands = sample_operands(&mut module, def.form);
            let bytes = b.encode_instruction(&module, &insn).unwrap();
            assert_eq!(bytes.len(), 4);
            let (mut decoded, consumed) =
                b.decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(consumed, 4);
            if !def.alias {
                assert_eq!(module.resolve(decoded.mnemonic).unwrap(), def.mnemonic);
            }
            assert!(decoded.encoding.as_ref().unwrap().canonical);
            assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
            decoded.encoding = None;
            assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
        }
    }

    #[test]
    fn resolves_register_names_and_preserves_unallocated_patterns() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Iq2000));
        for (name, idx) in [("%0", 0_u32), ("r7", 7), ("R31", 31)] {
            let mut insn = Instruction::new(0, module.intern("jr").unwrap());
            insn.operands.push(Operand::Register(Register {
                name: module.intern(name).unwrap(),
                class: None,
                index: None,
            }));
            let expected = (0x0000_0008_u32 | (idx << 21)).to_be_bytes();
            assert_eq!(b.encode_instruction(&module, &insn).unwrap(), expected);
        }

        // Memory without displacement defaults to 0
        let mut lw = Instruction::new(0, module.intern("lw").unwrap());
        lw.operands = vec![
            Operand::Register(make_reg(&mut module, 1).unwrap()),
            Operand::Memory(MemoryOperand {
                base: Some(make_reg(&mut module, 2).unwrap()),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ];
        assert_eq!(
            b.encode_instruction(&module, &lw).unwrap(),
            0x8C41_0000_u32.to_be_bytes()
        );

        // Odd rt on ldw falls back to insn32; unallocated opcodes fall back to insn32
        for word in [0xC001_0000_u32, 0x8800_0000, 0xD000_0000] {
            let raw = word.to_be_bytes();
            let (mut insn, consumed) = b.decode_instruction(&mut module, &raw).unwrap().unwrap();
            assert_eq!(consumed, 4);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn32");
            assert!(!insn.encoding.as_ref().unwrap().canonical);
            insn.encoding = None;
            assert_eq!(b.encode_instruction(&module, &insn).unwrap(), raw);
        }

        // Trailing bytes fall back to insn8
        let (mut insn, consumed) = b.decode_instruction(&mut module, &[0x55]).unwrap().unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
        insn.encoding = None;
        assert_eq!(b.encode_instruction(&module, &insn).unwrap(), [0x55]);

        // Unresolved symbolic branch targets emit 0x0000 in bits[15:0]
        let sym = module.intern("stratum_target").unwrap();
        let mut beq = Instruction::new(0, module.intern("beq").unwrap());
        beq.operands = vec![
            Operand::Register(make_reg(&mut module, 1).unwrap()),
            Operand::Register(make_reg(&mut module, 2).unwrap()),
            Operand::Expression(Expr::Symbol(sym)),
        ];
        assert_eq!(
            b.encode_instruction(&module, &beq).unwrap(),
            [0x10, 0x22, 0x00, 0x00]
        );
    }

    #[test]
    fn rejects_invalid_forms_operands_and_ranges() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Iq2000));
        let r1 = Operand::Register(make_reg(&mut module, 1).unwrap());
        let imm0 = Operand::Immediate(Expr::Integer(0));

        let check_err = |module: &mut AsmModule, mnem: &str, ops: Vec<Operand>| {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops;
            assert!(b.encode_instruction(module, &insn).is_err(), "{mnem}");
        };

        check_err(&mut module, "unknown", vec![]);
        check_err(&mut module, "nop", vec![imm0]);
        check_err(&mut module, "add", vec![r1.clone()]);
        check_err(&mut module, "sll", vec![r1.clone()]);
        check_err(&mut module, "sllv", vec![r1.clone()]);
        check_err(&mut module, "slmv", vec![r1.clone()]);
        check_err(&mut module, "mrgb", vec![r1.clone()]);
        check_err(&mut module, "ram", vec![r1.clone()]);
        check_err(&mut module, "jr", vec![]);
        check_err(&mut module, "jalr", vec![r1.clone()]);
        check_err(&mut module, "move", vec![r1.clone()]);
        check_err(&mut module, "addi", vec![r1.clone()]);
        check_err(&mut module, "lui", vec![r1.clone()]);
        check_err(&mut module, "lw", vec![r1.clone()]);
        check_err(&mut module, "beq", vec![r1.clone()]);
        check_err(&mut module, "bbi", vec![r1.clone()]);
        check_err(&mut module, "bltz", vec![r1.clone()]);
        check_err(&mut module, "bc0f", vec![]);
        check_err(&mut module, "j", vec![]);
        check_err(&mut module, "mfc0", vec![r1.clone()]);
        check_err(&mut module, "luulck", vec![]);
        check_err(&mut module, "wbr1", vec![r1]);
        check_err(&mut module, "insn32", vec![]);
        check_err(
            &mut module,
            "insn32",
            vec![Operand::Immediate(Expr::Integer(-1))],
        );
        check_err(&mut module, "insn8", vec![]);
        check_err(
            &mut module,
            "insn8",
            vec![Operand::Immediate(Expr::Integer(256))],
        );
    }

    #[test]
    fn rejects_invalid_memory_register_and_range_operands() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Iq2000));
        let r1 = Operand::Register(make_reg(&mut module, 1).unwrap());
        let r2 = Operand::Register(make_reg(&mut module, 2).unwrap());
        let imm0 = Operand::Immediate(Expr::Integer(0));
        let mem_no_base = Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: None,
        });
        let mem_bad_disp = Operand::Memory(MemoryOperand {
            base: Some(make_reg(&mut module, 2).unwrap()),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(module.intern("sym").unwrap())),
        });
        let check_err = |module: &mut AsmModule, mnem: &str, ops: Vec<Operand>| {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops;
            assert!(b.encode_instruction(module, &insn).is_err(), "{mnem}");
        };

        // Odd register on ldw, bad memory operands
        let valid_mem = Operand::Memory(MemoryOperand {
            base: Some(make_reg(&mut module, 2).unwrap()),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        });
        check_err(&mut module, "ldw", vec![r1.clone(), valid_mem]);
        check_err(&mut module, "lw", vec![r2.clone(), imm0.clone()]);
        check_err(&mut module, "lw", vec![r2.clone(), mem_no_base]);
        check_err(&mut module, "lw", vec![r2.clone(), mem_bad_disp]);
        let mem_oor = Operand::Memory(MemoryOperand {
            base: Some(make_reg(&mut module, 2).unwrap()),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(40_000)),
        });
        check_err(&mut module, "lw", vec![r2.clone(), mem_oor]);

        // Register & immediate range errors
        let bad_idx = Operand::Register(Register {
            name: module.intern("%32").unwrap(),
            class: None,
            index: Some(32),
        });
        let bad_name = Operand::Register(Register {
            name: module.intern("%sp").unwrap(),
            class: None,
            index: None,
        });
        check_err(&mut module, "jr", vec![bad_idx]);
        check_err(&mut module, "jr", vec![bad_name]);
        check_err(&mut module, "jr", vec![imm0]);
        check_err(&mut module, "j", vec![r1.clone()]);
        check_err(&mut module, "j", vec![Operand::Immediate(Expr::Integer(3))]);
        check_err(
            &mut module,
            "j",
            vec![Operand::Immediate(Expr::Integer(0x4_0000))],
        );
        check_err(
            &mut module,
            "bc0f",
            vec![Operand::Immediate(Expr::Integer(2))],
        );
        check_err(
            &mut module,
            "bc0f",
            vec![Operand::Immediate(Expr::Integer(131_072))],
        );
        check_err(
            &mut module,
            "lui",
            vec![r1.clone(), Operand::Immediate(Expr::Integer(70_000))],
        );
        check_err(
            &mut module,
            "sll",
            vec![
                r1.clone(),
                r2.clone(),
                Operand::Immediate(Expr::Integer(32)),
            ],
        );
        check_err(
            &mut module,
            "sll",
            vec![r1, r2, Operand::Immediate(Expr::Integer(-1))],
        );
    }
}

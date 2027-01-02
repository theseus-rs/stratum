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
use stratum_oir::Endianness;

const ALIASES: &[&str] = &[
    "mcore",
    "mcorele",
    "mcorebe",
    "mcoreeb",
    "mcore-elf",
    "mcore-pe",
    "mcore-unknown-elf",
    "mcore-unknown-pe",
];
const RAW_FORMS: usize = 2;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Motorola M*CORE neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Fixed 16-bit bi-endian M-CORE ISA: system/trap, single-register, quad/multiple memory, two-register ALU/shift/multiply, control-register/PSR, 5-bit and 7-bit immediate/bit-mask, PC-relative literal/indirect jump, scaled load/store, branch/loopt, and raw preservation fallback",
    },
    TableProvenance {
        source: "Stratum first-party M-CORE backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Independent clean-room Rust encoder and decoder with cache-free round-trip verification",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory", "mask"];

const FEATURES: &[&str] = &[
    "base",
    "little-endian",
    "big-endian",
    "memory",
    "branch",
    "system",
    "raw",
];

/// Total number of declared M-CORE instruction forms (structured forms plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x1200,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x12],
        big: Some(&[0x12, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "bkpt",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x00CF,
        mnemonic: "rts",
        operands: &[],
        little: &[0xCF, 0x00],
        big: Some(&[0x00, 0xCF]),
    },
];

/// Metadata for the structured M-CORE backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mcore,
    aliases: ALIASES,
    modes: &["mcorele", "mcorebe"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// M-CORE structured encoder and decoder backend.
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
        IsaFamily::Mcore
    }

    /// Returns the total declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the M-CORE backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

fn is_big_endian(module: &AsmModule) -> bool {
    if let Some(spec) = module.target().spec {
        return spec.endian == Endianness::Big;
    }
    module
        .target()
        .mode
        .and_then(|sym| module.resolve(sym).ok())
        .is_some_and(|mode| {
            mode.eq_ignore_ascii_case("mcorebe") || mode.eq_ignore_ascii_case("mcoreeb")
        })
}

fn encode_u16(word: u16, big_endian: bool) -> Vec<u8> {
    if big_endian {
        word.to_be_bytes().to_vec()
    } else {
        word.to_le_bytes().to_vec()
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let big = is_big_endian(module);
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if matches!(
            mnemonic,
            "insn16" | "insn" | ".insn" | ".short" | ".hword" | ".word"
        ) {
            let word = expect_single_u16(&instruction.operands)?;
            return Ok(encode_u16(word, big));
        }
        if matches!(mnemonic, "insn8" | ".byte") {
            let byte = expect_single_u8(&instruction.operands)?;
            return Ok(vec![byte]);
        }
        let def = find_def(mnemonic).ok_or(Error::Unsupported("mcore instruction"))?;
        if let Some(bytes) = try_encode_literal_pool(module, def, &instruction.operands, big)? {
            return Ok(bytes);
        }
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(encode_u16(word, big))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        let Some([b0, b1]) = bytes.get(..2).and_then(|s| <[u8; 2]>::try_from(s).ok()) else {
            let byte = *bytes.first().ok_or(Error::Malformed("mcore byte"))?;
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
        let raw = [b0, b1];
        let word = if is_big_endian(module) {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        };
        if let Some(def) = decode_def(word) {
            let ops = decode_operands(module, def, word)?;
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(u32::from(def.base), mnemonic);
            instruction.operands = ops;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 2)));
        }

        let mnemonic = module.intern("insn16")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 2)))
    }
}

/// Returns the M-CORE backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed,
    Trap,
    RegRx,
    Ldq,
    Stq,
    LdmStm,
    Xtrb,
    DivR1,
    Reg2,
    Rolc,
    CtrlReg,
    Psr,
    Imm5Plus1,
    Imm5Zero,
    Imm5NonZero,
    Bmaski,
    Bgeni,
    Cmplei,
    Rori,
    MaskBit { target: u16, is_bgeni: bool },
    Movi,
    PcRel0,
    Lrw,
    Mem { scale: u32 },
    Branch11,
    Loopt,
}

impl Form {
    const fn fixed_mask(self) -> u16 {
        match self {
            Self::Fixed => 0xFFFF,
            Self::Trap => 0xFFFC,
            Self::RegRx | Self::Ldq | Self::Stq | Self::LdmStm | Self::Xtrb | Self::DivR1 => 0xFFF0,
            Self::Reg2 | Self::Rolc | Self::PcRel0 | Self::Loopt => 0xFF00,
            Self::CtrlReg
            | Self::Imm5Plus1
            | Self::Imm5Zero
            | Self::Imm5NonZero
            | Self::Bmaski
            | Self::Bgeni
            | Self::Cmplei
            | Self::Rori
            | Self::MaskBit { .. } => 0xFE00,
            Self::Psr => 0xFFF8,
            Self::Movi | Self::Branch11 => 0xF800,
            Self::Lrw | Self::Mem { .. } => 0xF000,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    base: u16,
    form: Form,
    alias: bool,
}

macro_rules! def {
    ($m:expr, $b:expr, $f:expr $(,)?) => {
        Def {
            mnemonic: $m,
            base: $b,
            form: $f,
            alias: false,
        }
    };
}

macro_rules! alias_def {
    ($m:expr, $b:expr, $f:expr $(,)?) => {
        Def {
            mnemonic: $m,
            base: $b,
            form: $f,
            alias: true,
        }
    };
}

const DEFS: &[Def] = &[
    // Zero-operand & fixed aliases placed before their parent encodings
    def!("bkpt", 0x0000, Form::Fixed),
    def!("sync", 0x0001, Form::Fixed),
    def!("rte", 0x0002, Form::Fixed),
    alias_def!("rfe", 0x0002, Form::Fixed),
    def!("rfi", 0x0003, Form::Fixed),
    def!("stop", 0x0004, Form::Fixed),
    def!("wait", 0x0005, Form::Fixed),
    def!("doze", 0x0006, Form::Fixed),
    def!("idly4", 0x0007, Form::Fixed),
    def!("trap", 0x0008, Form::Trap),
    def!("rts", 0x00CF, Form::Fixed),
    def!("setc", 0x0C00, Form::Fixed),
    def!("clrc", 0x0F00, Form::Fixed),
    def!("nop", 0x1200, Form::Fixed),
    // PSR operations (0x11F0..0x11FF) placed before mfcr (0x1000..0x11FF)
    def!("psrclr", 0x11F0, Form::Psr),
    def!("psrset", 0x11F8, Form::Psr),
    // divu / divs (0x2C10 / 0x3210) placed before bmaski / bgeni
    def!("divu", 0x2C10, Form::DivR1),
    def!("divs", 0x3210, Form::DivR1),
    // xsr / asrc / lslc / lsrc (imm5 = 0) placed before rotli / asri / lsli / lsri
    def!("xsr", 0x3800, Form::RegRx),
    def!("asrc", 0x3A00, Form::RegRx),
    def!("lslc", 0x3C00, Form::RegRx),
    def!("lsrc", 0x3E00, Form::RegRx),
    // Single-register & quad/multiple memory
    def!("mvc", 0x0020, Form::RegRx),
    def!("mvcv", 0x0030, Form::RegRx),
    def!("ldq", 0x0040, Form::Ldq),
    def!("stq", 0x0050, Form::Stq),
    def!("ldm", 0x0060, Form::LdmStm),
    def!("stm", 0x0070, Form::LdmStm),
    def!("dect", 0x0080, Form::RegRx),
    def!("decf", 0x0090, Form::RegRx),
    def!("inct", 0x00A0, Form::RegRx),
    def!("incf", 0x00B0, Form::RegRx),
    def!("jmp", 0x00C0, Form::RegRx),
    def!("jsr", 0x00D0, Form::RegRx),
    def!("ff1", 0x00E0, Form::RegRx),
    def!("brev", 0x00F0, Form::RegRx),
    def!("xtrb3", 0x0100, Form::Xtrb),
    def!("xtrb2", 0x0110, Form::Xtrb),
    def!("xtrb1", 0x0120, Form::Xtrb),
    def!("xtrb0", 0x0130, Form::Xtrb),
    def!("zextb", 0x0140, Form::RegRx),
    def!("sextb", 0x0150, Form::RegRx),
    def!("zexth", 0x0160, Form::RegRx),
    def!("sexth", 0x0170, Form::RegRx),
    def!("declt", 0x0180, Form::RegRx),
    def!("tstnbz", 0x0190, Form::RegRx),
    def!("decgt", 0x01A0, Form::RegRx),
    def!("decne", 0x01B0, Form::RegRx),
    def!("clrt", 0x01C0, Form::RegRx),
    def!("clrf", 0x01D0, Form::RegRx),
    def!("abs", 0x01E0, Form::RegRx),
    def!("not", 0x01F0, Form::RegRx),
    // Single-register aliases on imm5 instructions
    alias_def!("tstle", 0x2200, Form::RegRx),
    alias_def!("neg", 0x2800, Form::RegRx),
    alias_def!("tstne", 0x2A00, Form::RegRx),
    alias_def!("tstlt", 0x37F0, Form::RegRx),
    // Two-register ALU, shift, multiply, move
    def!("movt", 0x0200, Form::Reg2),
    def!("mult", 0x0300, Form::Reg2),
    def!("subu", 0x0500, Form::Reg2),
    alias_def!("sub", 0x0500, Form::Reg2),
    def!("addc", 0x0600, Form::Reg2),
    alias_def!("rolc", 0x0600, Form::Rolc),
    alias_def!("rotlc", 0x0600, Form::Rolc),
    def!("subc", 0x0700, Form::Reg2),
    def!("movf", 0x0A00, Form::Reg2),
    def!("lsr", 0x0B00, Form::Reg2),
    def!("cmphs", 0x0C00, Form::Reg2),
    def!("cmplt", 0x0D00, Form::Reg2),
    def!("tst", 0x0E00, Form::Reg2),
    def!("cmpne", 0x0F00, Form::Reg2),
    def!("mov", 0x1200, Form::Reg2),
    def!("bgenr", 0x1300, Form::Reg2),
    def!("rsub", 0x1400, Form::Reg2),
    def!("ixw", 0x1500, Form::Reg2),
    def!("and", 0x1600, Form::Reg2),
    def!("xor", 0x1700, Form::Reg2),
    def!("asr", 0x1A00, Form::Reg2),
    def!("lsl", 0x1B00, Form::Reg2),
    def!("addu", 0x1C00, Form::Reg2),
    alias_def!("add", 0x1C00, Form::Reg2),
    def!("ixh", 0x1D00, Form::Reg2),
    def!("or", 0x1E00, Form::Reg2),
    def!("andn", 0x1F00, Form::Reg2),
    def!("mulsh", 0x6800, Form::Reg2),
    alias_def!("muls.h", 0x6800, Form::Reg2),
    // Control register transfers
    def!("mfcr", 0x1000, Form::CtrlReg),
    def!("mtcr", 0x1800, Form::CtrlReg),
    // Register + 5-bit immediate
    def!("addi", 0x2000, Form::Imm5Plus1),
    def!("cmplti", 0x2200, Form::Imm5Plus1),
    alias_def!("cmplei", 0x2200, Form::Cmplei),
    def!("subi", 0x2400, Form::Imm5Plus1),
    def!("rsubi", 0x2800, Form::Imm5Zero),
    def!("cmpnei", 0x2A00, Form::Imm5Zero),
    def!("bmaski", 0x2C00, Form::Bmaski),
    def!("andi", 0x2E00, Form::Imm5Zero),
    def!("bclri", 0x3000, Form::Imm5Zero),
    alias_def!(
        "mclri",
        0x3000,
        Form::MaskBit {
            target: 0x3000,
            is_bgeni: false,
        },
    ),
    def!("bgeni", 0x3200, Form::Bgeni),
    alias_def!(
        "mgeni",
        0x3200,
        Form::MaskBit {
            target: 0x3200,
            is_bgeni: true,
        },
    ),
    def!("bseti", 0x3400, Form::Imm5Zero),
    alias_def!(
        "mseti",
        0x3400,
        Form::MaskBit {
            target: 0x3400,
            is_bgeni: false,
        },
    ),
    def!("btsti", 0x3600, Form::Imm5Zero),
    alias_def!(
        "mtsti",
        0x3600,
        Form::MaskBit {
            target: 0x3600,
            is_bgeni: false,
        },
    ),
    def!("rotli", 0x3800, Form::Imm5NonZero),
    alias_def!("rori", 0x3800, Form::Rori),
    alias_def!("rotri", 0x3800, Form::Rori),
    def!("asri", 0x3A00, Form::Imm5NonZero),
    def!("lsli", 0x3C00, Form::Imm5NonZero),
    def!("lsri", 0x3E00, Form::Imm5NonZero),
    // Move 7-bit immediate
    def!("movi", 0x6000, Form::Movi),
    // PC-relative literal load & indirect jump/call (jmpi/jsri placed before lrw)
    def!("jmpi", 0x7000, Form::PcRel0),
    def!("jsri", 0x7F00, Form::PcRel0),
    alias_def!("jbsr", 0x7F00, Form::PcRel0),
    def!("lrw", 0x7000, Form::Lrw),
    // Scaled-displacement load / store
    def!("ld.w", 0x8000, Form::Mem { scale: 2 }),
    alias_def!("ldw", 0x8000, Form::Mem { scale: 2 }),
    alias_def!("ld", 0x8000, Form::Mem { scale: 2 }),
    def!("st.w", 0x9000, Form::Mem { scale: 2 }),
    alias_def!("stw", 0x9000, Form::Mem { scale: 2 }),
    alias_def!("st", 0x9000, Form::Mem { scale: 2 }),
    def!("ld.b", 0xA000, Form::Mem { scale: 0 }),
    alias_def!("ldb", 0xA000, Form::Mem { scale: 0 }),
    def!("st.b", 0xB000, Form::Mem { scale: 0 }),
    alias_def!("stb", 0xB000, Form::Mem { scale: 0 }),
    def!("ld.h", 0xC000, Form::Mem { scale: 1 }),
    alias_def!("ldh", 0xC000, Form::Mem { scale: 1 }),
    def!("st.h", 0xD000, Form::Mem { scale: 1 }),
    alias_def!("sth", 0xD000, Form::Mem { scale: 1 }),
    // Branches & backward loop
    def!("bt", 0xE000, Form::Branch11),
    alias_def!("jbt", 0xE000, Form::Branch11),
    def!("bf", 0xE800, Form::Branch11),
    alias_def!("jbf", 0xE800, Form::Branch11),
    def!("br", 0xF000, Form::Branch11),
    alias_def!("jbr", 0xF000, Form::Branch11),
    def!("bsr", 0xF800, Form::Branch11),
    def!("loopt", 0x0400, Form::Loopt),
];

const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

const CR_NAMES: [&str; 32] = [
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12",
    "cr13", "cr14", "cr15", "cr16", "cr17", "cr18", "cr19", "cr20", "cr21", "cr22", "cr23", "cr24",
    "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
];

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn decode_def(word: u16) -> Option<&'static Def> {
    DEFS.iter().find(|def| {
        if def.alias {
            return false;
        }
        if (word & def.form.fixed_mask()) != def.base {
            return false;
        }
        match def.form {
            Form::Ldq => !matches!(word & 0xF, 4..=7),
            Form::LdmStm => matches!(word & 0xF, 1..=14),
            Form::Bmaski => {
                let imm5 = (word >> 4) & 0x1F;
                imm5 == 0 || imm5 >= 8
            }
            Form::Bgeni => ((word >> 4) & 0x1F) >= 7,
            Form::Lrw => matches!((word >> 8) & 0xF, 1..=14),
            _ => true,
        }
    })
}

fn parse_gpr_name(name: &str) -> Option<u16> {
    if name.eq_ignore_ascii_case("sp") {
        return Some(0);
    }
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let idx: u16 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn parse_cr_name(name: &str) -> Option<u16> {
    const CR_ALIASES: [(&str, u16); 13] = [
        ("psr", 0),
        ("vbr", 1),
        ("epsr", 2),
        ("fpsr", 3),
        ("epc", 4),
        ("fpc", 5),
        ("ss0", 6),
        ("ss1", 7),
        ("ss2", 8),
        ("ss3", 9),
        ("ss4", 10),
        ("gcr", 11),
        ("gsr", 12),
    ];
    if let Some(&(_, idx)) = CR_ALIASES
        .iter()
        .find(|&&(alias, _)| name.eq_ignore_ascii_case(alias))
    {
        return Some(idx);
    }
    let (prefix, digits) = name.split_at_checked(2)?;
    if !prefix.eq_ignore_ascii_case("cr") {
        return None;
    }
    let idx: u16 = digits.parse().ok()?;
    (idx < 32).then_some(idx)
}

fn gpr_index(module: &AsmModule, reg: &Register) -> Result<u16> {
    if let Some(index) = reg.index {
        if index < 16 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("mcore gpr index"));
    }
    let name = module.resolve(reg.name)?;
    parse_gpr_name(name).ok_or(Error::Malformed("unknown mcore gpr"))
}

fn gpr_operand(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected mcore gpr"));
    };
    gpr_index(module, reg)
}

fn cr_operand(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected mcore control register"));
    };
    if let Some(index) = reg.index {
        if index < 32 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("mcore cr index"));
    }
    let name = module.resolve(reg.name)?;
    parse_cr_name(name).ok_or(Error::Malformed("unknown mcore control register"))
}

fn imm_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Malformed("expected mcore immediate")),
    }
}

fn expect_single_u16(operands: &[Operand]) -> Result<u16> {
    let [first] = operands else {
        return Err(Error::Malformed("mcore operand count"));
    };
    u16::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("mcore raw halfword"))
}

fn expect_single_u8(operands: &[Operand]) -> Result<u8> {
    let [first] = operands else {
        return Err(Error::Malformed("mcore operand count"));
    };
    u8::try_from(imm_operand(first)?).map_err(|_| Error::ValueOutOfRange("mcore raw byte"))
}

fn encode_u16_range(value: i128, min: i128, max: i128) -> Result<u16> {
    if value < min || value > max {
        return Err(Error::ValueOutOfRange("mcore immediate"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range checked to fit in u16"
    )]
    Ok(value as u16)
}

fn mask_bit_index(mask: i128) -> Result<u16> {
    let Ok(bits) = u32::try_from(mask) else {
        return Err(Error::ValueOutOfRange("mcore bit mask"));
    };
    if bits == 0 || (bits & (bits - 1)) != 0 {
        return Err(Error::ValueOutOfRange(
            "mcore bit mask must be power of two",
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "trailing_zeros on u32 is 0..=31"
    )]
    Ok(bits.trailing_zeros() as u16)
}

fn encode_bgeni(rx: u16, imm: u16) -> u16 {
    if imm <= 6 {
        0x6000 | ((1_u16 << imm) << 4) | rx
    } else {
        0x3200 | (imm << 4) | rx
    }
}

fn try_encode_literal_pool(
    module: &AsmModule,
    def: &Def,
    operands: &[Operand],
    big_endian: bool,
) -> Result<Option<Vec<u8>>> {
    let (word, imm) = match (def.form, operands) {
        (Form::PcRel0, [Operand::Immediate(Expr::Integer(imm))]) => (def.base | 1, *imm),
        (Form::Lrw, [o0, Operand::Immediate(Expr::Integer(imm))]) => {
            let rz = gpr_operand(module, o0)?;
            if !matches!(rz, 1..=14) {
                return Err(Error::Malformed("lrw destination must be r1..r14"));
            }
            (def.base | (rz << 8) | 1, *imm)
        }
        _ => return Ok(None),
    };
    if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&imm) {
        return Err(Error::ValueOutOfRange("mcore literal pool value"));
    }
    #[expect(
        clippy::cast_sign_loss,
        reason = "range checked and masked to 32-bit unsigned integer"
    )]
    let lit = (imm & 0xFFFF_FFFF) as u32;
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&encode_u16(word, big_endian));
    out.extend_from_slice(&[0x00, 0x00]);
    if big_endian {
        out.extend_from_slice(&lit.to_be_bytes());
    } else {
        out.extend_from_slice(&lit.to_le_bytes());
    }
    Ok(Some(out))
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u16> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("mcore operand count"));
            }
            Ok(def.base)
        }
        Form::Trap => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            Ok(def.base | encode_u16_range(imm_operand(o0)?, 0, 3)?)
        }
        Form::RegRx | Form::Stq => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            Ok(def.base | gpr_operand(module, o0)?)
        }
        Form::Ldq => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            if matches!(rx, 4..=7) {
                return Err(Error::Malformed("ldq base register cannot be r4..r7"));
            }
            Ok(def.base | rx)
        }
        Form::LdmStm => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rf = gpr_operand(module, o0)?;
            if !matches!(rf, 1..=14) {
                return Err(Error::Malformed("ldm/stm first register must be r1..r14"));
            }
            Ok(def.base | rf)
        }
        Form::Xtrb => match operands {
            [o0] => Ok(def.base | gpr_operand(module, o0)?),
            [o0, o1] => {
                if gpr_operand(module, o0)? != 1 {
                    return Err(Error::Malformed("xtrb destination must be r1"));
                }
                Ok(def.base | gpr_operand(module, o1)?)
            }
            _ => Err(Error::Malformed("mcore operand count")),
        },
        Form::DivR1 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            if gpr_operand(module, o1)? != 1 {
                return Err(Error::Malformed("divu/divs second operand must be r1"));
            }
            Ok(def.base | rx)
        }
        Form::Reg2 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let ry = gpr_operand(module, o1)?;
            Ok(def.base | (ry << 4) | rx)
        }
        Form::Rolc => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            if imm_operand(o1)? != 1 {
                return Err(Error::ValueOutOfRange("rolc shift amount must be 1"));
            }
            Ok(def.base | (rx << 4) | rx)
        }
        Form::CtrlReg => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let cr = cr_operand(module, o1)?;
            // All 16 mfcr words for cr31 (0x11F0..=0x11FF) encode psrclr or psrset.
            if cr == 31 && def.mnemonic == "mfcr" {
                return Err(Error::Malformed("mfcr cannot read cr31"));
            }
            Ok(def.base | (cr << 4) | rx)
        }
        Form::Psr => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            Ok(def.base | encode_u16_range(imm_operand(o0)?, 0, 7)?)
        }
        _ => encode_imm_mem_branch(module, def, operands),
    }
}

fn encode_imm_mem_branch(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u16> {
    match def.form {
        Form::Imm5Plus1 => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 1, 32)? - 1;
            Ok(def.base | (imm << 4) | rx)
        }
        Form::Imm5Zero | Form::Cmplei => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 0, 31)?;
            Ok(def.base | (imm << 4) | rx)
        }
        Form::Imm5NonZero => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 1, 31)?;
            Ok(def.base | (imm << 4) | rx)
        }
        Form::Rori => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = 32 - encode_u16_range(imm_operand(o1)?, 1, 31)?;
            Ok(def.base | (imm << 4) | rx)
        }
        Form::Bmaski => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 1, 32)?;
            if imm <= 7 {
                Ok(0x6000 | (((1_u16 << imm) - 1) << 4) | rx)
            } else if imm == 32 {
                Ok(def.base | rx)
            } else {
                Ok(def.base | (imm << 4) | rx)
            }
        }
        Form::Bgeni => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 0, 31)?;
            Ok(encode_bgeni(rx, imm))
        }
        Form::MaskBit { target, is_bgeni } => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let bit = mask_bit_index(imm_operand(o1)?)?;
            if is_bgeni {
                Ok(encode_bgeni(rx, bit))
            } else {
                Ok(target | (bit << 4) | rx)
            }
        }
        Form::Movi => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rx = gpr_operand(module, o0)?;
            let imm = encode_u16_range(imm_operand(o1)?, 0, 127)?;
            Ok(def.base | (imm << 4) | rx)
        }
        Form::Mem { scale } => encode_mem(module, def.base, scale, operands),
        _ => encode_pcrel_and_branch(module, def, operands),
    }
}

fn encode_pcrel_and_branch(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u16> {
    match def.form {
        Form::PcRel0 => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let byte_off = imm_operand(o0)?;
            if (byte_off & 3) != 0 || !(0..=1020).contains(&byte_off) {
                return Err(Error::ValueOutOfRange("mcore pc-relative offset"));
            }
            let disp8 = encode_u16_range(byte_off >> 2, 0, 255)?;
            Ok(def.base | disp8)
        }
        Form::Lrw => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let rz = gpr_operand(module, o0)?;
            if !matches!(rz, 1..=14) {
                return Err(Error::Malformed("lrw destination must be r1..r14"));
            }
            let byte_off = imm_operand(o1)?;
            if (byte_off & 3) != 0 || !(0..=1020).contains(&byte_off) {
                return Err(Error::ValueOutOfRange("mcore lrw offset"));
            }
            let disp8 = encode_u16_range(byte_off >> 2, 0, 255)?;
            Ok(def.base | (rz << 8) | disp8)
        }
        Form::Branch11 => {
            let [o0] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let disp = imm_operand(o0)?;
            if (disp & 1) != 0 || !(-2048..=2046).contains(&disp) {
                return Err(Error::ValueOutOfRange("mcore branch displacement"));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range checked to 11-bit signed halfword displacement"
            )]
            let simm11 = ((disp >> 1) as u16) & 0x7FF;
            Ok(def.base | simm11)
        }
        _ => {
            let [o0, o1] = operands else {
                return Err(Error::Malformed("mcore operand count"));
            };
            let ry = gpr_operand(module, o0)?;
            let disp = imm_operand(o1)?;
            if (disp & 1) != 0 || !(-32..=-2).contains(&disp) {
                return Err(Error::ValueOutOfRange("mcore loopt backward displacement"));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range checked to -16..=-1 halfword displacement"
            )]
            let disp4 = ((disp >> 1) as u16) & 0xF;
            Ok(def.base | (ry << 4) | disp4)
        }
    }
}

fn encode_mem(module: &AsmModule, base_word: u16, scale: u32, operands: &[Operand]) -> Result<u16> {
    let [o0, o1] = operands else {
        return Err(Error::Malformed("mcore operand count"));
    };
    let rz = gpr_operand(module, o0)?;
    let Operand::Memory(mem) = o1 else {
        return Err(Error::Malformed("expected mcore memory operand"));
    };
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Malformed("missing mcore base register"))?;
    let rx = gpr_index(module, base)?;
    let disp = match &mem.displacement {
        None => 0,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Malformed("non-integer mcore displacement")),
    };
    let step = 1_i128 << scale;
    let max = 15 * step;
    if disp < 0 || disp > max || (disp & (step - 1)) != 0 {
        return Err(Error::ValueOutOfRange("mcore scaled memory displacement"));
    }
    let imm4 = encode_u16_range(disp >> scale, 0, 15)?;
    Ok(base_word | (rz << 8) | (imm4 << 4) | rx)
}

fn make_gpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name = *REG_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("mcore gpr"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    })
}

fn make_cr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name = *CR_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("mcore cr"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("cr")?),
        index: Some(idx),
    })
}

fn decode_operands(module: &mut AsmModule, def: &Def, word: u16) -> Result<Vec<Operand>> {
    let rx = word & 0xF;
    let ry = (word >> 4) & 0xF;
    let imm5 = (word >> 4) & 0x1F;
    match def.form {
        Form::Trap => Ok(vec![Operand::Immediate(Expr::Integer(i128::from(
            word & 0x3,
        )))]),
        Form::RegRx | Form::Ldq | Form::Stq | Form::LdmStm | Form::Xtrb => {
            Ok(vec![Operand::Register(make_gpr(module, rx)?)])
        }
        Form::DivR1 => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Register(make_gpr(module, 1)?),
        ]),
        Form::Reg2 => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Register(make_gpr(module, ry)?),
        ]),
        Form::CtrlReg => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Register(make_cr(module, imm5)?),
        ]),
        Form::Psr => Ok(vec![Operand::Immediate(Expr::Integer(i128::from(
            word & 0x7,
        )))]),
        Form::Imm5Plus1 => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Immediate(Expr::Integer(i128::from(imm5 + 1))),
        ]),
        Form::Imm5Zero | Form::Imm5NonZero | Form::Bgeni => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Immediate(Expr::Integer(i128::from(imm5))),
        ]),
        Form::Bmaski => {
            let value = if imm5 == 0 { 32 } else { i128::from(imm5) };
            Ok(vec![
                Operand::Register(make_gpr(module, rx)?),
                Operand::Immediate(Expr::Integer(value)),
            ])
        }
        Form::Movi => Ok(vec![
            Operand::Register(make_gpr(module, rx)?),
            Operand::Immediate(Expr::Integer(i128::from((word >> 4) & 0x7F))),
        ]),
        Form::PcRel0 => Ok(vec![Operand::Expression(Expr::Integer(
            i128::from(word & 0xFF) << 2,
        ))]),
        Form::Lrw => Ok(vec![
            Operand::Register(make_gpr(module, (word >> 8) & 0xF)?),
            Operand::Expression(Expr::Integer(i128::from(word & 0xFF) << 2)),
        ]),
        Form::Mem { scale } => {
            let rz = (word >> 8) & 0xF;
            let disp = i128::from(ry) << scale;
            Ok(vec![
                Operand::Register(make_gpr(module, rz)?),
                Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, rx)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(disp)),
                }),
            ])
        }
        Form::Branch11 => {
            let raw = word & 0x7FF;
            let signed = if (raw & 0x400) != 0 {
                i128::from(raw) - 0x800
            } else {
                i128::from(raw)
            };
            Ok(vec![Operand::Expression(Expr::Integer(signed << 1))])
        }
        Form::Loopt => {
            let signed = i128::from(rx) - 16;
            Ok(vec![
                Operand::Register(make_gpr(module, ry)?),
                Operand::Expression(Expr::Integer(signed << 1)),
            ])
        }
        Form::Fixed | Form::Rolc | Form::Cmplei | Form::Rori | Form::MaskBit { .. } => {
            Ok(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_asm::AsmTarget;
    use stratum_oir::TargetSpec;

    fn sample_operands(module: &mut AsmModule, def: &Def) -> Vec<Operand> {
        let r2 = Operand::Register(make_gpr(module, 2).unwrap());
        let r3 = Operand::Register(make_gpr(module, 3).unwrap());
        let r1 = Operand::Register(make_gpr(module, 1).unwrap());
        match def.form {
            Form::Fixed => Vec::new(),
            Form::Trap => vec![Operand::Immediate(Expr::Integer(3))],
            Form::RegRx | Form::Ldq | Form::Stq | Form::LdmStm | Form::Xtrb => vec![r2],
            Form::DivR1 => vec![r2, r1],
            Form::Reg2 => vec![r2, r3],
            Form::Rolc => vec![r2, Operand::Immediate(Expr::Integer(1))],
            Form::CtrlReg => vec![r2, Operand::Register(make_cr(module, 5).unwrap())],
            Form::Psr => vec![Operand::Immediate(Expr::Integer(5))],
            Form::Imm5Plus1 => vec![r2, Operand::Immediate(Expr::Integer(16))],
            Form::Imm5Zero | Form::Cmplei | Form::Bmaski | Form::Bgeni => {
                vec![r2, Operand::Immediate(Expr::Integer(12))]
            }
            Form::Imm5NonZero | Form::Rori => vec![r2, Operand::Immediate(Expr::Integer(9))],
            Form::MaskBit { .. } => vec![r2, Operand::Immediate(Expr::Integer(1 << 12))],
            Form::Movi => vec![r2, Operand::Immediate(Expr::Integer(77))],
            Form::PcRel0 => vec![Operand::Expression(Expr::Integer(24))],
            Form::Lrw => vec![r2, Operand::Expression(Expr::Integer(28))],
            Form::Mem { scale } => vec![
                r2,
                Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, 3).unwrap()),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(3 << scale)),
                }),
            ],
            Form::Branch11 => vec![Operand::Expression(Expr::Integer(-8))],
            Form::Loopt => vec![r2, Operand::Expression(Expr::Integer(-6))],
        }
    }

    #[test]
    fn metadata_and_smoke_table_are_consistent() {
        let b = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Mcore);
        assert_eq!(Backend.family(), IsaFamily::Mcore);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);
        const { assert!(INSTRUCTION_FORMS > 1) };
        assert_eq!(INSTRUCTIONS.len(), 3);
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcore));
        assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn roundtrips_every_defined_instruction_in_little_and_big_endian() {
        let b = backend();
        for spec in [TargetSpec::mcore(), TargetSpec::mcore_be()] {
            let mut module = AsmModule::from_target_spec(spec);
            for def in DEFS {
                let sym = module.intern(def.mnemonic).unwrap();
                let mut insn = Instruction::new(0, sym);
                insn.operands = sample_operands(&mut module, def);
                let bytes = b.encode_instruction(&module, &insn).unwrap();
                assert_eq!(bytes.len(), 2);
                let (mut decoded, consumed) =
                    b.decode_instruction(&mut module, &bytes).unwrap().unwrap();
                assert_eq!(consumed, 2);
                if !def.alias {
                    assert_eq!(module.resolve(decoded.mnemonic).unwrap(), def.mnemonic);
                }
                assert!(decoded.encoding.as_ref().unwrap().canonical);
                assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
                decoded.encoding = None;
                assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
            }
        }
    }

    #[test]
    fn mfcr_cr31_words_are_exclusively_psr_operations() {
        let b = backend();
        for spec in [TargetSpec::mcore(), TargetSpec::mcore_be()] {
            let mut module = AsmModule::from_target_spec(spec);
            for rx in 0..16 {
                let gpr = Operand::Register(make_gpr(&mut module, rx).unwrap());
                let cr31 = make_cr(&mut module, 31).unwrap();
                let mut mfcr = Instruction::new(0, module.intern("mfcr").unwrap());
                for index in [Some(31), None] {
                    let cr = Register { index, ..cr31 };
                    mfcr.operands = vec![gpr.clone(), Operand::Register(cr)];
                    assert!(
                        b.encode_instruction(&module, &mfcr).is_err(),
                        "mfcr r{rx},cr31 (index {index:?})"
                    );
                }

                let psr = if rx < 8 { "psrclr" } else { "psrset" };
                let flags = Operand::Immediate(Expr::Integer(i128::from(rx & 7)));
                let cr30 = Operand::Register(make_cr(&mut module, 30).unwrap());
                for (word, mnemonic, operands) in [
                    (0x11F0 | rx, psr, vec![flags]),
                    (0x11E0 | rx, "mfcr", vec![gpr.clone(), cr30]),
                    (0x19F0 | rx, "mtcr", vec![gpr, Operand::Register(cr31)]),
                ] {
                    let bytes = if spec.endian == Endianness::Big {
                        word.to_be_bytes()
                    } else {
                        word.to_le_bytes()
                    };
                    let (mut decoded, consumed) =
                        b.decode_instruction(&mut module, &bytes).unwrap().unwrap();
                    assert_eq!(consumed, 2);
                    assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnemonic);
                    assert_eq!(decoded.operands, operands);
                    decoded.encoding = None;
                    assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);
                }
            }
        }
    }

    #[test]
    fn exercises_special_lowerings_aliases_mode_endianness_and_raw_fallback() {
        let b = backend();
        // Mode-based big-endian detection without TargetSpec
        let mut be_mode = AsmModule::new(AsmTarget::new(IsaFamily::Mcore));
        let mode = be_mode.intern("mcorebe").unwrap();
        be_mode.target_mut().mode = Some(mode);
        let nop_sym = be_mode.intern("nop").unwrap();
        assert_eq!(
            b.encode_instruction(&be_mode, &Instruction::new(0, nop_sym))
                .unwrap(),
            [0x12, 0x00]
        );

        let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
        let r3 = Operand::Register(make_gpr(&mut module, 3).unwrap());
        let r1 = Operand::Register(make_gpr(&mut module, 1).unwrap());

        // bmaski special values: 1..=7 -> movi, 32 -> imm5=0
        let mut insn = Instruction::new(0, module.intern("bmaski").unwrap());
        insn.operands = vec![r3.clone(), Operand::Immediate(Expr::Integer(4))];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x60F3_u16.to_le_bytes()
        );
        insn.operands = vec![r3.clone(), Operand::Immediate(Expr::Integer(32))];
        let bmaski32 = b.encode_instruction(&module, &insn).unwrap();
        assert_eq!(bmaski32, 0x2C03_u16.to_le_bytes());
        let (mut dec, _) = b
            .decode_instruction(&mut module, &bmaski32)
            .unwrap()
            .unwrap();
        dec.encoding = None;
        assert_eq!(b.encode_instruction(&module, &dec).unwrap(), bmaski32);

        // bgeni / mgeni 0..=6 -> movi
        insn = Instruction::new(0, module.intern("bgeni").unwrap());
        insn.operands = vec![r3.clone(), Operand::Immediate(Expr::Integer(3))];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x6083_u16.to_le_bytes()
        );
        insn = Instruction::new(0, module.intern("mgeni").unwrap());
        insn.operands = vec![r3.clone(), Operand::Immediate(Expr::Integer(64))];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x6403_u16.to_le_bytes()
        );

        // xtrb with explicit r1
        insn = Instruction::new(0, module.intern("xtrb0").unwrap());
        insn.operands = vec![r1, r3];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x0133_u16.to_le_bytes()
        );

        // Positive branch displacement decode path
        insn = Instruction::new(0, module.intern("br").unwrap());
        insn.operands = vec![Operand::Expression(Expr::Integer(10))];
        let br_bytes = b.encode_instruction(&module, &insn).unwrap();
        let (mut dec, _) = b
            .decode_instruction(&mut module, &br_bytes)
            .unwrap()
            .unwrap();
        dec.encoding = None;
        assert_eq!(b.encode_instruction(&module, &dec).unwrap(), br_bytes);
    }

    #[test]
    fn resolves_aliases_and_preserves_unallocated_mcore_patterns() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
        let r3 = Operand::Register(make_gpr(&mut module, 3).unwrap());
        // Memory without displacement defaults to 0
        let mut insn = Instruction::new(0, module.intern("ld.w").unwrap());
        insn.operands = vec![
            r3,
            Operand::Memory(MemoryOperand {
                base: Some(make_gpr(&mut module, 2).unwrap()),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x8302_u16.to_le_bytes()
        );

        // Named GPR/CR resolution (sp, psr..gsr, cr15)
        for (cr_alias, idx) in [
            ("psr", 0_u16),
            ("vbr", 1),
            ("epsr", 2),
            ("fpsr", 3),
            ("epc", 4),
            ("fpc", 5),
            ("ss0", 6),
            ("ss1", 7),
            ("ss2", 8),
            ("ss3", 9),
            ("ss4", 10),
            ("gcr", 11),
            ("gsr", 12),
            ("cr15", 15),
        ] {
            let mut mf = Instruction::new(0, module.intern("mfcr").unwrap());
            let gpr_name = if idx == 0 { "sp" } else { "r3" };
            let gpr_num = if idx == 0 { 0_u16 } else { 3_u16 };
            mf.operands = vec![
                Operand::Register(Register {
                    name: module.intern(gpr_name).unwrap(),
                    class: None,
                    index: None,
                }),
                Operand::Register(Register {
                    name: module.intern(cr_alias).unwrap(),
                    class: None,
                    index: None,
                }),
            ];
            let expected = (0x1000_u16 | (idx << 4) | gpr_num).to_le_bytes();
            assert_eq!(b.encode_instruction(&module, &mf).unwrap(), expected);
        }

        // Unallocated halfwords (ldq r4, ldm r0, bmaski imm5=2, bgeni imm5=0, unallocated 0x0010)
        for word in [0x0044_u16, 0x0060, 0x2C20, 0x3200, 0x0010] {
            let raw = word.to_le_bytes();
            let (mut insn, consumed) = b.decode_instruction(&mut module, &raw).unwrap().unwrap();
            assert_eq!(consumed, 2);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn16");
            assert!(!insn.encoding.as_ref().unwrap().canonical);
            insn.encoding = None;
            assert_eq!(b.encode_instruction(&module, &insn).unwrap(), raw);
        }

        // Trailing single byte -> insn8
        let (mut insn, consumed) = b.decode_instruction(&mut module, &[0x7E]).unwrap().unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
        insn.encoding = None;
        assert_eq!(b.encode_instruction(&module, &insn).unwrap(), [0x7E]);
    }

    #[test]
    fn rejects_invalid_forms_operands_and_ranges() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
        let r0 = Operand::Register(make_gpr(&mut module, 0).unwrap());
        let r2 = Operand::Register(make_gpr(&mut module, 2).unwrap());
        let r4 = Operand::Register(make_gpr(&mut module, 4).unwrap());
        let imm0 = Operand::Immediate(Expr::Integer(0));
        let bad_cr_idx = Operand::Register(Register {
            name: module.intern("cr32").unwrap(),
            class: None,
            index: Some(32),
        });
        let bad_cr_name = Operand::Register(Register {
            name: module.intern("badcr").unwrap(),
            class: None,
            index: None,
        });

        let check_err = |module: &mut AsmModule, mnem: &str, ops: Vec<Operand>| {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops;
            assert!(b.encode_instruction(module, &insn).is_err(), "{mnem}");
        };

        check_err(&mut module, "unknown", vec![]);
        check_err(&mut module, "nop", vec![imm0.clone()]);
        check_err(&mut module, "trap", vec![]);
        check_err(
            &mut module,
            "trap",
            vec![Operand::Immediate(Expr::Integer(4))],
        );
        check_err(&mut module, "jmp", vec![]);
        check_err(&mut module, "ldq", vec![]);
        check_err(&mut module, "ldq", vec![r4]);
        check_err(&mut module, "ldm", vec![]);
        check_err(&mut module, "ldm", vec![r0]);
        check_err(&mut module, "xtrb0", vec![]);
        check_err(&mut module, "xtrb0", vec![r2.clone(), r2.clone()]);
        check_err(&mut module, "divu", vec![r2.clone()]);
        check_err(&mut module, "divu", vec![r2.clone(), r2.clone()]);
        check_err(&mut module, "mov", vec![r2.clone()]);
        check_err(&mut module, "rolc", vec![r2.clone()]);
        check_err(
            &mut module,
            "rolc",
            vec![r2.clone(), Operand::Immediate(Expr::Integer(2))],
        );
        check_err(&mut module, "mfcr", vec![r2.clone()]);
        check_err(&mut module, "mfcr", vec![r2.clone(), imm0]);
        check_err(&mut module, "mfcr", vec![r2.clone(), bad_cr_idx]);
        check_err(&mut module, "mfcr", vec![r2.clone(), bad_cr_name]);
        check_err(&mut module, "psrclr", vec![]);
        check_err(&mut module, "addi", vec![r2.clone()]);
        check_err(&mut module, "rsubi", vec![r2.clone()]);
        check_err(&mut module, "lsli", vec![r2.clone()]);
        check_err(&mut module, "rori", vec![r2.clone()]);
        check_err(&mut module, "bmaski", vec![r2.clone()]);
        check_err(&mut module, "bgeni", vec![r2.clone()]);
        check_err(&mut module, "mclri", vec![r2.clone()]);
        check_err(
            &mut module,
            "mclri",
            vec![r2.clone(), Operand::Immediate(Expr::Integer(-1))],
        );
        check_err(
            &mut module,
            "mclri",
            vec![r2.clone(), Operand::Immediate(Expr::Integer(3))],
        );
        check_err(&mut module, "movi", vec![r2]);
    }

    #[test]
    fn rejects_invalid_memory_branch_and_raw_operands() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
        let r0 = Operand::Register(make_gpr(&mut module, 0).unwrap());
        let r2 = Operand::Register(make_gpr(&mut module, 2).unwrap());
        let imm0 = Operand::Immediate(Expr::Integer(0));
        let bad_gpr_idx = Operand::Register(Register {
            name: module.intern("r16").unwrap(),
            class: None,
            index: Some(16),
        });
        let bad_gpr_name = Operand::Register(Register {
            name: module.intern("lr").unwrap(),
            class: None,
            index: None,
        });
        let mem_no_base = Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: None,
        });
        let mem_bad_disp = Operand::Memory(MemoryOperand {
            base: Some(make_gpr(&mut module, 2).unwrap()),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(module.intern("sym").unwrap())),
        });
        let mem_unaligned = Operand::Memory(MemoryOperand {
            base: Some(make_gpr(&mut module, 2).unwrap()),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(2)),
        });
        let check_err = |module: &mut AsmModule, mnem: &str, ops: Vec<Operand>| {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops;
            assert!(b.encode_instruction(module, &insn).is_err(), "{mnem}");
        };
        check_err(&mut module, "jmpi", vec![]);
        check_err(
            &mut module,
            "jmpi",
            vec![Operand::Expression(Expr::Integer(3))],
        );
        check_err(&mut module, "lrw", vec![r2.clone()]);
        check_err(
            &mut module,
            "lrw",
            vec![r0, Operand::Expression(Expr::Integer(4))],
        );
        check_err(
            &mut module,
            "lrw",
            vec![r2.clone(), Operand::Expression(Expr::Integer(1024))],
        );
        check_err(&mut module, "ld.w", vec![r2.clone()]);
        check_err(&mut module, "ld.w", vec![r2.clone(), imm0.clone()]);
        check_err(&mut module, "ld.w", vec![r2.clone(), mem_no_base]);
        check_err(&mut module, "ld.w", vec![r2.clone(), mem_bad_disp]);
        check_err(&mut module, "ld.w", vec![r2.clone(), mem_unaligned]);
        check_err(&mut module, "br", vec![]);
        check_err(
            &mut module,
            "br",
            vec![Operand::Expression(Expr::Integer(3))],
        );
        check_err(&mut module, "loopt", vec![r2.clone()]);
        check_err(
            &mut module,
            "loopt",
            vec![r2.clone(), Operand::Expression(Expr::Integer(0))],
        );
        check_err(&mut module, "jmp", vec![bad_gpr_idx]);
        check_err(&mut module, "jmp", vec![bad_gpr_name]);
        check_err(&mut module, "jmp", vec![imm0]);
        check_err(&mut module, "br", vec![r2]);
        check_err(&mut module, "insn16", vec![]);
        check_err(
            &mut module,
            "insn16",
            vec![Operand::Immediate(Expr::Integer(70_000))],
        );
        check_err(&mut module, "insn8", vec![]);
        check_err(
            &mut module,
            "insn8",
            vec![Operand::Immediate(Expr::Integer(256))],
        );

        // Exercise fallback decode_operands arm for alias forms directly
        let rolc_def = find_def("rolc").unwrap();
        assert_eq!(decode_operands(&mut module, rolc_def, 0x0600).unwrap(), []);
    }

    #[test]
    fn synthesizes_literal_pool_for_bare_numeric_constants_le_and_be() {
        let b = backend();
        let mut le = AsmModule::from_target_spec(TargetSpec::mcore());
        let mut be = AsmModule::from_target_spec(TargetSpec::mcore_be());

        for (mnem, reg, imm, expected_le, expected_be) in [
            (
                "jmpi",
                None,
                0x2B4D_i128,
                [0x01, 0x70, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00],
                [0x70, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2B, 0x4D],
            ),
            (
                "jsri",
                None,
                0x2B4D,
                [0x01, 0x7F, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00],
                [0x7F, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2B, 0x4D],
            ),
            (
                "jbsr",
                None,
                0x2B4D,
                [0x01, 0x7F, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00],
                [0x7F, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2B, 0x4D],
            ),
            (
                "lrw",
                Some(6_u16),
                0x2B4D,
                [0x01, 0x76, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00],
                [0x76, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2B, 0x4D],
            ),
            (
                "lrw",
                Some(6),
                0x2A4C_6E80,
                [0x01, 0x76, 0x00, 0x00, 0x80, 0x6E, 0x4C, 0x2A],
                [0x76, 0x01, 0x00, 0x00, 0x2A, 0x4C, 0x6E, 0x80],
            ),
            (
                "lrw",
                Some(6),
                0,
                [0x01, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                [0x76, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
        ] {
            let mut little_insn = Instruction::new(0, le.intern(mnem).unwrap());
            let mut big_insn = Instruction::new(0, be.intern(mnem).unwrap());
            if let Some(rx) = reg {
                little_insn
                    .operands
                    .push(Operand::Register(make_gpr(&mut le, rx).unwrap()));
                big_insn
                    .operands
                    .push(Operand::Register(make_gpr(&mut be, rx).unwrap()));
            }
            little_insn
                .operands
                .push(Operand::Immediate(Expr::Integer(imm)));
            big_insn
                .operands
                .push(Operand::Immediate(Expr::Integer(imm)));
            assert_eq!(
                b.encode_instruction(&le, &little_insn).unwrap(),
                expected_le
            );
            assert_eq!(b.encode_instruction(&be, &big_insn).unwrap(), expected_be);
        }

        // Error paths for literal pool synthesis: invalid lrw register and out-of-range u32
        let mut bad_lrw = Instruction::new(0, le.intern("lrw").unwrap());
        bad_lrw.operands = vec![
            Operand::Register(make_gpr(&mut le, 0).unwrap()),
            Operand::Immediate(Expr::Integer(0x2B4D)),
        ];
        assert!(b.encode_instruction(&le, &bad_lrw).is_err());

        let mut bad_range = Instruction::new(0, le.intern("jmpi").unwrap());
        bad_range.operands = vec![Operand::Immediate(Expr::Integer(1_i128 << 32))];
        assert!(b.encode_instruction(&le, &bad_range).is_err());
    }

    #[test]
    fn covers_mode_endianness_and_range_boundary_branches() {
        let b = backend();
        for (mode_name, expected) in [("mcoreeb", [0x12_u8, 0x00]), ("mcorele", [0x00, 0x12])] {
            let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mcore));
            let mode = m.intern(mode_name).unwrap();
            m.target_mut().mode = Some(mode);
            let nop_sym = m.intern("nop").unwrap();
            assert_eq!(
                b.encode_instruction(&m, &Instruction::new(0, nop_sym))
                    .unwrap(),
                expected
            );
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
        let r2 = Operand::Register(make_gpr(&mut module, 2).unwrap());
        let check_err = |module: &mut AsmModule, mnem: &str, ops: Vec<Operand>| {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops;
            assert!(b.encode_instruction(module, &insn).is_err(), "{mnem}");
        };

        // Control-register short/uppercase edge cases
        let short_cr = Operand::Register(Register {
            name: module.intern("c").unwrap(),
            class: None,
            index: None,
        });
        check_err(&mut module, "mfcr", vec![r2.clone(), short_cr]);

        // Below-min immediate, zero bitmask, aligned/out-of-range PC-rel/branch, odd loopt
        check_err(
            &mut module,
            "trap",
            vec![Operand::Immediate(Expr::Integer(-1))],
        );
        check_err(
            &mut module,
            "mclri",
            vec![r2.clone(), Operand::Immediate(Expr::Integer(0))],
        );
        check_err(
            &mut module,
            "jmpi",
            vec![Operand::Expression(Expr::Integer(1024))],
        );
        check_err(
            &mut module,
            "lrw",
            vec![r2.clone(), Operand::Expression(Expr::Integer(3))],
        );
        check_err(
            &mut module,
            "br",
            vec![Operand::Expression(Expr::Integer(2048))],
        );
        check_err(
            &mut module,
            "loopt",
            vec![r2.clone(), Operand::Expression(Expr::Integer(-3))],
        );

        // Negative and over-max memory displacements
        let base_r2 = make_gpr(&mut module, 2).unwrap();
        for bad_disp in [-4_i128, 64] {
            let mem = Operand::Memory(MemoryOperand {
                base: Some(base_r2),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(bad_disp)),
            });
            check_err(&mut module, "ld.w", vec![r2.clone(), mem]);
        }
    }
}

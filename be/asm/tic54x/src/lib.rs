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

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", "insn16", ".insn", ".short", ".word", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Number of structured `TMS320C54x` instruction forms plus raw word preservation.
pub const INSTRUCTION_FORMS: usize = 61 + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Texas Instruments TMS320C54x neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "16/32-bit little-endian mnemonic encodings for core ALU, accumulator, auxiliary-register, status, and control forms",
    },
    TableProvenance {
        source: "Stratum first-party Texas Instruments TMS320C54x backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const FEATURES: &[&str] = &["base", "raw", "accumulator", "auxiliary", "control"];
const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
];

/// Representative smoke instruction definitions for the `TMS320C54x` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xf495,
        mnemonic: "nop",
        operands: &[],
        little: &[0x95, 0xf4],
        big: Some(&[0xf4, 0x95]),
    },
    StaticInstructionDef {
        opcode: 0xfc00,
        mnemonic: "ret",
        operands: &[],
        little: &[0x00, 0xfc],
        big: Some(&[0xfc, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0xfe00,
        mnemonic: "retd",
        operands: &[],
        little: &[0x00, 0xfe],
        big: Some(&[0xfe, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0xf7e0,
        mnemonic: "reset",
        operands: &[],
        little: &[0xe0, 0xf7],
        big: Some(&[0xf7, 0xe0]),
    },
    StaticInstructionDef {
        opcode: 0xf4f0,
        mnemonic: "estop",
        operands: &[],
        little: &[0xf0, 0xf4],
        big: Some(&[0xf4, 0xf0]),
    },
];

/// Backend family metadata for `TMS320C54x`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Tic54x,
    aliases: &["tic54x", "c54x", "tms320c54x"],
    modes: &["tic54x"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Texas Instruments `TMS320C54x` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Tic54x
    }

    /// Returns the instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the `TMS320C54x` target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_target(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if RAW_MNEMONICS.contains(&mnemonic) {
            return encode_raw(module, &instruction.operands);
        }
        encode_named(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_target(module)?;
        let [b0, b1, ..] = *bytes else {
            return Ok(None);
        };
        let word = read_u16(module, [b0, b1]);
        if let Some((opcode, name, operands, len)) = decode_word(module, word, bytes)? {
            let mnemonic = module.intern(name)?;
            let mut instruction = Instruction::new(u32::from(opcode), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or(&[b0, b1]).to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }

        let mnemonic = module.intern("insn")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![b0, b1],
            canonical: false,
        });
        Ok(Some((instruction, 2)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acc {
    A,
    B,
}

impl Acc {
    fn src_bit(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0200,
        }
    }

    fn dst_bit(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0100,
        }
    }

    fn imm_alu_bits(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0300,
        }
    }

    fn from_bit(bit: u16) -> Self {
        if bit == 0 { Self::A } else { Self::B }
    }

    fn index(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialReg {
    Asm,
    Arp,
    Dp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusBit {
    Cmpt,
    Frct,
    C16,
    Sxm,
    Ovm,
    Intm,
}

impl StatusBit {
    fn field(self) -> u16 {
        match self {
            Self::Cmpt => 0xb5,
            Self::Frct => 0xb6,
            Self::C16 => 0xb7,
            Self::Sxm => 0xb8,
            Self::Ovm => 0xb9,
            Self::Intm => 0xbb,
        }
    }

    fn from_field(field: u16) -> Option<Self> {
        match field {
            0xb5 => Some(Self::Cmpt),
            0xb6 => Some(Self::Frct),
            0xb7 => Some(Self::C16),
            0xb8 => Some(Self::Sxm),
            0xb9 => Some(Self::Ovm),
            0xbb => Some(Self::Intm),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Cmpt => "cmpt",
            Self::Frct => "frct",
            Self::C16 => "c16",
            Self::Sxm => "sxm",
            Self::Ovm => "ovm",
            Self::Intm => "intm",
        }
    }
}

const FIXED_OPS: &[(&str, u16)] = &[
    ("nop", 0xf495),
    ("ret", 0xfc00),
    ("retd", 0xfe00),
    ("reset", 0xf7e0),
    ("rete", 0xf4eb),
    ("reted", 0xf6eb),
    ("retf", 0xf49b),
    ("retfd", 0xf69b),
    ("estop", 0xf4f0),
];

const ACC_ONE_OPS: &[(&str, u16)] = &[
    ("sat", 0xf483),
    ("exp", 0xf48e),
    ("rol", 0xf491),
    ("ror", 0xf490),
    ("sftc", 0xf494),
    ("max", 0xf486),
    ("min", 0xf487),
    ("mpya", 0xf48c),
];

const ACC_OPT_DST_OPS: &[(&str, u16)] = &[
    ("abs", 0xf485),
    ("neg", 0xf484),
    ("cmpl", 0xf493),
    ("norm", 0xf48f),
];

const ALU_TRIPLE_OPS: &[(&str, u16, u16, u16)] = &[
    ("add", 0xf400, 0x0080, 0xf000),
    ("sub", 0xf420, 0x0880, 0xf010),
    ("and", 0xf080, 0x1880, 0xf030),
    ("or", 0xf0a0, 0x1a80, 0xf040),
    ("xor", 0xf0c0, 0x1c80, 0xf050),
];

const AR_NAMES: [&str; 8] = ["ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7"];

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::Tic54x {
        return Err(Error::Unsupported(
            "TMS320C54x backend used with another ISA family",
        ));
    }
    Ok(())
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("tic54x raw operand count"));
    };
    let word = operand_u16(operand, "tic54x raw word")?;
    Ok(encode_u16(module, word).to_vec())
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if let Some((_, word)) = FIXED_OPS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        expect_count(operands, 0)?;
        return Ok(encode_u16(module, *word).to_vec());
    }
    if let Some((_, base)) = ACC_ONE_OPS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        let [acc_op] = operands else {
            return Err(Error::Malformed("tic54x operand count"));
        };
        let acc = operand_acc(module, acc_op)?;
        return Ok(encode_u16(module, *base | acc.dst_bit()).to_vec());
    }
    if let Some((_, base)) = ACC_OPT_DST_OPS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        let (src, dst) = match operands {
            [src] => {
                let acc = operand_acc(module, src)?;
                (acc, acc)
            }
            [src, dst] => (operand_acc(module, src)?, operand_acc(module, dst)?),
            _ => return Err(Error::Malformed("tic54x operand count")),
        };
        return Ok(encode_u16(module, *base | src.src_bit() | dst.dst_bit()).to_vec());
    }
    if let Some((_, acc_base, ind_base, imm_base)) = ALU_TRIPLE_OPS
        .iter()
        .find(|(name, _, _, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        return encode_alu(module, operands, *acc_base, *ind_base, *imm_base);
    }

    match mnemonic.to_ascii_lowercase().as_str() {
        "ld" => encode_ld(module, operands),
        "ldu" => encode_indirect_acc(module, operands, 0x1280),
        "stl" => encode_acc_indirect(module, operands, 0x8080),
        "sth" => encode_acc_indirect(module, operands, 0x8280),
        "ldm" => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let ar = operand_ar(module, src)?;
            let acc = operand_acc(module, dst)?;
            Ok(encode_u16(module, 0x4810 | u16::from(ar) | acc.dst_bit()).to_vec())
        }
        "stm" => {
            let [imm, dst] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let lk = lk_field(operand_value(imm, "tic54x imm16")?)?;
            let ar = operand_ar(module, dst)?;
            Ok(encode_two_words(module, 0x7710 | u16::from(ar), lk))
        }
        "pshm" => encode_ar_word(module, operands, 0x4a10),
        "popm" => encode_ar_word(module, operands, 0x8a10),
        "mar" => encode_mar(module, operands),
        "cmpr" => {
            let [mode_op, ar_op] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let mode = u2_field(operand_value(mode_op, "tic54x cmpr mode")?)?;
            let ar = operand_ar(module, ar_op)?;
            Ok(encode_u16(module, 0xf4a8 | (mode << 8) | u16::from(ar)).to_vec())
        }
        "ssbx" => encode_status_bit(module, operands, 0xf700),
        "rsbx" => encode_status_bit(module, operands, 0xf600),
        "rpt" => encode_rpt(module, operands),
        "frame" => {
            let [imm] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let field = signed8_field(operand_value(imm, "tic54x frame offset")?)?;
            Ok(encode_u16(module, 0xee00 | field).to_vec())
        }
        "intr" => {
            let [imm] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let field = unsigned5_field(operand_value(imm, "tic54x vector")?)?;
            Ok(encode_u16(module, 0xf7c0 | field).to_vec())
        }
        "trap" => {
            let [imm] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let field = unsigned5_field(operand_value(imm, "tic54x vector")?)?;
            Ok(encode_u16(module, 0xf4c0 | field).to_vec())
        }
        "idle" => encode_idle(module, operands),
        _ => Err(Error::Unsupported("tic54x instruction")),
    }
}

fn encode_alu(
    module: &AsmModule,
    operands: &[Operand],
    acc_base: u16,
    ind_base: u16,
    imm_base: u16,
) -> Result<Vec<u8>> {
    match operands.first() {
        Some(Operand::Memory(_)) => encode_indirect_acc(module, operands, ind_base),
        Some(Operand::Immediate(_) | Operand::Expression(_)) => {
            let [imm, dst] = operands else {
                return Err(Error::Malformed("tic54x operand count"));
            };
            let lk = lk_field(operand_value(imm, "tic54x imm16")?)?;
            let acc = operand_acc(module, dst)?;
            Ok(encode_two_words(module, imm_base | acc.imm_alu_bits(), lk))
        }
        Some(Operand::Register(_)) => encode_acc_shift(module, operands, acc_base),
        _ => Err(Error::Malformed("tic54x operand")),
    }
}

fn encode_acc_shift(module: &AsmModule, operands: &[Operand], base: u16) -> Result<Vec<u8>> {
    let (src, shift, dst) = match operands {
        [src_op] => {
            let src = operand_acc(module, src_op)?;
            (src, 0, src)
        }
        [src_op, second] => {
            let src = operand_acc(module, src_op)?;
            if matches!(second, Operand::Register(_)) {
                (src, 0, operand_acc(module, second)?)
            } else {
                let shift = signed5_field(operand_value(second, "tic54x shift")?)?;
                (src, shift, src)
            }
        }
        [src_op, shift_op, dst_op] => {
            let src = operand_acc(module, src_op)?;
            let shift = signed5_field(operand_value(shift_op, "tic54x shift")?)?;
            let dst = operand_acc(module, dst_op)?;
            (src, shift, dst)
        }
        _ => return Err(Error::Malformed("tic54x operand count")),
    };
    Ok(encode_u16(module, base | src.src_bit() | dst.dst_bit() | shift).to_vec())
}

fn encode_indirect_acc(module: &AsmModule, operands: &[Operand], base: u16) -> Result<Vec<u8>> {
    let [mem, dst] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let ar = operand_indirect_ar(module, mem)?;
    let acc = operand_acc(module, dst)?;
    Ok(encode_u16(module, base | u16::from(ar) | acc.dst_bit()).to_vec())
}

fn encode_acc_indirect(module: &AsmModule, operands: &[Operand], base: u16) -> Result<Vec<u8>> {
    let [src, mem] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let acc = operand_acc(module, src)?;
    let ar = operand_indirect_ar(module, mem)?;
    Ok(encode_u16(module, base | acc.dst_bit() | u16::from(ar)).to_vec())
}

fn encode_ld(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands.first() {
        Some(Operand::Immediate(_) | Operand::Expression(_)) => encode_ld_imm(module, operands),
        Some(Operand::Memory(_)) => encode_indirect_acc(module, operands, 0x1080),
        Some(Operand::Register(_)) => encode_acc_shift(module, operands, 0xf440),
        _ => Err(Error::Malformed("tic54x ld operand")),
    }
}

fn encode_ld_imm(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [imm_op, dst_op] => {
            let imm = operand_value(imm_op, "tic54x ld immediate")?;
            if let Ok(acc) = operand_acc(module, dst_op) {
                return encode_ld_imm_acc(module, imm, acc);
            }
            match operand_special(module, dst_op)? {
                SpecialReg::Asm => Ok(encode_u16(module, 0xed00 | signed5_field(imm)?).to_vec()),
                SpecialReg::Arp => Ok(encode_u16(module, 0xf4a0 | unsigned3_field(imm)?).to_vec()),
                SpecialReg::Dp => Ok(encode_u16(module, 0xea00 | unsigned9_field(imm)?).to_vec()),
            }
        }
        [imm_op, shift_op, dst_op] => {
            let imm = operand_value(imm_op, "tic54x ld immediate")?;
            let shift = unsigned4_field(operand_value(shift_op, "tic54x ld shift")?)?;
            let acc = operand_acc(module, dst_op)?;
            if shift == 0 {
                encode_ld_imm_acc(module, imm, acc)
            } else {
                let lk = lk_field(imm)?;
                Ok(encode_two_words(module, 0xf020 | acc.dst_bit() | shift, lk))
            }
        }
        _ => Err(Error::Malformed("tic54x operand count")),
    }
}

fn encode_ld_imm_acc(module: &AsmModule, imm: i128, acc: Acc) -> Result<Vec<u8>> {
    if (0..=255).contains(&imm) {
        let field = u16::try_from(imm).unwrap_or(0);
        Ok(encode_u16(module, 0xe800 | acc.dst_bit() | field).to_vec())
    } else {
        let lk = lk_field(imm)?;
        Ok(encode_two_words(module, 0xf020 | acc.dst_bit(), lk))
    }
}

fn encode_ar_word(module: &AsmModule, operands: &[Operand], base: u16) -> Result<Vec<u8>> {
    let [ar_op] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let ar = operand_ar(module, ar_op)?;
    Ok(encode_u16(module, base | u16::from(ar)).to_vec())
}

fn encode_mar(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [Operand::TargetSpecific { kind, fields }] = operands else {
        return Err(Error::Malformed("tic54x mar operand"));
    };
    let [ar_op] = fields.as_slice() else {
        return Err(Error::Malformed("tic54x mar register"));
    };
    let ar = operand_ar(module, ar_op)?;
    let base = match module.resolve(*kind)? {
        "post_inc" => 0x6d90,
        "post_dec" => 0x6d88,
        _ => return Err(Error::Malformed("tic54x mar modifier")),
    };
    Ok(encode_u16(module, base | u16::from(ar)).to_vec())
}

fn encode_status_bit(module: &AsmModule, operands: &[Operand], base: u16) -> Result<Vec<u8>> {
    let [bit_op] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let bit = operand_status_bit(module, bit_op)?;
    Ok(encode_u16(module, base | bit.field()).to_vec())
}

fn encode_rpt(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [imm_op] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let imm = operand_value(imm_op, "tic54x rpt count")?;
    if (0..=255).contains(&imm) {
        let field = u16::try_from(imm).unwrap_or(0);
        Ok(encode_u16(module, 0xec00 | field).to_vec())
    } else if (256..=65_535).contains(&imm) {
        let field = u16::try_from(imm).unwrap_or(0);
        Ok(encode_two_words(module, 0xf070, field))
    } else {
        Err(Error::ValueOutOfRange("tic54x rpt count"))
    }
}

fn encode_idle(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [imm_op] = operands else {
        return Err(Error::Malformed("tic54x operand count"));
    };
    let word = match operand_value(imm_op, "tic54x idle mode")? {
        1 => 0xf4e1,
        2 => 0xf6e1,
        3 => 0xf5e1,
        _ => return Err(Error::ValueOutOfRange("tic54x idle mode")),
    };
    Ok(encode_u16(module, word).to_vec())
}

type DecodedFields = (u16, &'static str, Vec<Operand>, usize);

#[expect(
    clippy::too_many_lines,
    reason = "single TMS320C54x opcode decoder preserves clear bit-pattern priority"
)]
fn decode_word(module: &mut AsmModule, word: u16, bytes: &[u8]) -> Result<Option<DecodedFields>> {
    if let Some((name, opcode)) = FIXED_OPS.iter().find(|(_, code)| *code == word) {
        return Ok(Some((*opcode, *name, Vec::new(), 2)));
    }
    if let Some(mode) = match word {
        0xf4e1 => Some(1_i128),
        0xf6e1 => Some(2_i128),
        0xf5e1 => Some(3_i128),
        _ => None,
    } {
        return Ok(Some((word, "idle", vec![imm(mode)], 2)));
    }
    if let Some((name, base)) = ACC_ONE_OPS
        .iter()
        .find(|(_, base)| (word & 0xfeff) == *base)
    {
        let acc = Acc::from_bit(word & 0x0100);
        return Ok(Some((*base, *name, vec![acc_operand(module, acc)?], 2)));
    }
    if let Some((name, base)) = ACC_OPT_DST_OPS
        .iter()
        .find(|(_, base)| (word & 0xfcff) == *base)
    {
        let src = Acc::from_bit(word & 0x0200);
        let dst = Acc::from_bit(word & 0x0100);
        let operands = vec![acc_operand(module, src)?, acc_operand(module, dst)?];
        return Ok(Some((*base, *name, operands, 2)));
    }
    for &(name, acc_base, ind_base, imm_base) in ALU_TRIPLE_OPS {
        if (word & 0xfce0) == acc_base {
            return Ok(Some(decode_acc_shift(module, acc_base, name, word)?));
        }
        if (word & 0xfef8) == ind_base {
            return Ok(Some(decode_indirect_acc(module, ind_base, name, word)?));
        }
        if word == imm_base || word == (imm_base | 0x0300) {
            return decode_imm_alu(module, imm_base, name, word, bytes);
        }
    }

    if (word & 0xfce0) == 0xf440 {
        return Ok(Some(decode_acc_shift(module, 0xf440, "ld", word)?));
    }
    if (word & 0xfef8) == 0x1080 {
        return Ok(Some(decode_indirect_acc(module, 0x1080, "ld", word)?));
    }
    if (word & 0xfef8) == 0x1280 {
        return Ok(Some(decode_indirect_acc(module, 0x1280, "ldu", word)?));
    }
    if (word & 0xfef8) == 0x8080 {
        return Ok(Some(decode_acc_indirect(module, 0x8080, "stl", word)?));
    }
    if (word & 0xfef8) == 0x8280 {
        return Ok(Some(decode_acc_indirect(module, 0x8280, "sth", word)?));
    }
    if (word & 0xfe00) == 0xe800 {
        let acc = Acc::from_bit(word & 0x0100);
        return Ok(Some((
            0xe800,
            "ld",
            vec![imm(i128::from(word & 0x00ff)), acc_operand(module, acc)?],
            2,
        )));
    }
    if (word & 0xfef0) == 0xf020 {
        let [_, _, b2, b3, ..] = *bytes else {
            return Ok(None);
        };
        let lk = read_u16(module, [b2, b3]);
        let shift = word & 0x000f;
        let acc = Acc::from_bit(word & 0x0100);
        if shift == 0 {
            if lk <= 255 {
                return Ok(None);
            }
            return Ok(Some((
                0xf020,
                "ld",
                vec![imm(i128::from(lk)), acc_operand(module, acc)?],
                4,
            )));
        }
        return Ok(Some((
            0xf020,
            "ld",
            vec![
                imm(i128::from(lk)),
                imm(i128::from(shift)),
                acc_operand(module, acc)?,
            ],
            4,
        )));
    }
    if (word & 0xffe0) == 0xed00 {
        let shift = sign_extend_5(word & 0x001f);
        return Ok(Some((
            0xed00,
            "ld",
            vec![imm(i128::from(shift)), special_operand(module, "asm", 0)?],
            2,
        )));
    }
    if (word & 0xfff8) == 0xf4a0 {
        return Ok(Some((
            0xf4a0,
            "ld",
            vec![
                imm(i128::from(word & 0x0007)),
                special_operand(module, "arp", 1)?,
            ],
            2,
        )));
    }
    if (word & 0xfe00) == 0xea00 {
        return Ok(Some((
            0xea00,
            "ld",
            vec![
                imm(i128::from(word & 0x01ff)),
                special_operand(module, "dp", 2)?,
            ],
            2,
        )));
    }
    if (word & 0xfef8) == 0x4810 {
        let ar = (word & 0x0007) as u8;
        let acc = Acc::from_bit(word & 0x0100);
        return Ok(Some((
            0x4810,
            "ldm",
            vec![ar_operand(module, ar)?, acc_operand(module, acc)?],
            2,
        )));
    }
    if (word & 0xfff8) == 0x7710 {
        let [_, _, b2, b3, ..] = *bytes else {
            return Ok(None);
        };
        let lk = read_u16(module, [b2, b3]);
        let ar = (word & 0x0007) as u8;
        return Ok(Some((
            0x7710,
            "stm",
            vec![imm(i128::from(lk)), ar_operand(module, ar)?],
            4,
        )));
    }
    if (word & 0xfff8) == 0x4a10 {
        let ar = (word & 0x0007) as u8;
        return Ok(Some((0x4a10, "pshm", vec![ar_operand(module, ar)?], 2)));
    }
    if (word & 0xfff8) == 0x8a10 {
        let ar = (word & 0x0007) as u8;
        return Ok(Some((0x8a10, "popm", vec![ar_operand(module, ar)?], 2)));
    }
    if (word & 0xfff8) == 0x6d90 || (word & 0xfff8) == 0x6d88 {
        let ar = (word & 0x0007) as u8;
        let (base, kind_name) = if (word & 0xfff8) == 0x6d90 {
            (0x6d90, "post_inc")
        } else {
            (0x6d88, "post_dec")
        };
        let operand = Operand::TargetSpecific {
            kind: module.intern(kind_name)?,
            fields: vec![ar_operand(module, ar)?],
        };
        return Ok(Some((base, "mar", vec![operand], 2)));
    }
    if (word & 0xfcf8) == 0xf4a8 {
        let mode = (word >> 8) & 0x0003;
        let ar = (word & 0x0007) as u8;
        return Ok(Some((
            0xf4a8,
            "cmpr",
            vec![imm(i128::from(mode)), ar_operand(module, ar)?],
            2,
        )));
    }
    if (word & 0xff00) == 0xf700
        && let Some(bit) = StatusBit::from_field(word & 0x00ff)
    {
        return Ok(Some((
            0xf700,
            "ssbx",
            vec![status_operand(module, bit)?],
            2,
        )));
    }
    if (word & 0xff00) == 0xf600
        && let Some(bit) = StatusBit::from_field(word & 0x00ff)
    {
        return Ok(Some((
            0xf600,
            "rsbx",
            vec![status_operand(module, bit)?],
            2,
        )));
    }
    if (word & 0xff00) == 0xec00 {
        return Ok(Some((
            0xec00,
            "rpt",
            vec![imm(i128::from(word & 0x00ff))],
            2,
        )));
    }
    if word == 0xf070 {
        let [_, _, b2, b3, ..] = *bytes else {
            return Ok(None);
        };
        let count = read_u16(module, [b2, b3]);
        if count <= 255 {
            return Ok(None);
        }
        return Ok(Some((0xf070, "rpt", vec![imm(i128::from(count))], 4)));
    }
    if (word & 0xff00) == 0xee00 {
        let offset = i8::from_le_bytes([(word & 0x00ff) as u8]);
        return Ok(Some((0xee00, "frame", vec![imm(i128::from(offset))], 2)));
    }
    if (word & 0xffe0) == 0xf7c0 {
        return Ok(Some((
            0xf7c0,
            "intr",
            vec![imm(i128::from(word & 0x001f))],
            2,
        )));
    }
    if (word & 0xffe0) == 0xf4c0 {
        return Ok(Some((
            0xf4c0,
            "trap",
            vec![imm(i128::from(word & 0x001f))],
            2,
        )));
    }
    Ok(None)
}

fn decode_acc_shift(
    module: &mut AsmModule,
    base: u16,
    name: &'static str,
    word: u16,
) -> Result<DecodedFields> {
    let src = Acc::from_bit(word & 0x0200);
    let dst = Acc::from_bit(word & 0x0100);
    let shift = sign_extend_5(word & 0x001f);
    Ok((
        base,
        name,
        vec![
            acc_operand(module, src)?,
            imm(i128::from(shift)),
            acc_operand(module, dst)?,
        ],
        2,
    ))
}

fn decode_indirect_acc(
    module: &mut AsmModule,
    base: u16,
    name: &'static str,
    word: u16,
) -> Result<DecodedFields> {
    let ar = (word & 0x0007) as u8;
    let acc = Acc::from_bit(word & 0x0100);
    Ok((
        base,
        name,
        vec![indirect_ar_operand(module, ar)?, acc_operand(module, acc)?],
        2,
    ))
}

fn decode_acc_indirect(
    module: &mut AsmModule,
    base: u16,
    name: &'static str,
    word: u16,
) -> Result<DecodedFields> {
    let acc = Acc::from_bit(word & 0x0100);
    let ar = (word & 0x0007) as u8;
    Ok((
        base,
        name,
        vec![acc_operand(module, acc)?, indirect_ar_operand(module, ar)?],
        2,
    ))
}

fn decode_imm_alu(
    module: &mut AsmModule,
    base: u16,
    name: &'static str,
    word: u16,
    bytes: &[u8],
) -> Result<Option<DecodedFields>> {
    let [_, _, b2, b3, ..] = *bytes else {
        return Ok(None);
    };
    let lk = read_u16(module, [b2, b3]);
    let acc = Acc::from_bit(word & 0x0300);
    Ok(Some((
        base,
        name,
        vec![imm(i128::from(lk)), acc_operand(module, acc)?],
        4,
    )))
}

fn expect_count(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed("tic54x operand count"))
    }
}

fn operand_acc(module: &AsmModule, operand: &Operand) -> Result<Acc> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tic54x accumulator operand"));
    };
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case("a") {
        Ok(Acc::A)
    } else if name.eq_ignore_ascii_case("b") {
        Ok(Acc::B)
    } else {
        Err(Error::Malformed("tic54x accumulator register"))
    }
}

fn operand_ar(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tic54x auxiliary register operand"));
    };
    ar_from_register(module, reg)
}

fn operand_indirect_ar(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("tic54x memory operand"));
    };
    if mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Malformed("tic54x indirect memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("tic54x memory base"));
    };
    ar_from_register(module, &base)
}

fn ar_from_register(module: &AsmModule, reg: &Register) -> Result<u8> {
    let name = module.resolve(reg.name)?;
    let suffix = name
        .strip_prefix("ar")
        .or_else(|| name.strip_prefix("AR"))
        .ok_or(Error::Malformed("tic54x auxiliary register"))?;
    let number = suffix
        .parse::<u8>()
        .map_err(|_| Error::Malformed("tic54x auxiliary register"))?;
    if number < 8 {
        Ok(number)
    } else {
        Err(Error::ValueOutOfRange("tic54x auxiliary register"))
    }
}

fn operand_special(module: &AsmModule, operand: &Operand) -> Result<SpecialReg> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tic54x special register operand"));
    };
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case("asm") {
        Ok(SpecialReg::Asm)
    } else if name.eq_ignore_ascii_case("arp") {
        Ok(SpecialReg::Arp)
    } else if name.eq_ignore_ascii_case("dp") {
        Ok(SpecialReg::Dp)
    } else {
        Err(Error::Malformed("tic54x special register"))
    }
}

fn operand_status_bit(module: &AsmModule, operand: &Operand) -> Result<StatusBit> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tic54x status bit operand"));
    };
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case("cmpt") {
        Ok(StatusBit::Cmpt)
    } else if name.eq_ignore_ascii_case("frct") {
        Ok(StatusBit::Frct)
    } else if name.eq_ignore_ascii_case("c16") {
        Ok(StatusBit::C16)
    } else if name.eq_ignore_ascii_case("sxm") {
        Ok(StatusBit::Sxm)
    } else if name.eq_ignore_ascii_case("ovm") {
        Ok(StatusBit::Ovm)
    } else if name.eq_ignore_ascii_case("intm") {
        Ok(StatusBit::Intm)
    } else {
        Err(Error::Malformed("tic54x status bit"))
    }
}

fn acc_operand(module: &mut AsmModule, acc: Acc) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(acc.name())?,
        class: Some(module.intern("acc")?),
        index: Some(acc.index()),
    }))
}

fn ar_register(module: &mut AsmModule, index: u8) -> Result<Register> {
    let name = AR_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("tic54x auxiliary register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("ar")?),
        index: Some(u16::from(index)),
    })
}

fn ar_operand(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(ar_register(module, index)?))
}

fn indirect_ar_operand(module: &mut AsmModule, index: u8) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(ar_register(module, index)?);
    Ok(Operand::Memory(mem))
}

fn special_operand(module: &mut AsmModule, name: &str, index: u16) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("special")?),
        index: Some(index),
    }))
}

fn status_operand(module: &mut AsmModule, bit: StatusBit) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(bit.name())?,
        class: Some(module.intern("status")?),
        index: Some(bit.field()),
    }))
}

fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn signed5_field(value: i128) -> Result<u16> {
    if (-16..=15).contains(&value) {
        Ok(u16::try_from(value & 0x1f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x signed 5-bit immediate"))
    }
}

fn signed8_field(value: i128) -> Result<u16> {
    if (-128..=127).contains(&value) {
        Ok(u16::try_from(value & 0xff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x signed 8-bit immediate"))
    }
}

fn u2_field(value: i128) -> Result<u16> {
    if (0..=3).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x 2-bit mode"))
    }
}

fn unsigned3_field(value: i128) -> Result<u16> {
    if (0..=7).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x unsigned 3-bit immediate"))
    }
}

fn unsigned4_field(value: i128) -> Result<u16> {
    if (0..=15).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x unsigned 4-bit immediate"))
    }
}

fn unsigned5_field(value: i128) -> Result<u16> {
    if (0..=31).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x unsigned 5-bit immediate"))
    }
}

fn unsigned9_field(value: i128) -> Result<u16> {
    if (0..=511).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x unsigned 9-bit immediate"))
    }
}

fn lk_field(value: i128) -> Result<u16> {
    if (-32_768..=65_535).contains(&value) {
        Ok(u16::try_from(value & 0xffff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic54x 16-bit immediate"))
    }
}

fn sign_extend_5(raw: u16) -> i8 {
    let raw = (raw & 0x1f) as u8;
    if (raw & 0x10) != 0 {
        i8::from_le_bytes([raw | 0xe0])
    } else {
        i8::from_le_bytes([raw])
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u16(module: &AsmModule, bytes: [u8; 2]) -> u16 {
    match endian(module) {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    }
}

fn encode_u16(module: &AsmModule, value: u16) -> [u8; 2] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn encode_two_words(module: &AsmModule, first: u16, second: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&encode_u16(module, first));
    bytes.extend_from_slice(&encode_u16(module, second));
    bytes
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap validated test inputs"
)]
mod tests {
    use super::{
        ACC_ONE_OPS, ACC_OPT_DST_OPS, ALU_TRIPLE_OPS, FIXED_OPS, INSTRUCTION_FORMS, INSTRUCTIONS,
        StatusBit, backend,
    };
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test input should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::tic54x())
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        })
    }

    fn mem(module: &mut AsmModule, name: &str) -> Operand {
        let mut op = MemoryOperand::new();
        op.base = Some(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        });
        Operand::Memory(op)
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let sym = must(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        must(backend().encode_instruction(module, &insn))
    }

    fn try_encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let sym = module.intern(mnemonic)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        backend().encode_instruction(module, &insn)
    }

    fn round_trip(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>, expected: &[u8]) {
        let bytes = encode(module, mnemonic, operands);
        assert_eq!(bytes, expected, "{mnemonic}");
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, &bytes)).ok_or(()));
        assert_eq!(consumed, bytes.len(), "{mnemonic}");
        assert_eq!(
            must(module.resolve(decoded.mnemonic)),
            mnemonic.to_ascii_lowercase()
        );
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
    }

    #[test]
    fn metadata_and_smoke_table() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Tic54x);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Tic54x);
        assert_eq!(INSTRUCTIONS.len(), 5);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single test exercises every TMS320C54x form round-trip"
    )]
    #[test]
    fn all_structured_forms_round_trip_cache_free() {
        let mut m = module();

        for &(name, word) in FIXED_OPS {
            round_trip(&mut m, name, vec![], &word.to_le_bytes());
        }
        for (mode, word) in [(1, 0xf4e1_u16), (2, 0xf6e1), (3, 0xf5e1)] {
            round_trip(&mut m, "idle", vec![imm(mode)], &word.to_le_bytes());
        }
        for &(name, base) in ACC_ONE_OPS {
            let a = reg(&mut m, "a");
            let b = reg(&mut m, "b");
            round_trip(&mut m, name, vec![a], &base.to_le_bytes());
            round_trip(&mut m, name, vec![b], &(base | 0x0100).to_le_bytes());
        }
        for &(name, base) in ACC_OPT_DST_OPS {
            let a = reg(&mut m, "a");
            let b = reg(&mut m, "b");
            round_trip(&mut m, name, vec![a.clone()], &base.to_le_bytes());
            round_trip(&mut m, name, vec![b, a], &(base | 0x0200).to_le_bytes());
        }
        for &(name, acc_base, ind_base, imm_base) in ALU_TRIPLE_OPS {
            let a = reg(&mut m, "a");
            let b = reg(&mut m, "b");
            let ar3 = mem(&mut m, "ar3");
            round_trip(&mut m, name, vec![a.clone()], &acc_base.to_le_bytes());
            round_trip(
                &mut m,
                name,
                vec![a.clone(), b.clone()],
                &(acc_base | 0x0100).to_le_bytes(),
            );
            round_trip(
                &mut m,
                name,
                vec![b.clone(), imm(-16)],
                &(acc_base | 0x0310).to_le_bytes(),
            );
            round_trip(
                &mut m,
                name,
                vec![b.clone(), imm(15), a.clone()],
                &(acc_base | 0x020f).to_le_bytes(),
            );
            round_trip(
                &mut m,
                name,
                vec![ar3, b.clone()],
                &(ind_base | 0x0103).to_le_bytes(),
            );
            let mut expected_a = imm_base.to_le_bytes().to_vec();
            expected_a.extend_from_slice(&0x1234_u16.to_le_bytes());
            round_trip(&mut m, name, vec![imm(0x1234), a], &expected_a);
            let mut expected_b = (imm_base | 0x0300).to_le_bytes().to_vec();
            expected_b.extend_from_slice(&0x1234_u16.to_le_bytes());
            round_trip(&mut m, name, vec![imm(0x1234), b], &expected_b);
        }

        let a = reg(&mut m, "a");
        let b = reg(&mut m, "b");
        let ar0 = mem(&mut m, "AR0");
        let ar7 = mem(&mut m, "ar7");
        round_trip(
            &mut m,
            "ld",
            vec![a.clone(), imm(3), b.clone()],
            &0xf543_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "ld",
            vec![ar0.clone(), a.clone()],
            &0x1080_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "ld",
            vec![imm(0x10), a.clone()],
            &0xe810_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "ld",
            vec![imm(0x10), imm(0), a.clone()],
            &0xe810_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "ld",
            vec![imm(0xffff), b.clone()],
            &[0x20, 0xf1, 0xff, 0xff],
        );
        round_trip(
            &mut m,
            "ld",
            vec![imm(-1), imm(4), a.clone()],
            &[0x24, 0xf0, 0xff, 0xff],
        );
        let asm = reg(&mut m, "asm");
        let arp = reg(&mut m, "arp");
        let dp = reg(&mut m, "dp");
        round_trip(&mut m, "ld", vec![imm(-5), asm], &0xed1b_u16.to_le_bytes());
        round_trip(&mut m, "ld", vec![imm(7), arp], &0xf4a7_u16.to_le_bytes());
        round_trip(&mut m, "ld", vec![imm(511), dp], &0xebff_u16.to_le_bytes());
        round_trip(
            &mut m,
            "ldu",
            vec![ar7.clone(), b.clone()],
            &0x1387_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "stl",
            vec![a.clone(), ar0],
            &0x8080_u16.to_le_bytes(),
        );
        round_trip(&mut m, "sth", vec![b, ar7], &0x8387_u16.to_le_bytes());

        let ar4 = reg(&mut m, "ar4");
        let ar5 = reg(&mut m, "ar5");
        let ar6 = reg(&mut m, "ar6");
        round_trip(
            &mut m,
            "ldm",
            vec![ar4.clone(), a],
            &0x4814_u16.to_le_bytes(),
        );
        round_trip(
            &mut m,
            "stm",
            vec![imm(0x2345), ar5.clone()],
            &[0x15, 0x77, 0x45, 0x23],
        );
        round_trip(&mut m, "pshm", vec![ar6.clone()], &0x4a16_u16.to_le_bytes());
        round_trip(&mut m, "popm", vec![ar6.clone()], &0x8a16_u16.to_le_bytes());
        let inc = Operand::TargetSpecific {
            kind: must(m.intern("post_inc")),
            fields: vec![ar4],
        };
        let dec = Operand::TargetSpecific {
            kind: must(m.intern("post_dec")),
            fields: vec![ar5],
        };
        round_trip(&mut m, "mar", vec![inc], &0x6d94_u16.to_le_bytes());
        round_trip(&mut m, "mar", vec![dec], &0x6d8d_u16.to_le_bytes());
        round_trip(&mut m, "cmpr", vec![imm(3), ar6], &0xf7ae_u16.to_le_bytes());

        for bit in [
            StatusBit::Cmpt,
            StatusBit::Frct,
            StatusBit::C16,
            StatusBit::Sxm,
            StatusBit::Ovm,
            StatusBit::Intm,
        ] {
            let op = reg(&mut m, bit.name());
            round_trip(
                &mut m,
                "ssbx",
                vec![op.clone()],
                &(0xf700 | bit.field()).to_le_bytes(),
            );
            round_trip(
                &mut m,
                "rsbx",
                vec![op],
                &(0xf600 | bit.field()).to_le_bytes(),
            );
        }
        round_trip(&mut m, "rpt", vec![imm(255)], &0xecff_u16.to_le_bytes());
        round_trip(&mut m, "rpt", vec![imm(65_535)], &[0x70, 0xf0, 0xff, 0xff]);
        round_trip(&mut m, "frame", vec![imm(-128)], &0xee80_u16.to_le_bytes());
        round_trip(&mut m, "intr", vec![imm(31)], &0xf7df_u16.to_le_bytes());
        round_trip(&mut m, "trap", vec![imm(12)], &0xf4cc_u16.to_le_bytes());
    }

    #[test]
    fn raw_fallback_endianness_and_cached_encoding() {
        let mut m = module();
        let sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [0xaa, 0xbb]
        );

        assert_eq!(encode(&mut m, "insn", vec![imm(0x1234)]), [0x34, 0x12]);
        assert!(must(backend().decode_instruction(&mut m, &[0x01])).is_none());

        // Unknown word, truncated 32-bit instructions, and non-canonical long forms fall back to raw.
        for raw_bytes in [
            vec![0xff, 0xff],
            vec![0x00, 0xf0],
            vec![0x20, 0xf0],
            vec![0x20, 0xf0, 0x05, 0x00],
            vec![0x10, 0x77],
            vec![0x70, 0xf0],
            vec![0x70, 0xf0, 0x01, 0x00],
            vec![0xba, 0xf7],
            vec![0xba, 0xf6],
        ] {
            let (mut decoded, len) =
                must(must(backend().decode_instruction(&mut m, &raw_bytes)).ok_or(()));
            assert_eq!(len, 2);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn");
            decoded.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&m, &decoded)),
                raw_bytes.get(..2).unwrap_or(&[])
            );
        }

        // Big-endian module and default-spec module.
        let mut be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Tic54x,
            Endianness::Big,
            PtrWidth::W16,
        ));
        let bytes = encode(&mut be, "nop", vec![]);
        assert_eq!(bytes, [0xf4, 0x95]);
        let (decoded, len) = must(must(backend().decode_instruction(&mut be, &bytes)).ok_or(()));
        assert_eq!(len, 2);
        assert_eq!(must(be.resolve(decoded.mnemonic)), "nop");

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Tic54x));
        assert_eq!(encode(&mut no_spec, "nop", vec![]), [0x95, 0xf4]);
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::from_target_spec(TargetSpec::v850());
        let nop = must(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0x95, 0xf4])
                .is_err()
        );

        let mut m = module();
        let a = reg(&mut m, "a");
        let ar0 = reg(&mut m, "ar0");
        let ar8 = reg(&mut m, "ar8");
        let bad = reg(&mut m, "bad");
        let arx = reg(&mut m, "arx");
        let bad_mem = Operand::Memory(MemoryOperand::new());
        let mut disp_mem = MemoryOperand::new();
        disp_mem.base = Some(Register {
            name: must(m.intern("ar0")),
            class: None,
            index: None,
        });
        disp_mem.displacement = Some(Expr::Integer(1));
        let sym_expr = Operand::Expression(Expr::Symbol(must(m.intern("sym"))));

        for (name, ops) in [
            ("unknown", vec![]),
            ("nop", vec![a.clone()]),
            ("insn", vec![]),
            ("insn", vec![imm(70_000)]),
            ("sat", vec![]),
            ("sat", vec![imm(0)]),
            ("sat", vec![bad.clone()]),
            ("abs", vec![]),
            ("add", vec![]),
            ("add", vec![imm(1)]),
            ("add", vec![a.clone(), a.clone(), a.clone(), a.clone()]),
            ("add", vec![a.clone(), imm(16)]),
            ("add", vec![a.clone(), imm(-17)]),
            ("add", vec![bad_mem, a.clone()]),
            ("add", vec![Operand::Memory(disp_mem), a.clone()]),
            ("add", vec![imm(70_000), a.clone()]),
            ("ld", vec![]),
            ("ld", vec![imm(1)]),
            ("ld", vec![imm(1), imm(16), a.clone()]),
            ("ld", vec![imm(1), bad.clone()]),
            ("ld", vec![imm(1), imm(2)]),
            ("ld", vec![imm(16), reg(&mut m, "asm")]),
            ("ld", vec![imm(8), reg(&mut m, "arp")]),
            ("ld", vec![imm(512), reg(&mut m, "dp")]),
            ("ldu", vec![a.clone()]),
            ("ldu", vec![a.clone(), a.clone()]),
            ("stl", vec![a.clone()]),
            ("ldm", vec![a.clone()]),
            ("ldm", vec![imm(0), a.clone()]),
            ("ldm", vec![ar8, a.clone()]),
            ("ldm", vec![arx, a.clone()]),
            ("ldm", vec![bad.clone(), a]),
            ("stm", vec![imm(1)]),
            ("pshm", vec![]),
            ("mar", vec![]),
            (
                "mar",
                vec![Operand::TargetSpecific {
                    kind: must(m.intern("post_inc")),
                    fields: vec![],
                }],
            ),
            (
                "mar",
                vec![Operand::TargetSpecific {
                    kind: must(m.intern("other")),
                    fields: vec![ar0.clone()],
                }],
            ),
            ("cmpr", vec![imm(0)]),
            ("cmpr", vec![imm(4), ar0]),
            ("ssbx", vec![]),
            ("ssbx", vec![imm(0)]),
            ("ssbx", vec![bad]),
            ("rpt", vec![]),
            ("rpt", vec![imm(-1)]),
            ("rpt", vec![imm(70_000)]),
            ("frame", vec![]),
            ("frame", vec![imm(128)]),
            ("intr", vec![]),
            ("intr", vec![imm(32)]),
            ("trap", vec![]),
            ("trap", vec![imm(32)]),
            ("idle", vec![]),
            ("idle", vec![imm(4)]),
            ("idle", vec![sym_expr]),
        ] {
            assert!(try_encode(&mut m, name, ops).is_err(), "{name}");
        }
        assert!(super::ar_register(&mut m, 8).is_err());
    }

    #[test]
    fn indexed_indirect_memory_operand_is_rejected() {
        let mut m = module();
        let a = reg(&mut m, "a");
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(Register {
            name: must(m.intern("ar0")),
            class: None,
            index: None,
        });
        idx_mem.index = Some(Register {
            name: must(m.intern("ar1")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut m, "add", vec![Operand::Memory(idx_mem), a]).is_err());
    }
}

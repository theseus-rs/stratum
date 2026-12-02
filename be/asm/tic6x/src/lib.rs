#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", "insn32", ".insn", ".word", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Number of structured `TMS320C6x` instruction forms plus raw word preservation.
pub const INSTRUCTION_FORMS: usize = 71 + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Texas Instruments TMS320C6x neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "32-bit bi-endian L/S/D/M functional-unit encodings for core ALU, shift, move, immediate, multiply, and control forms",
    },
    TableProvenance {
        source: "Stratum first-party Texas Instruments TMS320C6x backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const FEATURES: &[&str] = &["base", "raw", "bi-endian", "vliw-units"];
const OPERANDS: &[&str] = &["register", "immediate", "expression"];

/// Representative smoke instruction definitions for the `TMS320C6x` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0000_0078,
        mnemonic: "add.l1",
        operands: &[],
        little: &[0x78, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x78]),
    },
    StaticInstructionDef {
        opcode: 0x0000_0028,
        mnemonic: "mvk.s1",
        operands: &[],
        little: &[0x28, 0x00, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x00, 0x28]),
    },
    StaticInstructionDef {
        opcode: 0x0000_0c80,
        mnemonic: "mpy.m1",
        operands: &[],
        little: &[0x80, 0x0c, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x0c, 0x80]),
    },
];

/// Backend family metadata for `TMS320C6x`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Tic6x,
    aliases: &["tic6x", "c6x", "c6000", "tms320c6x"],
    modes: &["tic6x-le", "tic6x-be"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Texas Instruments `TMS320C6x` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Tic6x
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

/// Returns the `TMS320C6x` target backend instance.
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
        let word = encode_named(module, mnemonic, &instruction.operands)?;
        Ok(encode_u32(module, word).to_vec())
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_target(module)?;
        let [b0, b1, b2, b3, ..] = *bytes else {
            return Ok(None);
        };
        let raw = [b0, b1, b2, b3];
        let word = read_u32(module, raw);
        if let Some((opcode, mnemonic, operands)) = decode_word(module, word)? {
            let mut instruction = Instruction::new(opcode, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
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
            bytes: raw.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 4)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegFile {
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitKind {
    L,
    S,
    D,
    M,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unit {
    kind: UnitKind,
    file: RegFile,
}

impl Unit {
    fn side_bit(self) -> u32 {
        match self.file {
            RegFile::A => 0,
            RegFile::B => 2,
        }
    }

    fn suffix(self) -> &'static str {
        match (self.kind, self.file) {
            (UnitKind::L, RegFile::A) => "l1",
            (UnitKind::L, RegFile::B) => "l2",
            (UnitKind::S, RegFile::A) => "s1",
            (UnitKind::S, RegFile::B) => "s2",
            (UnitKind::D, RegFile::A) => "d1",
            (UnitKind::D, RegFile::B) => "d2",
            (UnitKind::M, RegFile::A) => "m1",
            (UnitKind::M, RegFile::B) => "m2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct C6xReg {
    file: RegFile,
    number: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriLayout {
    Dense,
    DAddSub,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmPosition {
    FirstUnsigned,
    SecondUnsigned,
}

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::Tic6x {
        return Err(Error::Unsupported(
            "TMS320C6x backend used with another ISA family",
        ));
    }
    Ok(())
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("tic6x raw operand count"));
    };
    let word = operand_u32(operand, "tic6x raw word")?;
    Ok(encode_u32(module, word).to_vec())
}

fn parse_unit_suffix(suffix: &str) -> Result<Unit> {
    let (kind, file) = match suffix.to_ascii_lowercase().as_str() {
        "l1" => (UnitKind::L, RegFile::A),
        "l2" => (UnitKind::L, RegFile::B),
        "s1" => (UnitKind::S, RegFile::A),
        "s2" => (UnitKind::S, RegFile::B),
        "d1" => (UnitKind::D, RegFile::A),
        "d2" => (UnitKind::D, RegFile::B),
        "m1" => (UnitKind::M, RegFile::A),
        "m2" => (UnitKind::M, RegFile::B),
        _ => return Err(Error::Unsupported("tic6x functional unit")),
    };
    Ok(Unit { kind, file })
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    if mnemonic.eq_ignore_ascii_case("nop") {
        return encode_nop(operands);
    }
    let Some((op_name, unit_text)) = mnemonic.split_once('.') else {
        return Err(Error::Unsupported("tic6x instruction"));
    };
    let unit = parse_unit_suffix(unit_text)?;
    match op_name.to_ascii_lowercase().as_str() {
        "add" => encode_add(module, unit, operands),
        "sub" => encode_sub(module, unit, operands),
        "and" => encode_tri_or_imm(
            module,
            unit,
            operands,
            tri_base_and,
            imm_base_and,
            ImmPosition::FirstUnsigned,
        ),
        "or" => encode_tri_or_imm(
            module,
            unit,
            operands,
            tri_base_or,
            imm_base_or,
            ImmPosition::FirstUnsigned,
        ),
        "xor" => encode_tri_or_imm(
            module,
            unit,
            operands,
            tri_base_xor,
            imm_base_xor,
            ImmPosition::FirstUnsigned,
        ),
        "shl" => encode_tri_or_imm(
            module,
            unit,
            operands,
            tri_base_shl,
            imm_base_shl,
            ImmPosition::SecondUnsigned,
        ),
        "shr" => encode_tri_or_imm(
            module,
            unit,
            operands,
            tri_base_shr,
            imm_base_shr,
            ImmPosition::SecondUnsigned,
        ),
        "mv" => encode_mv(module, unit, operands),
        "mvk" => encode_mvk(module, unit, operands),
        "mpy" => encode_reg_reg_reg(module, unit, operands, tri_base_mpy),
        _ => Err(Error::Unsupported("tic6x instruction")),
    }
}

fn encode_nop(operands: &[Operand]) -> Result<u32> {
    match operands {
        [] => Ok(0),
        [count_op] => {
            let count = operand_value(count_op, "tic6x nop count")?;
            if (1..=9).contains(&count) {
                let encoded = u32::try_from(count - 1).unwrap_or(0);
                Ok(encoded << 13)
            } else {
                Err(Error::ValueOutOfRange("tic6x nop count"))
            }
        }
        _ => Err(Error::Malformed("tic6x operand count")),
    }
}

fn encode_add(module: &AsmModule, unit: Unit, operands: &[Operand]) -> Result<u32> {
    let [op0, op1, op2] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    if unit.kind == UnitKind::D && is_imm(op1) {
        let src = parse_reg(module, op0)?;
        let field = uimm5_field(operand_value(op1, "tic6x uimm5")?)?;
        let dst = parse_reg(module, op2)?;
        return reg_imm_word(unit, imm_base_add(unit)?, field, src, dst);
    }
    if unit.kind != UnitKind::D && is_imm(op0) {
        let field = simm5_field(operand_value(op0, "tic6x simm5")?)?;
        let src = parse_reg(module, op1)?;
        let dst = parse_reg(module, op2)?;
        return reg_imm_word(unit, imm_base_add(unit)?, field, src, dst);
    }
    encode_reg_reg_reg(module, unit, operands, tri_base_add)
}

fn encode_sub(module: &AsmModule, unit: Unit, operands: &[Operand]) -> Result<u32> {
    let [op0, op1, op2] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    if is_imm(op1) {
        let src = parse_reg(module, op0)?;
        let imm = operand_value(op1, "tic6x imm5")?;
        let dst = parse_reg(module, op2)?;
        let field = if unit.kind == UnitKind::D {
            uimm5_field(imm)?
        } else {
            sub_simm5_field(imm)?
        };
        return reg_imm_word(unit, imm_base_sub(unit)?, field, src, dst);
    }
    encode_reg_reg_reg(module, unit, operands, tri_base_sub)
}

fn encode_tri_or_imm(
    module: &AsmModule,
    unit: Unit,
    operands: &[Operand],
    tri_base: fn(Unit) -> Result<(u32, TriLayout)>,
    imm_base: fn(Unit) -> Result<u32>,
    imm_pos: ImmPosition,
) -> Result<u32> {
    let [op0, op1, op2] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    match imm_pos {
        ImmPosition::FirstUnsigned if is_imm(op0) => {
            let field = uimm5_field(operand_value(op0, "tic6x uimm5")?)?;
            let src = parse_reg(module, op1)?;
            let dst = parse_reg(module, op2)?;
            return reg_imm_word(unit, imm_base(unit)?, field, src, dst);
        }
        ImmPosition::SecondUnsigned if is_imm(op1) => {
            let src = parse_reg(module, op0)?;
            let field = uimm5_field(operand_value(op1, "tic6x uimm5")?)?;
            let dst = parse_reg(module, op2)?;
            return reg_imm_word(unit, imm_base(unit)?, field, src, dst);
        }
        _ => {}
    }
    encode_reg_reg_reg(module, unit, operands, tri_base)
}

fn encode_reg_reg_reg(
    module: &AsmModule,
    unit: Unit,
    operands: &[Operand],
    base_fn: fn(Unit) -> Result<(u32, TriLayout)>,
) -> Result<u32> {
    let [op0, op1, op2] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    let src1 = parse_reg(module, op0)?;
    let src2 = parse_reg(module, op1)?;
    let dst = parse_reg(module, op2)?;
    check_side(unit, &[src1, src2, dst])?;
    let (base, layout) = base_fn(unit)?;
    Ok(match layout {
        TriLayout::Dense => {
            base | unit.side_bit() | (src1.number << 13) | (src2.number << 18) | (dst.number << 23)
        }
        TriLayout::DAddSub => {
            base | unit.side_bit() | (src1.number << 18) | (src2.number << 13) | (dst.number << 23)
        }
    })
}

fn reg_imm_word(unit: Unit, base: u32, imm: u32, src: C6xReg, dst: C6xReg) -> Result<u32> {
    check_side(unit, &[src, dst])?;
    Ok(base | unit.side_bit() | (imm << 13) | (src.number << 18) | (dst.number << 23))
}

fn encode_mv(module: &AsmModule, unit: Unit, operands: &[Operand]) -> Result<u32> {
    let [op0, op1] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    let src = parse_reg(module, op0)?;
    let dst = parse_reg(module, op1)?;
    check_side(unit, &[src, dst])?;
    let base = match unit.kind {
        UnitKind::L => 0x0fd8,
        UnitKind::S => 0x06a0,
        UnitKind::D => 0x08f0,
        UnitKind::M => return Err(Error::Unsupported("tic6x mv unit")),
    };
    Ok(base | unit.side_bit() | (src.number << 18) | (dst.number << 23))
}

fn encode_mvk(module: &AsmModule, unit: Unit, operands: &[Operand]) -> Result<u32> {
    let [op0, op1] = operands else {
        return Err(Error::Malformed("tic6x operand count"));
    };
    let imm = operand_value(op0, "tic6x mvk immediate")?;
    let dst = parse_reg(module, op1)?;
    check_side(unit, &[dst])?;
    let (base, field, shift) = match unit.kind {
        UnitKind::L => (0xa358, simm5_field(imm)?, 18),
        UnitKind::S => (0x0028, simm16_field(imm)?, 7),
        UnitKind::D => (0x0040, simm5_field(imm)?, 13),
        UnitKind::M => return Err(Error::Unsupported("tic6x mvk unit")),
    };
    Ok(base | unit.side_bit() | (field << shift) | (dst.number << 23))
}

fn tri_base_add(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x0078, TriLayout::Dense)),
        UnitKind::S => Ok((0x01e0, TriLayout::Dense)),
        UnitKind::D => Ok((0x0840, TriLayout::DAddSub)),
        UnitKind::M => Err(Error::Unsupported("tic6x add unit")),
    }
}

fn tri_base_sub(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x00f8, TriLayout::Dense)),
        UnitKind::S => Ok((0x05e0, TriLayout::Dense)),
        UnitKind::D => Ok((0x08c0, TriLayout::DAddSub)),
        UnitKind::M => Err(Error::Unsupported("tic6x sub unit")),
    }
}

fn tri_base_and(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x0f78, TriLayout::Dense)),
        UnitKind::S => Ok((0x07e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x and unit")),
    }
}

fn tri_base_or(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x0ff8, TriLayout::Dense)),
        UnitKind::S => Ok((0x06e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x or unit")),
    }
}

fn tri_base_xor(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x0df8, TriLayout::Dense)),
        UnitKind::S => Ok((0x02e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x xor unit")),
    }
}

fn tri_base_shl(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::S => Ok((0x0ce0, TriLayout::DAddSub)),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x shl unit")),
    }
}

fn tri_base_shr(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::S => Ok((0x0de0, TriLayout::DAddSub)),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x shr unit")),
    }
}

fn tri_base_mpy(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::M => Ok((0x0c80, TriLayout::Dense)),
        UnitKind::L | UnitKind::S | UnitKind::D => Err(Error::Unsupported("tic6x mpy unit")),
    }
}

fn imm_base_add(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x0058),
        UnitKind::S => Ok(0x01a0),
        UnitKind::D => Ok(0x0940),
        UnitKind::M => Err(Error::Unsupported("tic6x add unit")),
    }
}

fn imm_base_sub(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x0058),
        UnitKind::S => Ok(0x01a0),
        UnitKind::D => Ok(0x09c0),
        UnitKind::M => Err(Error::Unsupported("tic6x sub unit")),
    }
}

fn imm_base_and(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x0f58),
        UnitKind::S => Ok(0x07a0),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x and unit")),
    }
}

fn imm_base_or(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x0fd8),
        UnitKind::S => Ok(0x06a0),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x or unit")),
    }
}

fn imm_base_xor(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x0dd8),
        UnitKind::S => Ok(0x02a0),
        UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x xor unit")),
    }
}

fn imm_base_shl(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::S => Ok(0x0ca0),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x shl unit")),
    }
}

fn imm_base_shr(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::S => Ok(0x0da0),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::Unsupported("tic6x shr unit")),
    }
}

type DecodedC6x = (u32, stratum_asm::Symbol, Vec<Operand>);

#[expect(
    clippy::too_many_lines,
    reason = "single TMS320C6x decoder maps every functional-unit opcode cleanly"
)]
fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<DecodedC6x>> {
    if (word & 0xf000_0001) != 0 {
        return Ok(None);
    }
    if word == 0 {
        return Ok(Some((0, module.intern("nop")?, Vec::new())));
    }
    if (word & 0xfffe_1fff) == 0 {
        let count = ((word >> 13) & 0x0f) + 1;
        if (2..=9).contains(&count) {
            return Ok(Some((
                0,
                module.intern("nop")?,
                vec![Operand::Immediate(Expr::Integer(i128::from(count)))],
            )));
        }
        return Ok(None);
    }

    let file = if (word & 2) == 0 {
        RegFile::A
    } else {
        RegFile::B
    };
    let dst = (word >> 23) & 0x1f;
    let src2 = (word >> 18) & 0x1f;
    let src1 = (word >> 13) & 0x1f;

    if (word & 0x0000_007d) == 0x0028 {
        let unit = Unit {
            kind: UnitKind::S,
            file,
        };
        let imm = sign_extend_16((word >> 7) & 0xffff);
        return Ok(Some((
            0x0028,
            intern_unit_mnemonic(module, "mvk", unit)?,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(imm))),
                reg_operand(module, file, dst)?,
            ],
        )));
    }
    if (word & 0x0003_fffd) == 0xa358 {
        let unit = Unit {
            kind: UnitKind::L,
            file,
        };
        let imm = sign_extend_5(src2);
        return Ok(Some((
            0xa358,
            intern_unit_mnemonic(module, "mvk", unit)?,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(imm))),
                reg_operand(module, file, dst)?,
            ],
        )));
    }
    if (word & 0x007c_1ffd) == 0x0040 {
        let unit = Unit {
            kind: UnitKind::D,
            file,
        };
        let imm = sign_extend_5(src1);
        return Ok(Some((
            0x0040,
            intern_unit_mnemonic(module, "mvk", unit)?,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(imm))),
                reg_operand(module, file, dst)?,
            ],
        )));
    }
    if (word & 0x0003_fffd) == 0x08f0 {
        let unit = Unit {
            kind: UnitKind::D,
            file,
        };
        return Ok(Some((
            0x08f0,
            intern_unit_mnemonic(module, "mv", unit)?,
            vec![
                reg_operand(module, file, src2)?,
                reg_operand(module, file, dst)?,
            ],
        )));
    }

    let low = word & 0x1ffd;
    let decoded = match low {
        0x0078 => Some(("add", UnitKind::L, DecKind::RegDense)),
        0x01e0 => Some(("add", UnitKind::S, DecKind::RegDense)),
        0x0840 => Some(("add", UnitKind::D, DecKind::RegSwapped)),
        0x0058 => Some(("add", UnitKind::L, DecKind::Simm5First)),
        0x01a0 => Some(("add", UnitKind::S, DecKind::Simm5First)),
        0x0940 => Some(("add", UnitKind::D, DecKind::Uimm5Second)),
        0x00f8 => Some(("sub", UnitKind::L, DecKind::RegDense)),
        0x05e0 => Some(("sub", UnitKind::S, DecKind::RegDense)),
        0x08c0 => Some(("sub", UnitKind::D, DecKind::RegSwapped)),
        0x09c0 => Some(("sub", UnitKind::D, DecKind::Uimm5Second)),
        0x0f78 => Some(("and", UnitKind::L, DecKind::RegDense)),
        0x07e0 => Some(("and", UnitKind::S, DecKind::RegDense)),
        0x0f58 => Some(("and", UnitKind::L, DecKind::Uimm5First)),
        0x07a0 => Some(("and", UnitKind::S, DecKind::Uimm5First)),
        0x0ff8 => Some(("or", UnitKind::L, DecKind::RegDense)),
        0x06e0 => Some(("or", UnitKind::S, DecKind::RegDense)),
        0x0fd8 => Some(("or", UnitKind::L, DecKind::OrOrMv)),
        0x06a0 => Some(("or", UnitKind::S, DecKind::OrOrMv)),
        0x0df8 => Some(("xor", UnitKind::L, DecKind::RegDense)),
        0x02e0 => Some(("xor", UnitKind::S, DecKind::RegDense)),
        0x0dd8 => Some(("xor", UnitKind::L, DecKind::Uimm5First)),
        0x02a0 => Some(("xor", UnitKind::S, DecKind::Uimm5First)),
        0x0ce0 => Some(("shl", UnitKind::S, DecKind::RegSwapped)),
        0x0ca0 => Some(("shl", UnitKind::S, DecKind::Uimm5Second)),
        0x0de0 => Some(("shr", UnitKind::S, DecKind::RegSwapped)),
        0x0da0 => Some(("shr", UnitKind::S, DecKind::Uimm5Second)),
        0x0c80 => Some(("mpy", UnitKind::M, DecKind::RegDense)),
        _ => None,
    };
    let Some((base_name, kind, dec_kind)) = decoded else {
        return Ok(None);
    };
    let unit = Unit { kind, file };
    let (name, operands) = match dec_kind {
        DecKind::RegDense => (
            base_name,
            vec![
                reg_operand(module, file, src1)?,
                reg_operand(module, file, src2)?,
                reg_operand(module, file, dst)?,
            ],
        ),
        DecKind::RegSwapped => (
            base_name,
            vec![
                reg_operand(module, file, src2)?,
                reg_operand(module, file, src1)?,
                reg_operand(module, file, dst)?,
            ],
        ),
        DecKind::Simm5First => (
            base_name,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(sign_extend_5(src1)))),
                reg_operand(module, file, src2)?,
                reg_operand(module, file, dst)?,
            ],
        ),
        DecKind::Uimm5Second => (
            base_name,
            vec![
                reg_operand(module, file, src2)?,
                Operand::Immediate(Expr::Integer(i128::from(src1))),
                reg_operand(module, file, dst)?,
            ],
        ),
        DecKind::OrOrMv if src1 == 0 => (
            "mv",
            vec![
                reg_operand(module, file, src2)?,
                reg_operand(module, file, dst)?,
            ],
        ),
        DecKind::Uimm5First | DecKind::OrOrMv => (
            base_name,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(src1))),
                reg_operand(module, file, src2)?,
                reg_operand(module, file, dst)?,
            ],
        ),
    };
    Ok(Some((
        low,
        intern_unit_mnemonic(module, name, unit)?,
        operands,
    )))
}

#[derive(Debug, Clone, Copy)]
enum DecKind {
    RegDense,
    RegSwapped,
    Simm5First,
    Uimm5First,
    Uimm5Second,
    OrOrMv,
}

fn intern_unit_mnemonic(
    module: &mut AsmModule,
    name: &str,
    unit: Unit,
) -> Result<stratum_asm::Symbol> {
    let full = format!("{name}.{}", unit.suffix());
    module.intern(&full)
}

fn check_side(unit: Unit, regs: &[C6xReg]) -> Result<()> {
    if regs.iter().all(|reg| reg.file == unit.file) {
        Ok(())
    } else {
        Err(Error::Unsupported("tic6x cross-side register file"))
    }
}

fn parse_reg(module: &AsmModule, operand: &Operand) -> Result<C6xReg> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tic6x register operand"));
    };
    let name = module.resolve(reg.name)?;
    let (file, rest) = match name.as_bytes().first() {
        Some(b'a' | b'A') => (RegFile::A, name.get(1..).unwrap_or("")),
        Some(b'b' | b'B') => (RegFile::B, name.get(1..).unwrap_or("")),
        _ => return Err(Error::Malformed("tic6x register name")),
    };
    let number: u32 = rest
        .parse()
        .map_err(|_| Error::Malformed("tic6x register number"))?;
    if number < 32 {
        Ok(C6xReg { file, number })
    } else {
        Err(Error::ValueOutOfRange("tic6x register number"))
    }
}

fn reg_operand(module: &mut AsmModule, file: RegFile, number: u32) -> Result<Operand> {
    let (prefix, class, base) = match file {
        RegFile::A => ('a', "file_a", 0_u16),
        RegFile::B => ('b', "file_b", 32_u16),
    };
    let text = format!("{prefix}{number}");
    let index = base + u16::try_from(number).unwrap_or(0);
    Ok(Operand::Register(Register {
        name: module.intern(&text)?,
        class: Some(module.intern(class)?),
        index: Some(index),
    }))
}

fn is_imm(operand: &Operand) -> bool {
    matches!(operand, Operand::Immediate(_) | Operand::Expression(_))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    u32::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn simm5_field(value: i128) -> Result<u32> {
    if (-16..=15).contains(&value) {
        Ok(u32::try_from(value & 0x1f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic6x simm5"))
    }
}

fn sub_simm5_field(value: i128) -> Result<u32> {
    if (-15..=16).contains(&value) {
        Ok(u32::try_from((-value) & 0x1f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic6x sub simm5"))
    }
}

fn uimm5_field(value: i128) -> Result<u32> {
    if (0..=31).contains(&value) {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic6x uimm5"))
    }
}

fn simm16_field(value: i128) -> Result<u32> {
    if (-32_768..=32_767).contains(&value) {
        Ok(u32::try_from(value & 0xffff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tic6x simm16"))
    }
}

fn sign_extend_5(raw: u32) -> i8 {
    let raw = (raw & 0x1f) as u8;
    if (raw & 0x10) != 0 {
        i8::from_le_bytes([raw | 0xe0])
    } else {
        i8::from_le_bytes([raw])
    }
}

fn sign_extend_16(raw: u32) -> i16 {
    let bytes = u16::try_from(raw & 0xffff).unwrap_or(0).to_le_bytes();
    i16::from_le_bytes(bytes)
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u32(module: &AsmModule, bytes: [u8; 4]) -> u32 {
    match endian(module) {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    }
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap validated test inputs"
)]
mod tests {
    use super::{INSTRUCTION_FORMS, INSTRUCTIONS, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test input should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::tic6x())
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        })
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

    fn round_trip(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
        expected_mnemonic: &str,
    ) -> Vec<u8> {
        let bytes = encode(module, mnemonic, operands);
        assert_eq!(bytes.len(), 4);
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, &bytes)).ok_or(()));
        assert_eq!(consumed, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), expected_mnemonic);
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
        bytes
    }

    #[test]
    fn metadata_and_smoke_table() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Tic6x);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Tic6x);
        assert_eq!(INSTRUCTIONS.len(), 4);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single test exercises every TMS320C6x form round-trip"
    )]
    #[test]
    fn all_structured_forms_round_trip_cache_free() {
        let mut m = module();

        assert_eq!(round_trip(&mut m, "nop", vec![], "nop"), [0, 0, 0, 0]);
        assert_eq!(round_trip(&mut m, "nop", vec![imm(1)], "nop"), [0, 0, 0, 0]);
        assert_eq!(
            round_trip(&mut m, "nop", vec![imm(9)], "nop"),
            0x0001_0000_u32.to_le_bytes()
        );

        for (side, p) in [("1", "a"), ("2", "b")] {
            let r0 = reg(&mut m, &format!("{p}0"));
            let r1 = reg(&mut m, &format!("{p}1"));
            let r2 = reg(&mut m, &format!("{p}2"));
            let r29 = reg(&mut m, &format!("{p}29"));
            let r30 = reg(&mut m, &format!("{p}30"));
            let r31 = reg(&mut m, &format!("{p}31"));

            for u in ["l", "s", "d"] {
                let add_m = format!("add.{u}{side}");
                let sub_m = format!("sub.{u}{side}");
                let mv_m = format!("mv.{u}{side}");
                let const_m = format!("mvk.{u}{side}");
                round_trip(
                    &mut m,
                    &add_m,
                    vec![r31.clone(), r30.clone(), r29.clone()],
                    &add_m,
                );
                round_trip(
                    &mut m,
                    &sub_m,
                    vec![r31.clone(), r30.clone(), r29.clone()],
                    &sub_m,
                );
                round_trip(&mut m, &mv_m, vec![r31.clone(), r0.clone()], &mv_m);
                round_trip(&mut m, &const_m, vec![imm(-16), r2.clone()], &const_m);
                round_trip(&mut m, &const_m, vec![imm(15), r2.clone()], &const_m);
            }
            round_trip(
                &mut m,
                &format!("mvk.s{side}"),
                vec![imm(-32_768), r1.clone()],
                &format!("mvk.s{side}"),
            );
            round_trip(
                &mut m,
                &format!("mvk.s{side}"),
                vec![imm(32_767), r1.clone()],
                &format!("mvk.s{side}"),
            );

            // Immediate add/sub on L, S, D
            for u in ["l", "s"] {
                let add_m = format!("add.{u}{side}");
                let sub_m = format!("sub.{u}{side}");
                round_trip(
                    &mut m,
                    &add_m,
                    vec![imm(-16), r1.clone(), r2.clone()],
                    &add_m,
                );
                round_trip(
                    &mut m,
                    &add_m,
                    vec![imm(15), r1.clone(), r2.clone()],
                    &add_m,
                );
                // sub.l / sub.s with immediate encodes as canonical add with negated immediate.
                round_trip(
                    &mut m,
                    &sub_m,
                    vec![r1.clone(), imm(16), r2.clone()],
                    &add_m,
                );
                round_trip(
                    &mut m,
                    &sub_m,
                    vec![r1.clone(), imm(-15), r2.clone()],
                    &add_m,
                );
            }
            round_trip(
                &mut m,
                &format!("add.d{side}"),
                vec![r1.clone(), imm(31), r2.clone()],
                &format!("add.d{side}"),
            );
            round_trip(
                &mut m,
                &format!("sub.d{side}"),
                vec![r1.clone(), imm(31), r2.clone()],
                &format!("sub.d{side}"),
            );

            // Logical ops on L and S
            for op in ["and", "or", "xor"] {
                for u in ["l", "s"] {
                    let name = format!("{op}.{u}{side}");
                    round_trip(
                        &mut m,
                        &name,
                        vec![r0.clone(), r1.clone(), r2.clone()],
                        &name,
                    );
                    round_trip(&mut m, &name, vec![imm(5), r1.clone(), r2.clone()], &name);
                }
            }
            // or with immediate 0 aliases mv
            round_trip(
                &mut m,
                &format!("or.l{side}"),
                vec![imm(0), r1.clone(), r2.clone()],
                &format!("mv.l{side}"),
            );

            // Shifts on S and multiply on M
            for op in ["shl", "shr"] {
                let name = format!("{op}.s{side}");
                round_trip(
                    &mut m,
                    &name,
                    vec![r0.clone(), r1.clone(), r2.clone()],
                    &name,
                );
                round_trip(&mut m, &name, vec![r0.clone(), imm(31), r2.clone()], &name);
            }
            let mpy_m = format!("mpy.m{side}");
            round_trip(&mut m, &mpy_m, vec![r0, r1, r2], &mpy_m);
        }

        // Verify exact byte values against architectural encodings.
        let a31 = reg(&mut m, "A31");
        let a30 = reg(&mut m, "A30");
        let a29 = reg(&mut m, "A29");
        assert_eq!(
            encode(&mut m, "ADD.L1", vec![a31, a30, a29]),
            [0x78, 0xe0, 0xfb, 0x0e]
        );
        let b31 = reg(&mut m, "B31");
        let b30 = reg(&mut m, "B30");
        let b29 = reg(&mut m, "B29");
        assert_eq!(
            encode(&mut m, "SUB.D2", vec![b31.clone(), b30, b29]),
            [0xc2, 0xc8, 0xff, 0x0e]
        );
        let b0 = reg(&mut m, "B0");
        assert_eq!(
            encode(&mut m, "mv.s2", vec![b31, b0]),
            [0xa2, 0x06, 0x7c, 0x00]
        );
        let a0 = reg(&mut m, "A0");
        assert_eq!(
            encode(&mut m, "mvk.S1", vec![imm(0x10), a0]),
            [0x28, 0x08, 0x00, 0x00]
        );
    }

    #[test]
    fn raw_fallback_endianness_and_cached_encoding() {
        let mut m = module();
        let sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [1, 2, 3, 4]
        );

        assert_eq!(
            encode(&mut m, "insn", vec![imm(0x1122_3344)]),
            [0x44, 0x33, 0x22, 0x11]
        );
        assert!(must(backend().decode_instruction(&mut m, &[0, 0, 0])).is_none());

        // Parallel bit set, non-zero predicate, invalid nop count, and unknown opcode fall back to raw.
        for word in [0x0000_0001_u32, 0x1000_0000, 0x0001_2000, 0x0000_0004] {
            let bytes = word.to_le_bytes();
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, &bytes)).ok_or(()));
            assert_eq!(consumed, 4);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn");
            decoded.encoding = None;
            assert_eq!(must(backend().encode_instruction(&m, &decoded)), bytes);
        }

        let mut be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Tic6x,
            Endianness::Big,
            PtrWidth::W32,
        ));
        let a0 = reg(&mut be, "a0");
        let bytes = encode(&mut be, "mvk.s1", vec![imm(0x10), a0]);
        assert_eq!(bytes, [0x00, 0x00, 0x08, 0x28]);
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(&mut be, &bytes)).ok_or(()));
        assert_eq!(consumed, 4);
        assert_eq!(must(be.resolve(decoded.mnemonic)), "mvk.s1");
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&be, &decoded)), bytes);

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Tic6x));
        assert_eq!(encode(&mut no_spec, "nop", vec![]), [0, 0, 0, 0]);
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::from_target_spec(TargetSpec::tic54x());
        let nop = must(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0, 0, 0, 0])
                .is_err()
        );

        let mut m = module();
        let a0 = reg(&mut m, "a0");
        let a1 = reg(&mut m, "a1");
        let a2 = reg(&mut m, "a2");
        let b0 = reg(&mut m, "b0");
        let z0 = reg(&mut m, "z0");
        let ax = reg(&mut m, "ax");
        let a32 = reg(&mut m, "a32");
        let sym_expr = Operand::Expression(Expr::Symbol(must(m.intern("sym"))));

        for (name, ops) in [
            ("unknown", vec![]),
            ("add.q1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("bogus.l1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("insn", vec![]),
            ("insn", vec![imm(-1)]),
            ("nop", vec![imm(0)]),
            ("nop", vec![imm(10)]),
            ("nop", vec![imm(1), imm(2)]),
            ("nop", vec![sym_expr]),
            ("add.l1", vec![a0.clone(), a1.clone()]),
            ("sub.l1", vec![a0.clone(), a1.clone()]),
            ("and.l1", vec![a0.clone(), a1.clone()]),
            ("mpy.m1", vec![a0.clone(), a1.clone()]),
            ("mv.l1", vec![a0.clone()]),
            ("mvk.s1", vec![imm(1)]),
            ("add.m1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("sub.m1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("and.d1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("or.d1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("xor.d1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("shl.l1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("shr.d1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("mpy.l1", vec![a0.clone(), a1.clone(), a2.clone()]),
            ("add.m1", vec![imm(1), a1.clone(), a2.clone()]),
            ("sub.m1", vec![a0.clone(), imm(1), a2.clone()]),
            ("and.d1", vec![imm(1), a1.clone(), a2.clone()]),
            ("or.d1", vec![imm(1), a1.clone(), a2.clone()]),
            ("xor.d1", vec![imm(1), a1.clone(), a2.clone()]),
            ("shl.l1", vec![a0.clone(), imm(1), a2.clone()]),
            ("shr.d1", vec![a0.clone(), imm(1), a2.clone()]),
            ("mv.m1", vec![a0.clone(), a1.clone()]),
            ("mvk.m1", vec![imm(1), a0.clone()]),
            ("add.l1", vec![b0, a1.clone(), a2.clone()]),
            ("add.l1", vec![z0, a1.clone(), a2.clone()]),
            ("add.l1", vec![ax, a1.clone(), a2.clone()]),
            ("add.l1", vec![a32, a1.clone(), a2.clone()]),
            ("mv.l1", vec![imm(1), a1.clone()]),
            ("add.l1", vec![imm(16), a1.clone(), a2.clone()]),
            ("sub.l1", vec![a1.clone(), imm(-16), a2.clone()]),
            ("shl.s1", vec![a1, imm(32), a2]),
            ("mvk.s1", vec![imm(32_768), a0]),
        ] {
            assert!(try_encode(&mut m, name, ops).is_err(), "{name}");
        }
    }
}

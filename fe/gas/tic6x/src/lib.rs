#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;

/// A classification of a `TIC6X` GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A `TIC6X` GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.kind, f)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible `TIC6X` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegFile {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitKind {
    L,
    S,
    D,
    M,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Register {
    file: RegFile,
    number: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Unit {
    kind: UnitKind,
    file: RegFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriLayout {
    Dense,
    DAddSub,
}

/// Encodes a single `TIC6X` core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded 32-bit non-parallel core: `nop`, register/immediate `add`/`sub` on
/// `.L`/`.S`/`.D`, register/immediate `and`/`or`/`xor` on `.L`/`.S`, `shl`/`shr` on `.S`, `mv`
/// on `.L`/`.S`/`.D`, `mvk` on `.L`/`.S`/`.D`, and `mpy` on `.M`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or the unit/register-file combination is outside the covered core.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    match mnemonic.as_str() {
        "nop" => fixed(operands),
        "add" => add(operands),
        "sub" => sub(operands),
        "and" => tri_or_imm(
            operands,
            tri_base_and,
            imm_base_and,
            ImmPosition::FirstUnsigned,
        ),
        "or" => tri_or_imm(
            operands,
            tri_base_or,
            imm_base_or,
            ImmPosition::FirstUnsigned,
        ),
        "xor" => tri_or_imm(
            operands,
            tri_base_xor,
            imm_base_xor,
            ImmPosition::FirstUnsigned,
        ),
        "shl" => tri_or_imm(
            operands,
            tri_base_shl,
            imm_base_shl,
            ImmPosition::SecondUnsigned,
        ),
        "shr" => tri_or_imm(
            operands,
            tri_base_shr,
            imm_base_shr,
            ImmPosition::SecondUnsigned,
        ),
        "mv" => reg_reg(operands),
        "mvk" => mvk(operands),
        "mpy" => reg_reg_reg(operands, tri_base_mpy),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn fixed(operands: &str) -> Result<Vec<u8>> {
    if operands.trim().is_empty() {
        Ok(emit32(0))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit32(word: u32) -> Vec<u8> {
    word.to_le_bytes().to_vec()
}

fn split_unit_operands(operands: &str) -> Result<(Unit, Vec<&str>)> {
    let trimmed = operands.trim();
    let (unit, rest) = match trimmed.split_once(char::is_whitespace) {
        Some(parts) => parts,
        None if trimmed.is_empty() => return Err(Error::new(ErrorKind::OperandCount)),
        None => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let unit = parse_unit(unit)?;
    let ops = rest
        .split(',')
        .map(str::trim)
        .filter(|operand| !operand.is_empty())
        .collect();
    Ok((unit, ops))
}

fn operand<'a>(ops: &[&'a str], index: usize) -> Result<&'a str> {
    ops.get(index)
        .copied()
        .ok_or(Error::new(ErrorKind::OperandCount))
}

fn exact(ops: &[&str], count: usize) -> Result<()> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn parse_unit(text: &str) -> Result<Unit> {
    let (kind, file) = match text {
        unit if unit.eq_ignore_ascii_case(".l1") => (UnitKind::L, RegFile::A),
        unit if unit.eq_ignore_ascii_case(".l2") => (UnitKind::L, RegFile::B),
        unit if unit.eq_ignore_ascii_case(".s1") => (UnitKind::S, RegFile::A),
        unit if unit.eq_ignore_ascii_case(".s2") => (UnitKind::S, RegFile::B),
        unit if unit.eq_ignore_ascii_case(".d1") => (UnitKind::D, RegFile::A),
        unit if unit.eq_ignore_ascii_case(".d2") => (UnitKind::D, RegFile::B),
        unit if unit.eq_ignore_ascii_case(".m1") => (UnitKind::M, RegFile::A),
        unit if unit.eq_ignore_ascii_case(".m2") => (UnitKind::M, RegFile::B),
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    Ok(Unit { kind, file })
}

fn parse_reg(text: &str) -> Result<Register> {
    let (file, body) = match text.as_bytes().first() {
        Some(b'a' | b'A') => (RegFile::A, text.get(1..).unwrap_or("")),
        Some(b'b' | b'B') => (RegFile::B, text.get(1..).unwrap_or("")),
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 31 {
        Ok(Register { file, number })
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let (negative, body) = match text.strip_prefix('-') {
        Some(body) => (true, body),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        Some(hex) => i64::from_str_radix(hex, 16),
        None => body.parse::<i64>(),
    }
    .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    Ok(if negative { -magnitude } else { magnitude })
}

fn simm5_field(imm: i64) -> Result<u32> {
    if (-16..=15).contains(&imm) {
        Ok(u32::try_from(imm.rem_euclid(32)).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn sub_simm5_field(imm: i64) -> Result<u32> {
    if (-15..=16).contains(&imm) {
        Ok(u32::try_from((-imm).rem_euclid(32)).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm5_field(imm: i64) -> Result<u32> {
    if (0..=31).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm16_field(imm: i64) -> Result<u32> {
    if (-32_768..=32_767).contains(&imm) {
        Ok(u32::try_from(imm.rem_euclid(65_536)).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn check_side(unit: Unit, regs: &[Register]) -> Result<()> {
    if regs.iter().all(|reg| reg.file == unit.file) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn side_bit(unit: Unit) -> u32 {
    match unit.file {
        RegFile::A => 0,
        RegFile::B => 2,
    }
}

fn tri_base_add(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0x78, TriLayout::Dense)),
        UnitKind::S => Ok((0x1e0, TriLayout::Dense)),
        UnitKind::D => Ok((0x840, TriLayout::DAddSub)),
        UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_sub(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0xf8, TriLayout::Dense)),
        UnitKind::S => Ok((0x5e0, TriLayout::Dense)),
        UnitKind::D => Ok((0x8c0, TriLayout::DAddSub)),
        UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_and(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0xf78, TriLayout::Dense)),
        UnitKind::S => Ok((0x7e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_or(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0xff8, TriLayout::Dense)),
        UnitKind::S => Ok((0x6e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_xor(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::L => Ok((0xdf8, TriLayout::Dense)),
        UnitKind::S => Ok((0x2e0, TriLayout::Dense)),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_shl(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::S => Ok((0xce0, TriLayout::DAddSub)),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_shr(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::S => Ok((0xde0, TriLayout::DAddSub)),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_base_mpy(unit: Unit) -> Result<(u32, TriLayout)> {
    match unit.kind {
        UnitKind::M => Ok((0xc80, TriLayout::Dense)),
        UnitKind::L | UnitKind::S | UnitKind::D => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn reg_reg_reg(operands: &str, base: fn(Unit) -> Result<(u32, TriLayout)>) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    let src1 = parse_reg(operand(&ops, 0)?)?;
    let src2 = parse_reg(operand(&ops, 1)?)?;
    let dst = parse_reg(operand(&ops, 2)?)?;
    exact(&ops, 3)?;
    check_side(unit, &[src1, src2, dst])?;
    let (base, layout) = base(unit)?;
    let word = match layout {
        TriLayout::Dense => {
            base | side_bit(unit) | (src1.number << 13) | (src2.number << 18) | (dst.number << 23)
        }
        TriLayout::DAddSub => {
            base | side_bit(unit) | (src1.number << 18) | (src2.number << 13) | (dst.number << 23)
        }
    };
    Ok(emit32(word))
}

fn add(operands: &str) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    exact(&ops, 3)?;
    if unit.kind == UnitKind::D {
        if let Ok(imm) = parse_imm(operand(&ops, 1)?) {
            let src = parse_reg(operand(&ops, 0)?)?;
            let dst = parse_reg(operand(&ops, 2)?)?;
            return reg_imm_word(unit, imm_base_add(unit)?, uimm5_field(imm)?, src, dst);
        }
    } else if let Ok(imm) = parse_imm(operand(&ops, 0)?) {
        let src = parse_reg(operand(&ops, 1)?)?;
        let dst = parse_reg(operand(&ops, 2)?)?;
        return reg_imm_word(unit, imm_base_add(unit)?, simm5_field(imm)?, src, dst);
    }
    reg_reg_reg(operands, tri_base_add)
}

fn sub(operands: &str) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    exact(&ops, 3)?;
    if let Ok(imm) = parse_imm(operand(&ops, 1)?) {
        let src = parse_reg(operand(&ops, 0)?)?;
        let dst = parse_reg(operand(&ops, 2)?)?;
        let field = if unit.kind == UnitKind::D {
            uimm5_field(imm)?
        } else {
            sub_simm5_field(imm)?
        };
        return reg_imm_word(unit, imm_base_sub(unit)?, field, src, dst);
    }
    reg_reg_reg(operands, tri_base_sub)
}

#[derive(Clone, Copy)]
enum ImmPosition {
    FirstUnsigned,
    SecondUnsigned,
}

fn imm_base_add(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x58),
        UnitKind::S => Ok(0x1a0),
        UnitKind::D => Ok(0x940),
        UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_sub(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0x58),
        UnitKind::S => Ok(0x1a0),
        UnitKind::D => Ok(0x9c0),
        UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_and(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0xf58),
        UnitKind::S => Ok(0x7a0),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_or(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0xfd8),
        UnitKind::S => Ok(0x6a0),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_xor(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0xdd8),
        UnitKind::S => Ok(0x2a0),
        UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_shl(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::S => Ok(0xca0),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn imm_base_shr(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::S => Ok(0xda0),
        UnitKind::L | UnitKind::D | UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn tri_or_imm(
    operands: &str,
    tri_base: fn(Unit) -> Result<(u32, TriLayout)>,
    imm_base: fn(Unit) -> Result<u32>,
    imm_position: ImmPosition,
) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    exact(&ops, 3)?;
    match imm_position {
        ImmPosition::FirstUnsigned => {
            if let Ok(imm) = parse_imm(operand(&ops, 0)?) {
                let src = parse_reg(operand(&ops, 1)?)?;
                let dst = parse_reg(operand(&ops, 2)?)?;
                return reg_imm_word(unit, imm_base(unit)?, uimm5_field(imm)?, src, dst);
            }
        }
        ImmPosition::SecondUnsigned => {
            if let Ok(imm) = parse_imm(operand(&ops, 1)?) {
                let src = parse_reg(operand(&ops, 0)?)?;
                let dst = parse_reg(operand(&ops, 2)?)?;
                return reg_imm_word(unit, imm_base(unit)?, uimm5_field(imm)?, src, dst);
            }
        }
    }
    reg_reg_reg(operands, tri_base)
}

fn reg_imm_word(unit: Unit, base: u32, imm: u32, src: Register, dst: Register) -> Result<Vec<u8>> {
    check_side(unit, &[src, dst])?;
    Ok(emit32(
        base | side_bit(unit) | (imm << 13) | (src.number << 18) | (dst.number << 23),
    ))
}

fn mv_base(unit: Unit) -> Result<u32> {
    match unit.kind {
        UnitKind::L => Ok(0xfd8),
        UnitKind::S => Ok(0x6a0),
        UnitKind::D => Ok(0x8f0),
        UnitKind::M => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn reg_reg(operands: &str) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    let src = parse_reg(operand(&ops, 0)?)?;
    let dst = parse_reg(operand(&ops, 1)?)?;
    exact(&ops, 2)?;
    check_side(unit, &[src, dst])?;
    Ok(emit32(
        mv_base(unit)? | side_bit(unit) | (src.number << 18) | (dst.number << 23),
    ))
}

fn mvk(operands: &str) -> Result<Vec<u8>> {
    let (unit, ops) = split_unit_operands(operands)?;
    let imm = parse_imm(operand(&ops, 0)?)?;
    let dst = parse_reg(operand(&ops, 1)?)?;
    exact(&ops, 2)?;
    check_side(unit, &[dst])?;
    let (base, field, shift) = match unit.kind {
        UnitKind::L => (0xa358, simm5_field(imm)?, 18),
        UnitKind::S => (0x28, simm16_field(imm)?, 7),
        UnitKind::D => (0x40, simm5_field(imm)?, 13),
        UnitKind::M => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(emit32(
        base | side_bit(unit) | (field << shift) | (dst.number << 23),
    ))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, Result, encode};
    use crate::alloc_prelude::*;

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/tic6x/insn/core.txt");
        let mut count = 0;
        for line in fixture.lines() {
            let line = line.trim_end();
            if line.starts_with('#') {
                continue;
            }
            let (expected, insn) = line.split_once('\t').unwrap();
            let (mnemonic, operands) = match insn.split_once(char::is_whitespace) {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (insn, ""),
            };
            let bytes = encode(mnemonic, operands).unwrap();
            assert_eq!(hex(&bytes), expected, "instruction {insn:?}");
            count += 1;
        }
        assert_eq!(count, 73);
    }

    #[test]
    fn encodes_case_and_register_edge_cases() {
        assert_eq!(hex(&encode("add", ".l1 a31,a30,a29").unwrap()), "78e0fb0e");
        assert_eq!(hex(&encode("SUB", ".D2 B31,B30,B29").unwrap()), "c2c8ff0e");
        assert_eq!(hex(&encode("mv", ".s2 b31,b0").unwrap()), "a2067c00");
        assert_eq!(hex(&encode("mvk", ".S1 0x10,A0").unwrap()), "28080000");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", ".L1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", ".L1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("add", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("add", ".L1 A0,A1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", ".L1 A0,A1,A2,A3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mv", ".S1 A0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("add", "A0,A1,A2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", ".Q1 A0,A1,A2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", ".L1 Z0,A1,A2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", ".L1 AX,A1,A2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mv", ".D1 A32,A1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mvk", ".S1 0xzz,A1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("add", ".L1 16,A1,A2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sub", ".L1 A1,-16,A2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shl", ".S1 A1,32,A2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mvk", ".S1 32768,A0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_forms() {
        assert_eq!(
            encode("add", ".M1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("and", ".D1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("add", ".L1 B0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("sub", ".M1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("or", ".D1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("xor", ".D1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mv", ".M1 A0,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mv", ".S2 A0,B1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("add", ".M1 1,A0,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("sub", ".M1 A0,1,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("and", ".D1 1,A0,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("or", ".D1 1,A0,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("xor", ".D1 1,A0,A1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("shl", ".L1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("shr", ".D1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("shl", ".L1 A0,1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("shr", ".D1 A0,1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mpy", ".L1 A0,A1,A2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mvk", ".M1 1,A0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
    }

    #[test]
    fn error_kind_messages_and_source_are_stable() {
        for kind in [
            ErrorKind::UnknownMnemonic,
            ErrorKind::InvalidOperand,
            ErrorKind::OperandCount,
            ErrorKind::ImmediateOutOfRange,
            ErrorKind::UnsupportedForm,
        ] {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
        }
        let error = Error::new(ErrorKind::UnsupportedForm);
        assert_eq!(error.kind(), ErrorKind::UnsupportedForm);
        assert_eq!(error.to_string(), "unsupported instruction form");
        assert_eq!(
            core::error::Error::source(&error).map(ToString::to_string),
            Some(String::from("unsupported instruction form"))
        );
    }

    #[test]
    fn result_alias_is_usable() {
        let result: Result<()> = Ok(());
        assert!(result.is_ok());
    }
}

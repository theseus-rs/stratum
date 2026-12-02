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

/// A classification of a `S+core` GAS adapter failure.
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

/// A `S+core` GAS adapter failure.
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

/// Convenience result alias for fallible `S+core` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `S+core` core instruction into the big-endian 15-bit-parcel bytes GNU `as` emits.
///
/// Covers the seeded SCORE7 core: 32-bit register-register ALU operations, register-immediate
/// ALU/move forms, register moves/unary operations, and the fixed `nop` form.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong count,
/// or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0),
        "add" => reg_reg_reg(&ops, 0x0000_0010),
        "addc" => reg_reg_reg(&ops, 0x0000_0012),
        "sub" => reg_reg_reg(&ops, 0x0000_0014),
        "subc" => reg_reg_reg(&ops, 0x0000_0016),
        "and" => reg_reg_reg(&ops, 0x0000_0020),
        "or" => reg_reg_reg(&ops, 0x0000_0022),
        "xor" => reg_reg_reg(&ops, 0x0000_0026),
        "sll" => reg_reg_reg(&ops, 0x0000_0030),
        "srl" => reg_reg_reg(&ops, 0x0000_0034),
        "sra" => reg_reg_reg(&ops, 0x0000_0036),
        "ror" => reg_reg_reg(&ops, 0x0000_0038),
        "rol" => reg_reg_reg(&ops, 0x0000_003c),
        "max" => reg_reg_reg(&ops, 0x3800_0007),
        "min" => reg_reg_reg(&ops, 0x3800_0006),
        "bitrev" => reg_reg_reg(&ops, 0x3800_000c),
        "mv" => reg_reg(&ops, 0x0000_3c56, 15),
        "not" => reg_reg(&ops, 0x0000_0024, 15),
        "neg" => reg_reg(&ops, 0x0000_001e, 10),
        "abs" => reg_reg(&ops, 0x3800_000a, 15),
        "clz" => reg_reg(&ops, 0x3800_000d, 15),
        "extsb" => reg_reg(&ops, 0x0000_0058, 15),
        "extsh" => reg_reg(&ops, 0x0000_005a, 15),
        "extzb" => reg_reg(&ops, 0x0000_005c, 15),
        "extzh" => reg_reg(&ops, 0x0000_005e, 15),
        "br" => reg_jump(&ops, 0x0000_3c08),
        "brl" => reg_jump(&ops, 0x0000_3c09),
        "addi" => reg_simm16(&ops, 0x0200_0000, false),
        "subi" => reg_simm16(&ops, 0x0200_0000, true),
        "ldi" => reg_simm16(&ops, 0x020c_0000, false),
        "cmpi.c" => reg_simm16(&ops, 0x0204_0001, false),
        "andi" => reg_uimm16(&ops, 0x0208_0000),
        "ori" => reg_uimm16(&ops, 0x020a_0000),
        "addri" => reg_reg_simm14(&ops, 0x1000_0000, false),
        "subri" => reg_reg_simm14(&ops, 0x1000_0000, true),
        "andri" => reg_reg_uimm14(&ops, 0x1800_0000),
        "orri" => reg_reg_uimm14(&ops, 0x1a00_0000),
        "slli" => reg_reg_uimm5(&ops, 0x0000_0070),
        "srli" => reg_reg_uimm5(&ops, 0x0000_0074),
        "srai" => reg_reg_uimm5(&ops, 0x0000_0076),
        "cmp.c" => compare_reg(&ops),
        "lw" => load(&ops, 0x2000_0000),
        "lh" => load(&ops, 0x2200_0000),
        "lhu" => load(&ops, 0x2400_0000),
        "lb" => load(&ops, 0x2600_0000),
        "lbu" => load(&ops, 0x2c00_0000),
        "sw" => store(&ops, 0x2800_0000),
        "sh" => store(&ops, 0x2a00_0000),
        "sb" => store(&ops, 0x2e00_0000),
        "mfcr" => control_reg(&ops, 0x0c00_0001),
        "mtcr" => control_reg(&ops, 0x0c00_0000),
        "mfsr" => mfsr(&ops),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn split_operands(operands: &str) -> Vec<&str> {
    let mut split = Vec::new();
    let mut start = 0;
    let mut bracket_depth = 0_u32;
    for (index, ch) in operands.char_indices() {
        match ch {
            '[' => bracket_depth = bracket_depth.saturating_add(1),
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ',' if bracket_depth == 0 => {
                push_operand(operands.split_at(index).0.split_at(start).1, &mut split);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    push_operand(operands.split_at(start).1, &mut split);
    split
}

fn push_operand<'a>(segment: &'a str, split: &mut Vec<&'a str>) {
    let operand = segment.trim();
    if !operand.is_empty() {
        split.push(operand);
    }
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

fn fixed(ops: &[&str], word: u32) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit32(word))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit32(word: u32) -> Vec<u8> {
    let high = 0x8000 | ((word >> 15) & 0x7fff);
    let low = 0x8000 | (word & 0x7fff);
    ((high << 16) | low).to_be_bytes().to_vec()
}

fn parse_reg(text: &str) -> Result<u32> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 31 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = parse_unsigned(rest)?;
    let signed =
        i64::try_from(magnitude).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(if negative { -signed } else { signed })
}

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn simm16_field(imm: i64) -> Result<u32> {
    if (-32_768..=32_767).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm16_field(imm: i64) -> Result<u32> {
    if (0..=65_535).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm14_field(imm: i64) -> Result<u32> {
    if (-8_192..=8_191).contains(&imm) {
        Ok(u32::try_from(imm & 0x3fff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm14_field(imm: i64) -> Result<u32> {
    if (0..=16_383).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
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

fn simm15_field(imm: i64) -> Result<u32> {
    if (-16_384..=16_383).contains(&imm) {
        Ok(u32::try_from(imm & 0x7fff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_prefixed_reg(text: &str, prefix: &str) -> Result<u32> {
    let lower = text.trim().to_ascii_lowercase();
    let body = lower
        .strip_prefix(prefix)
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 31 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_bracket_mem(text: &str) -> Result<(u32, i64)> {
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let mut pieces = body.split(',').map(str::trim);
    let base_text = pieces.next().ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let displacement = match pieces.next() {
        Some(imm_text) => parse_imm(imm_text)?,
        None => 0,
    };
    if pieces.next().is_some() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    Ok((parse_reg(base_text)?, displacement))
}

fn reg_reg_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs1 = parse_reg(operand(ops, 1)?)?;
    let rs2 = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 20) | (rs1 << 15) | (rs2 << 10)))
}

fn reg_reg(ops: &[&str], opcode: u32, source_shift: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (rd << 20) | (rs << source_shift)))
}

fn reg_simm16(ops: &[&str], opcode: u32, negate: bool) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let mut imm = parse_imm(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if negate {
        imm = imm
            .checked_neg()
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    }
    let field = simm16_field(imm)?;
    Ok(emit32(opcode | (rd << 20) | (field << 1)))
}

fn reg_uimm16(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let field = uimm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (rd << 20) | (field << 1)))
}

fn reg_reg_simm14(ops: &[&str], opcode: u32, negate: bool) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs = parse_reg(operand(ops, 1)?)?;
    let mut imm = parse_imm(operand(ops, 2)?)?;
    exact(ops, 3)?;
    if negate {
        imm = imm
            .checked_neg()
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    }
    let field = simm14_field(imm)?;
    Ok(emit32(opcode | (rd << 20) | (rs << 15) | (field << 1)))
}

fn reg_reg_uimm14(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs = parse_reg(operand(ops, 1)?)?;
    let field = uimm14_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 20) | (rs << 15) | (field << 1)))
}

fn reg_jump(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rs = parse_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit32(opcode | (rs << 15)))
}

fn compare_reg(ops: &[&str]) -> Result<Vec<u8>> {
    let rs1 = parse_reg(operand(ops, 0)?)?;
    let rs2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(0x0030_0019 | (rs1 << 15) | (rs2 << 10)))
}

fn load(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let (base, displacement) = parse_bracket_mem(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let field = simm15_field(displacement)?;
    Ok(emit32(opcode | (rd << 20) | (base << 15) | field))
}

fn store(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rs = parse_reg(operand(ops, 0)?)?;
    let (base, displacement) = parse_bracket_mem(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let field = simm15_field(displacement)?;
    Ok(emit32(opcode | (rs << 20) | (base << 15) | field))
}

fn control_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let cr = parse_prefixed_reg(operand(ops, 1)?, "cr")?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (rd << 20) | (cr << 15)))
}

fn mfsr(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let sr = parse_prefixed_reg(operand(ops, 1)?, "sr")?;
    exact(ops, 2)?;
    Ok(emit32(0x0000_0050 | (rd << 20) | (sr << 10)))
}

fn reg_reg_uimm5(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs = parse_reg(operand(ops, 1)?)?;
    let field = uimm5_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 20) | (rs << 15) | (field << 10)))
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
        let fixture = include_str!("../../../../fixtures/gas/score/insn/core.txt");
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
        assert_eq!(count, 53);
    }

    #[test]
    fn encodes_immediate_and_case_edge_cases() {
        assert_eq!(hex(&encode("ADDI", "R4, +32767").unwrap()), "8481fffe");
        assert_eq!(hex(&encode("addi", "r4, -32768").unwrap()), "84828000");
        assert_eq!(hex(&encode("subi", "r4, 32768").unwrap()), "84828000");
        assert_eq!(hex(&encode("andi", "r5, 0").unwrap()), "84b08000");
        assert_eq!(hex(&encode("ori", "r5, 65535").unwrap()), "84b7fffe");
        assert_eq!(hex(&encode("addri", "r6, r7, 8191").unwrap()), "a0c7bffe");
        assert_eq!(hex(&encode("addri", "r6, r7, -8192").unwrap()), "a0c7c000");
        assert_eq!(hex(&encode("andri", "r6, r7, 0").unwrap()), "b0c78000");
        assert_eq!(hex(&encode("orri", "r6, r7, 16383").unwrap()), "b4c7fffe");
        assert_eq!(hex(&encode("slli", "r1, r2, 31").unwrap()), "8022fc70");
        assert_eq!(hex(&encode("neg", "r1, r2").unwrap()), "8020881e");
        assert_eq!(hex(&encode("subri", "r1, r2, -5").unwrap()), "a022800a");
        assert_eq!(hex(&encode("cmpi.c", "r1, -10").unwrap()), "842bffed");
        assert_eq!(hex(&encode("lw", "r1, [r2]").unwrap()), "c0228000");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "r1, r2, r3"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "r1, r2, r3, r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("mv", "r1"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("addi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("andri", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("br", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("lw", "r1, [r2, 4], r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lw", "r1, [r2, 4, 8]"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "x1, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "rz, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "r99, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, 0x"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lw", "r1, 4(r2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lw", "r1, [r99, 4]"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mfcr", "r1, xr2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mfcr", "r1, cr99"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mfcr", "r1, crx"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addi", "r1, 32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "r1, -32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("subi", "r1, -32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("andi", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("andi", "r1, 65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addri", "r1, r2, 8192"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addri", "r1, r2, -8193"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("andri", "r1, r2, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("andri", "r1, r2, 16384"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("slli", "r1, r2, 32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "r1, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lw", "r1, [r2, 16384]"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lw", "r1, [r2, -16385]"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("subri", "r1, r2, -8192"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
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

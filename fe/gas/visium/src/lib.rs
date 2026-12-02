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

/// A classification of a `Visium` GAS adapter failure.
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

/// A `Visium` GAS adapter failure.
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

/// Convenience result alias for fallible `Visium` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

const CLASS1: u32 = 1 << 25;
const CLASS2: u32 = 2 << 25;
const CLASS3: u32 = 3 << 25;

/// Encodes a single `Visium` core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers the seeded GR6 core: fixed no-operand forms, three-register integer ALU, two-register
/// unary/move/compare forms, register-or-immediate shifts, 16-bit immediate ALU/move forms, and a
/// small set of register-only arithmetic helpers.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong count,
/// an immediate does not fit its field, or the operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x0000_0000),
        "eni" => fixed(&ops, 0x02a0_0004),
        "dsi" => fixed(&ops, 0x0280_0004),
        "rfi" => fixed(&ops, 0x02fe_01d4),
        "add.b" => reg_reg_reg(&ops, 0, 1),
        "add.w" => reg_reg_reg(&ops, 0, 2),
        "add.l" => reg_reg_reg(&ops, 0, 4),
        "sub.b" => reg_reg_reg(&ops, 2, 1),
        "sub.w" => reg_reg_reg(&ops, 2, 2),
        "sub.l" => reg_reg_reg(&ops, 2, 4),
        "and.b" => reg_reg_reg(&ops, 10, 1),
        "and.w" => reg_reg_reg(&ops, 10, 2),
        "and.l" => reg_reg_reg(&ops, 10, 4),
        "or.b" => reg_reg_reg(&ops, 9, 1),
        "or.w" => reg_reg_reg(&ops, 9, 2),
        "or.l" => reg_reg_reg(&ops, 9, 4),
        "xor.b" => reg_reg_reg(&ops, 8, 1),
        "xor.w" => reg_reg_reg(&ops, 8, 2),
        "xor.l" => reg_reg_reg(&ops, 8, 4),
        "cmp.b" => cmp(&ops, 1),
        "cmp.w" => cmp(&ops, 2),
        "cmp.l" => cmp(&ops, 4),
        "move.b" => move_reg(&ops, 1),
        "move.w" => move_reg(&ops, 2),
        "move.l" => move_reg(&ops, 4),
        "not.b" => reg_reg(&ops, 11, 1),
        "not.w" => reg_reg(&ops, 11, 2),
        "not.l" => reg_reg(&ops, 11, 4),
        "extb.b" => reg_reg(&ops, 14, 1),
        "extb.w" => reg_reg(&ops, 14, 2),
        "extb.l" => reg_reg(&ops, 14, 4),
        "extw.w" => reg_reg(&ops, 4, 2),
        "extw.l" => reg_reg(&ops, 4, 4),
        "asl.b" => shift(&ops, 7, 1),
        "asl.w" => shift(&ops, 7, 2),
        "asl.l" => shift(&ops, 7, 4),
        "asr.b" => shift(&ops, 5, 1),
        "asr.w" => shift(&ops, 5, 2),
        "asr.l" => shift(&ops, 5, 4),
        "lsr.b" => shift(&ops, 6, 1),
        "lsr.w" => shift(&ops, 6, 2),
        "lsr.l" => shift(&ops, 6, 4),
        "addi" => reg_imm16_unsigned(&ops, CLASS2),
        "subi" => reg_imm16_unsigned(&ops, CLASS2 | (2 << 21)),
        "movil" => reg_imm16_low(&ops, CLASS2 | (4 << 21)),
        "moviu" => reg_imm16_unsigned(&ops, CLASS2 | (5 << 21)),
        "moviq" => reg_imm16_unsigned(&ops, CLASS2 | (6 << 21)),
        "mults" => two_sources(&ops, 0),
        "multu" => two_sources(&ops, 1),
        "divs" => one_source(&ops, 2),
        "divu" => one_source(&ops, 3),
        "asld" => one_source(&ops, 11),
        "asrd" => one_source(&ops, 9),
        "lsrd" => one_source(&ops, 10),
        "read.b" => read(&ops, 1),
        "read.w" => read(&ops, 2),
        "read.l" => read(&ops, 4),
        "write.b" => write(&ops, 1),
        "write.w" => write(&ops, 2),
        "write.l" => write(&ops, 4),
        "bra" => bra(&ops),
        "brr" => brr(&ops),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn split_operands(operands: &str) -> Vec<&str> {
    operands
        .split(',')
        .map(str::trim)
        .filter(|operand| !operand.is_empty())
        .collect()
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

fn fixed(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit(opcode))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit(opcode: u32) -> Vec<u8> {
    let parity = (opcode & 0x7fff_ffff).count_ones() & 1;
    ((opcode & 0x7fff_ffff) | (parity << 31))
        .to_be_bytes()
        .to_vec()
}

fn parse_reg(text: &str) -> Result<u32> {
    let lower = text.trim().to_ascii_lowercase();
    match lower.as_str() {
        "fp" => return Ok(22),
        "sp" => return Ok(23),
        _ => {}
    }
    let body = lower
        .strip_prefix('r')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    if body.len() > 1 && body.starts_with('0') {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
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

fn imm16_unsigned(imm: i64) -> Result<u32> {
    if (0..=65_535).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm16_low(imm: i64) -> Result<u32> {
    if (-2_147_483_648..=2_147_483_647).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm5_unsigned(imm: i64) -> Result<u32> {
    if (0..=31).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm16_signed(imm: i64) -> Result<u32> {
    if (-32_768..=32_767).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn is_register_name(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    lower == "fp" || lower == "sp" || lower.starts_with('r')
}

fn parse_index(text: &str) -> Result<(u32, u32)> {
    let trimmed = text.trim();
    let open = trimmed
        .find('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let close = trimmed
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let (offset_text, rest) = close.split_at(open);
    let register_text = rest
        .strip_prefix('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let offset = if offset_text.trim().is_empty() {
        0
    } else {
        imm5_unsigned(parse_imm(offset_text.trim())?)?
    };
    Ok((parse_reg(register_text.trim())?, offset))
}

fn condition_bits(text: &str) -> Result<u32> {
    match text.trim().to_ascii_lowercase().as_str() {
        "eq" => Ok(0x0800_0000),
        "cs" => Ok(0x1000_0000),
        "ne" => Ok(0x2800_0000),
        "cc" => Ok(0x3000_0000),
        "nc" => Ok(0x4000_0000),
        "ge" => Ok(0x4800_0000),
        "gt" => Ok(0x5000_0000),
        "hi" => Ok(0x5800_0000),
        "le" => Ok(0x6000_0000),
        "ls" => Ok(0x6800_0000),
        "lt" => Ok(0x7000_0000),
        "tr" => Ok(0x7800_0000),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn class3(op: u32, size: u32) -> u32 {
    CLASS3 | (op << 21) | size
}

fn reg_reg_reg(ops: &[&str], op: u32, size: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let src_a = parse_reg(operand(ops, 1)?)?;
    let src_b = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit(
        class3(op, size) | (dest << 10) | (src_a << 16) | (src_b << 4),
    ))
}

fn cmp(ops: &[&str], size: u32) -> Result<Vec<u8>> {
    let src_a = parse_reg(operand(ops, 0)?)?;
    let src_b = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(class3(2, size) | (src_a << 16) | (src_b << 4)))
}

fn move_reg(ops: &[&str], size: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let src_a = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(class3(9, size) | (dest << 10) | (src_a << 16)))
}

fn reg_reg(ops: &[&str], op: u32, size: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let src_a = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(class3(op, size) | (dest << 10) | (src_a << 16)))
}

fn shift(ops: &[&str], op: u32, size: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let src_a = parse_reg(operand(ops, 1)?)?;
    let src_b_text = operand(ops, 2)?;
    exact(ops, 3)?;
    let src_b = if is_register_name(src_b_text) {
        parse_reg(src_b_text)? << 4
    } else {
        (1 << 9) | (imm5_unsigned(parse_imm(src_b_text)?)? << 4)
    };
    Ok(emit(
        class3(op, size) | (dest << 10) | (src_a << 16) | src_b,
    ))
}

fn reg_imm16_unsigned(ops: &[&str], base: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let imm = imm16_unsigned(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit(base | (dest << 16) | imm))
}

fn reg_imm16_low(ops: &[&str], base: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let imm = imm16_low(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit(base | (dest << 16) | imm))
}

fn two_sources(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let src_a = parse_reg(operand(ops, 0)?)?;
    let src_b = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(
        CLASS1 | (15 << 21) | (1 << 15) | (subop << 10) | 4 | (src_a << 16) | (src_b << 4),
    ))
}

fn one_source(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let src_a = parse_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit(
        CLASS1 | (15 << 21) | (1 << 15) | (subop << 10) | 4 | (src_a << 16),
    ))
}

fn read(ops: &[&str], size: u32) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let (base, offset) = parse_index(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(
        CLASS3 | (15 << 21) | (base << 16) | (dest << 10) | (1 << 9) | (offset << 4) | size,
    ))
}

fn write(ops: &[&str], size: u32) -> Result<Vec<u8>> {
    let (base, offset) = parse_index(operand(ops, 0)?)?;
    let src = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit(
        CLASS1 | (15 << 21) | (base << 16) | (offset << 10) | (src << 4) | size,
    ))
}

fn bra(ops: &[&str]) -> Result<Vec<u8>> {
    let cond = condition_bits(operand(ops, 0)?)?;
    let src_a = parse_reg(operand(ops, 1)?)?;
    let src_b = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit(cond | 0x0780_0004 | (src_a << 16) | (src_b << 4)))
}

fn brr(ops: &[&str]) -> Result<Vec<u8>> {
    let cond = condition_bits(operand(ops, 0)?)?;
    let offset = imm16_signed(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit(cond | offset))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode};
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
        let fixture = include_str!("../../../../fixtures/gas/visium/insn/core.txt");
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
        assert_eq!(count, 80);
    }

    #[test]
    fn encodes_edge_cases() {
        assert_eq!(hex(&encode("ADD.L", "R1, R2, R3").unwrap()), "86020434");
        assert_eq!(hex(&encode("move.l", "fp, sp").unwrap()), "07375804");
        assert_eq!(hex(&encode("addi", "r1, +5").unwrap()), "04010005");
        assert_eq!(hex(&encode("movil", "r1, -1").unwrap()), "8481ffff");
        assert_eq!(hex(&encode("movil", "r1, 65536").unwrap()), "84810000");
        assert_eq!(hex(&encode("moviq", "r5, 0X9").unwrap()), "84c50009");
        assert_eq!(hex(&encode("asl.l", "r1, r2, r3").unwrap()), "06e20434");
        assert_eq!(hex(&encode("asl.l", "r1, r2, fp").unwrap()), "86e20564");
        assert_eq!(hex(&encode("asl.l", "r1, r2, sp").unwrap()), "06e20574");
        assert_eq!(hex(&encode("asr.l", "r4, r5, 31").unwrap()), "06a513f4");
        assert_eq!(hex(&encode("read.b", "r1, (r2)").unwrap()), "07e20601");
        assert_eq!(hex(&encode("write.l", "31(r9), r8").unwrap()), "03e97c84");
        assert_eq!(hex(&encode("bra", "cs, r6, r0").unwrap()), "17860004");
        assert_eq!(hex(&encode("brr", "cc, 32").unwrap()), "b0000020");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "r1, r2"),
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
            encode("add.l", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add.l", "r1, r2, r3, r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("cmp.l", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("move.l", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("not.l", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("asl.l", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movil", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mults", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("divs", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("read.b", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("write.b", "0(r2)"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("bra", "tr, r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("brr", "tr"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and.l", "x1, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and.l", "rz, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and.l", "r99, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and.l", "r01, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("asl.l", "r1, r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, 0x"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("read.b", "r1, r2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("read.b", "r1, 0(r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("write.b", "0(rx), r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("bra", "pl, r1, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("brr", "pl, 4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addi", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("subi", "r2, 65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("moviu", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movil", "r1, 2147483648"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("moviq", "r1, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("asr.l", "r4, r5, 32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("read.b", "r1, 32(r2)"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("brr", "tr, 32768"),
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
        for (mnem, ops) in [
            ("not.b", "r1, r2"),
            ("not.w", "r1, r2"),
            ("asl.b", "r1, r2, 1"),
            ("asl.w", "r1, r2, 1"),
            ("asr.b", "r1, r2, 1"),
            ("asr.w", "r1, r2, 1"),
            ("lsr.b", "r1, r2, 1"),
            ("lsr.w", "r1, r2, 1"),
        ] {
            assert_eq!(encode(mnem, ops).unwrap().len(), 4);
        }
    }
}

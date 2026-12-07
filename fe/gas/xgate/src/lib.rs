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

/// A classification of a `XGATE` GAS adapter failure.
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

/// A `XGATE` GAS adapter failure.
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

/// Convenience result alias for fallible `XGATE` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `XGATE` core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers the seeded fixed-width 16-bit forms: inherent, register ALU/bitfield,
/// register/immediate-4 and register/register shifts, register/immediate-8 low/high,
/// indexed load/store, transfer, semaphore, and fixed-offset branch operations.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "brk" => fixed(&ops, 0x0000),
        "nop" => fixed(&ops, 0x0100),
        "rts" => fixed(&ops, 0x0200),
        "sif" => fixed(&ops, 0x0300),
        "add" => tri_reg(&ops, 0x1802),
        "adc" => tri_reg(&ops, 0x1803),
        "sub" => tri_reg(&ops, 0x1800),
        "sbc" => tri_reg(&ops, 0x1801),
        "and" => tri_reg(&ops, 0x1000),
        "or" => tri_reg(&ops, 0x1002),
        "xnor" => tri_reg(&ops, 0x1003),
        "cmp" => dya_low(&ops, 0x1800),
        "cpc" => dya_low(&ops, 0x1801),
        "mov" => dya_outer(&ops, 0x1002),
        "neg" => dya_outer(&ops, 0x1800),
        "com" => dya_outer(&ops, 0x1003),
        "tst" => mon_mid(&ops, 0x1800),
        "lsl" => shift(&ops, 0x0814, 0x080c),
        "lsr" => shift(&ops, 0x0815, 0x080d),
        "asr" => shift(&ops, 0x0811, 0x0809),
        "rol" => shift(&ops, 0x0816, 0x080e),
        "ror" => shift(&ops, 0x0817, 0x080f),
        "csl" => shift(&ops, 0x0812, 0x080a),
        "csr" => shift(&ops, 0x0813, 0x080b),
        "bfext" => tri_reg(&ops, 0x6003),
        "bfins" => tri_reg(&ops, 0x6803),
        "bfinsi" => tri_reg(&ops, 0x7003),
        "bfinsx" => tri_reg(&ops, 0x7803),
        "bffo" => dya_mid(&ops, 0x0810),
        "addl" => imm8(&ops, 0xe000),
        "addh" => imm8(&ops, 0xe800),
        "andl" => imm8(&ops, 0x8000),
        "andh" => imm8(&ops, 0x8800),
        "orl" => imm8(&ops, 0xa000),
        "orh" => imm8(&ops, 0xa800),
        "subl" => imm8(&ops, 0xc000),
        "subh" => imm8(&ops, 0xc800),
        "xnorl" => imm8(&ops, 0xb000),
        "xnorh" => imm8(&ops, 0xb800),
        "bitl" => imm8(&ops, 0x9000),
        "bith" => imm8(&ops, 0x9800),
        "ldl" => imm8(&ops, 0xf000),
        "ldh" => imm8(&ops, 0xf800),
        "cmpl" => imm8(&ops, 0xd000),
        "cpch" => imm8(&ops, 0xd800),
        "csem" => imm3(&ops, 0x00f0),
        "ssem" => imm3(&ops, 0x00f2),
        "ldw" => indexed(&ops, 0x6800),
        "ldb" => indexed(&ops, 0x6000),
        "stw" => indexed(&ops, 0x7800),
        "stb" => indexed(&ops, 0x7000),
        "tfr" => transfer(&ops),
        "bra" => branch(&ops, 0x3c00, 10),
        "bcc" => branch(&ops, 0x2000, 9),
        "bcs" => branch(&ops, 0x2200, 9),
        "bne" => branch(&ops, 0x2400, 9),
        "beq" => branch(&ops, 0x2600, 9),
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

fn fixed(ops: &[&str], word: u16) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit16(word))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit16(word: u16) -> Vec<u8> {
    word.to_be_bytes().to_vec()
}

fn is_register(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'r' | b'R'))
}

fn parse_reg(text: &str) -> Result<u16> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u16 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 7 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let text = text.trim_start_matches('#');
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

fn imm4_field(imm: i64) -> Result<u16> {
    if (0..=15).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm3_field(imm: i64) -> Result<u16> {
    if (0..=7).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm8_field(imm: i64) -> Result<u16> {
    if (0..=255).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn tri_reg(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let first = parse_reg(operand(ops, 0)?)?;
    let second = parse_reg(operand(ops, 1)?)?;
    let third = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit16(base | (first << 8) | (second << 5) | (third << 2)))
}

fn dya_low(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let first = parse_reg(operand(ops, 0)?)?;
    let second = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | (first << 5) | (second << 2)))
}

fn dya_outer(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let first = parse_reg(operand(ops, 0)?)?;
    let second = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | (first << 8) | (second << 2)))
}

fn dya_mid(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let first = parse_reg(operand(ops, 0)?)?;
    let second = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | (first << 8) | (second << 5)))
}

fn mon_mid(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let reg = parse_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | (reg << 5)))
}

fn shift(ops: &[&str], reg_base: u16, imm_base: u16) -> Result<Vec<u8>> {
    let first = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let second = parse_reg(second)?;
        Ok(emit16(reg_base | (first << 8) | (second << 5)))
    } else {
        let imm = imm4_field(parse_imm(second)?)?;
        Ok(emit16(imm_base | (first << 8) | (imm << 4)))
    }
}

fn imm8(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let reg = parse_reg(operand(ops, 0)?)?;
    let imm = imm8_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | (reg << 8) | imm))
}

fn imm3(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let imm = imm3_field(parse_imm(operand(ops, 0)?)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | (imm << 8)))
}

fn indexed(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let dest = parse_reg(operand(ops, 0)?)?;
    let addr = parse_reg(operand(ops, 1)?)?;
    let index = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit16(base | (dest << 8) | (addr << 5) | (index << 2)))
}

fn transfer(ops: &[&str]) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if second.eq_ignore_ascii_case("ccr") {
        Ok(emit16((parse_reg(first)? << 8) | 0x00f8))
    } else if first.eq_ignore_ascii_case("ccr") {
        Ok(emit16((parse_reg(second)? << 8) | 0x00f9))
    } else if second.eq_ignore_ascii_case("pc") {
        Ok(emit16((parse_reg(first)? << 8) | 0x00fa))
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn branch(ops: &[&str], base: u16, bits: u8) -> Result<Vec<u8>> {
    let target = parse_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let relative = target - 2;
    if relative % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let field = relative / 2;
    let min = -(1_i64 << (bits - 1));
    let max = (1_i64 << (bits - 1)) - 1;
    if !(min..=max).contains(&field) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let mask = (1_i64 << bits) - 1;
    Ok(emit16(base | u16::try_from(field & mask).unwrap_or(0)))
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
        let fixture = include_str!("../../../../fixtures/gas/xgate/insn/core.txt");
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
        assert_eq!(count, 67);
    }

    #[test]
    fn encodes_immediate_and_case_edge_cases() {
        assert_eq!(hex(&encode("ADDL", "R7, #255").unwrap()), "e7ff");
        assert_eq!(hex(&encode("addh", "r0, +0").unwrap()), "e800");
        assert_eq!(hex(&encode("andl", "r1, #0X80").unwrap()), "8180");
        assert_eq!(hex(&encode("lsl", "r0, #15").unwrap()), "08fc");
        assert_eq!(hex(&encode("lsr", "R7, R0").unwrap()), "0f15");
        assert_eq!(hex(&encode("tst", "R0").unwrap()), "1800");
        assert_eq!(hex(&encode("CPCH", "R1, #0x23").unwrap()), "d923");
        assert_eq!(hex(&encode("rol", "r3, #4").unwrap()), "0b4e");
        assert_eq!(hex(&encode("TFR", "ccr, r2").unwrap()), "02f9");
        assert_eq!(hex(&encode("bra", "+4").unwrap()), "3c01");
        assert_eq!(hex(&encode("beq", "0").unwrap()), "27ff");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("xor", "r1, r2, r3"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
        assert_eq!(
            encode("addc", "r1, r2, r3"),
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
        assert_eq!(encode("tst", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("addl", "r1, 1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("csem", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("ldw", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("bra", ""), Err(Error::new(ErrorKind::OperandCount)));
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
            encode("and", "r8, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lsl", "r1, rz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addl", "r1, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldw", "r1, r2, rz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("tfr", "ccr, rz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("bra", "zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addl", "r1, 256"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addl", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lsl", "r1, 16"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lsl", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("cmpl", "r1, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("csem", "8"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("bcc", "3"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("bcc", "514"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("bra", "-1024"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_transfer_forms() {
        assert_eq!(
            encode("tfr", "pc, r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("tfr", "r1, r2"),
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

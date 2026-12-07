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

/// A classification of a NS32K GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// A register reference named no known register.
    UnknownRegister,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::UnknownRegister => "unknown register",
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A NS32K GAS adapter failure.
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

/// Convenience result alias for fallible NS32K GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single NS32K core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers short register-direct general-addressing forms for byte, word, and double ALU/move
/// operations, plus double quick-immediate forms using a register-direct destination.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong count,
/// an immediate is out of range, or a non-register-direct general-addressing form is requested.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "addb" => regular(&ops, 0x00),
        "addw" => regular(&ops, 0x01),
        "addd" => regular(&ops, 0x03),
        "cmpb" => regular(&ops, 0x04),
        "cmpw" => regular(&ops, 0x05),
        "cmpd" => regular(&ops, 0x07),
        "movb" => regular(&ops, 0x14),
        "movw" => regular(&ops, 0x15),
        "movd" => regular(&ops, 0x17),
        "orb" => regular(&ops, 0x18),
        "orw" => regular(&ops, 0x19),
        "ord" => regular(&ops, 0x1b),
        "subb" => regular(&ops, 0x20),
        "subw" => regular(&ops, 0x21),
        "subd" => regular(&ops, 0x23),
        "andb" => regular(&ops, 0x28),
        "andw" => regular(&ops, 0x29),
        "andd" => regular(&ops, 0x2b),
        "xorb" => regular(&ops, 0x38),
        "xorw" => regular(&ops, 0x39),
        "xord" => regular(&ops, 0x3b),
        "addqd" => quick(&ops, 0x0f),
        "cmpqd" => quick(&ops, 0x1f),
        "movqd" => quick(&ops, 0x5f),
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

fn emit16(value: u16) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn regular(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let source = parse_register_direct(operand(ops, 0)?)?;
    let destination = parse_register_direct(operand(ops, 1)?)?;
    Ok(emit16(opcode | (destination << 6) | (source << 11)))
}

fn quick(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let immediate = quick_field(parse_imm(operand(ops, 0)?)?)?;
    let destination = parse_register_direct(operand(ops, 1)?)?;
    Ok(emit16(opcode | (immediate << 7) | (destination << 11)))
}

fn parse_register_direct(text: &str) -> Result<u16> {
    if is_out_of_core_general_address(text) {
        Err(Error::new(ErrorKind::UnsupportedForm))
    } else {
        parse_reg(text)
    }
}

fn is_out_of_core_general_address(text: &str) -> bool {
    text.contains('(') || text.contains('[') || text.contains('@')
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
        Err(Error::new(ErrorKind::UnknownRegister))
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

fn quick_field(imm: i64) -> Result<u16> {
    if (-8..=7).contains(&imm) {
        Ok(u16::try_from(imm & 0x0f).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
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
        let fixture = include_str!("../../../../fixtures/gas/ns32k/insn/core.txt");
        let mut count = 0;
        for line in fixture.lines() {
            let line = line.trim_end();
            if line.starts_with('#') {
                continue;
            }
            let (expected, insn) = line.split_once('\t').unwrap();
            let (mnemonic, operands) = insn.split_once(char::is_whitespace).unwrap();
            let bytes = encode(mnemonic, operands).unwrap();
            assert_eq!(hex(&bytes), expected, "instruction {insn:?}");
            count += 1;
        }
        assert_eq!(count, 35);
    }

    #[test]
    fn encodes_quick_immediate_edge_cases() {
        assert_eq!(hex(&encode("MOVD", "R0, R1").unwrap()), "5700");
        assert_eq!(hex(&encode("movqd", "+0x7, r7").unwrap()), "df3b");
        assert_eq!(hex(&encode("movqd", "-8, r0").unwrap()), "5f04");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("add", "r0, r1"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("movd", "r0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movd", "r0, r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movqd", "1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_and_unsupported_operands() {
        assert_eq!(
            encode("andd", "x1, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("andd", "rz, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("andd", "r8, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("movd", "0(r0), r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movd", "0[r0:d], r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movd", "@4, r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movqd", "zz, r0"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("movqd", "8, r0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movqd", "-9, r0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movqd", "18446744073709551615, r0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn error_kind_messages_and_source_are_stable() {
        for kind in [
            ErrorKind::UnknownMnemonic,
            ErrorKind::UnknownRegister,
            ErrorKind::InvalidOperand,
            ErrorKind::OperandCount,
            ErrorKind::ImmediateOutOfRange,
            ErrorKind::UnsupportedForm,
            ErrorKind::Backend,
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

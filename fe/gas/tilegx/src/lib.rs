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

/// A classification of a `TileGX` GAS adapter failure.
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

/// A `TileGX` GAS adapter failure.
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

/// Convenience result alias for fallible `TileGX` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

const REG_REG_BUNDLE_BASE: u64 = 0x2800_0000_5148_3000;
const IMM8_BUNDLE_BASE: u64 = 0x1800_0000_5148_3000;
const MOVELI_BUNDLE_BASE: u64 = 0x0000_07e0_5148_3000;
const LD_BUNDLE_BASE: u64 = 0x9e06_4000_340c_3000;
const LD4S_BUNDLE_BASE: u64 = 0x9c06_4000_340c_3000;
const ST_BUNDLE_BASE: u64 = 0xde06_4000_340c_3000;
const ST4_BUNDLE_BASE: u64 = 0xde06_4000_300c_3000;
const NOP_BUNDLE: u64 = 0x286b_0800_5148_3000;
const FNOP_BUNDLE: u64 = 0x286a_3000_5148_3000;
const OR_OPCODE: u64 = 29;
const ZERO_REG: u64 = 63;

/// Encodes a single `TileGX` instruction bundle into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded single-instruction bundles: fixed `nop`/`fnop`, X0 pipe three-register ALU
/// operations, X0 signed 8-bit `addi`/`cmpeqi`, signed 16-bit `moveli`, simple register-addressed
/// loads/stores, and the GAS `move` pseudo-instruction.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, NOP_BUNDLE),
        "fnop" => fixed(&ops, FNOP_BUNDLE),
        "add" => reg_reg_reg(&ops, 3),
        "and" => reg_reg_reg(&ops, 4),
        "cmpeq" => reg_reg_reg(&ops, 5),
        "shl" => reg_reg_reg(&ops, 38),
        "shru" => reg_reg_reg(&ops, 41),
        "or" => reg_reg_reg(&ops, OR_OPCODE),
        "sub" => reg_reg_reg(&ops, 52),
        "xor" => reg_reg_reg(&ops, 107),
        "addi" => reg_reg_simm8(&ops, 4),
        "cmpeqi" => reg_reg_simm8(&ops, 16),
        "moveli" => moveli(&ops),
        "ld" => load_reg_reg(&ops, LD_BUNDLE_BASE),
        "ld4s" => load_reg_reg(&ops, LD4S_BUNDLE_BASE),
        "st" => store_reg_reg(&ops, ST_BUNDLE_BASE),
        "st4" => store_reg_reg(&ops, ST4_BUNDLE_BASE),
        "move" => move_reg_reg(&ops),
        "shr" => Err(Error::new(ErrorKind::UnsupportedForm)),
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

fn fixed(ops: &[&str], word: u64) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit64(word))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit64(word: u64) -> Vec<u8> {
    word.to_le_bytes().to_vec()
}

fn parse_reg(text: &str) -> Result<u64> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u64 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 63 {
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

fn simm8_field(imm: i64) -> Result<u64> {
    if (-128..=127).contains(&imm) {
        Ok(u64::try_from(imm & 0xff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm16_field(imm: i64) -> Result<u64> {
    if (-32_768..=32_767).contains(&imm) {
        Ok(u64::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn reg_reg_reg(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let rb = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit64(reg_reg_word(opcode, rd, ra, rb)))
}

fn reg_reg_simm8(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = simm8_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit64(
        IMM8_BUNDLE_BASE | (opcode << 49) | (rd << 31) | (ra << 37) | (imm << 43),
    ))
}

fn moveli(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let imm = simm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit64(MOVELI_BUNDLE_BASE | (rd << 31) | (imm << 43)))
}

fn move_reg_reg(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit64(reg_reg_word(OR_OPCODE, rd, ra, ZERO_REG)))
}

fn load_reg_reg(ops: &[&str], base: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit64(base | (rd << 51) | (ra << 20)))
}

fn store_reg_reg(ops: &[&str], base: u64) -> Result<Vec<u8>> {
    let rs = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit64(base | (rs << 20) | (ra << 51)))
}

fn reg_reg_word(opcode: u64, rd: u64, ra: u64, rb: u64) -> u64 {
    REG_REG_BUNDLE_BASE | (opcode << 49) | (rd << 31) | (ra << 37) | (rb << 43)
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
        let fixture = include_str!("../../../../fixtures/gas/tilegx/insn/core.txt");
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
        assert_eq!(count, 38);
    }

    #[test]
    fn encodes_edge_cases() {
        assert_eq!(
            hex(&encode("ADD", "R1, R2, R3").unwrap()),
            "003048d140180628"
        );
        assert_eq!(
            hex(&encode("addi", "r0, r0, +1").unwrap()),
            "0030485100080818"
        );
        assert_eq!(
            hex(&encode("addi", "r0, r0, 0X10").unwrap()),
            "0030485100800818"
        );
        assert_eq!(
            hex(&encode("move", "r63, r63").unwrap()),
            "003048d1ffff3b28"
        );
        assert_eq!(
            hex(&encode("moveli", "r6, -32768").unwrap()),
            "00304851e3070004"
        );
        assert_eq!(
            hex(&encode("cmpeqi", "r6, r7, -128").unwrap()),
            "00304851e3002418"
        );
        assert_eq!(hex(&encode("ld", "r3, r17").unwrap()), "00301c3500401e9e");
        assert_eq!(hex(&encode("st", "r17, r3").unwrap()), "00301c3500401ede");
    }

    #[test]
    fn rejects_unknown_and_unsupported_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "r1, r2, r3"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
        assert_eq!(
            encode("shr", "r1, r2, r3"),
            Err(Error::new(ErrorKind::UnsupportedForm))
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
        assert_eq!(
            encode("addi", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("move", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("moveli", "r1, 1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("ld", "r1"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("st4", "r1, r2, r3"),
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
            encode("add", "r64, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, r2, 0xzz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("moveli", "r1, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld4s", "r1, x2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addi", "r1, r2, 128"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "r1, r2, -129"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "r1, r2, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("cmpeqi", "r1, r2, 128"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("moveli", "r1, 32768"),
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

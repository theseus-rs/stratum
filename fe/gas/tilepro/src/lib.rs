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

/// A classification of a `TILEPro` GAS adapter failure.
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

/// A `TILEPro` GAS adapter failure.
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

/// Convenience result alias for fallible `TILEPro` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

const BUNDLE_BASE: u64 = 0x7016_5000;
const SLOT_SHIFT: u32 = 31;
const REG_BITS: u32 = 6;
const REG2_SHIFT: u32 = 12;
const IMM8_SHIFT: u32 = 12;

/// Encodes a single `TILEPro` core instruction bundle into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded single-instruction bundle forms: `nop`, `fnop`, three-register ALU
/// operations, signed 8-bit `addi`/`movei`, `move`, and register-indirect `lw`/`sw`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x8017_1000),
        "fnop" => fixed(&ops, 0x8016_5000),
        "add" => reg_reg_reg(&ops, 0x100c_0000),
        "sub" => reg_reg_reg(&ops, 0x10fc_0000),
        "or" => reg_reg_reg(&ops, 0x1064_0000),
        "and" => reg_reg_reg(&ops, 0x1010_0000),
        "xor" => reg_reg_reg(&ops, 0x1104_0000),
        "shl" => reg_reg_reg(&ops, 0x1098_0000),
        "shr" => reg_reg_reg(&ops, 0x10a4_0000),
        "seq" => reg_reg_reg(&ops, 0x108c_0000),
        "addi" => reg_reg_imm8(&ops, 0x6030_0000),
        "movei" => reg_imm8(&ops, 0x60b0_0fc0),
        "move" => reg_reg(&ops, 0x1067_f000),
        "lw" => load_word(&ops),
        "sw" => store_word(&ops),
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

fn fixed(ops: &[&str], slot: u64) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit_bundle(slot))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit_bundle(slot: u64) -> Vec<u8> {
    (BUNDLE_BASE | (slot << SLOT_SHIFT)).to_le_bytes().to_vec()
}

fn emit_raw(bundle: u64) -> Vec<u8> {
    bundle.to_le_bytes().to_vec()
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

fn imm8_field(imm: i64) -> Result<u64> {
    if (-128..=127).contains(&imm) {
        Ok(u64::try_from(imm & 0xff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn reg_reg_reg(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let rb = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit_bundle(
        opcode | rd | (ra << REG_BITS) | (rb << REG2_SHIFT),
    ))
}

fn reg_reg_imm8(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = imm8_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit_bundle(
        opcode | rd | (ra << REG_BITS) | (imm << IMM8_SHIFT),
    ))
}

fn reg_imm8(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let imm = imm8_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit_bundle(opcode | rd | (imm << IMM8_SHIFT)))
}

fn reg_reg(ops: &[&str], opcode: u64) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit_bundle(opcode | rd | (ra << REG_BITS)))
}

fn mem_reg_field(reg: u64) -> u64 {
    ((reg & 1) << 26) | ((reg >> 1) << 51)
}

fn load_word(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit_raw(
        0xdc05_0800_680a_5000 | (rd << 20) | mem_reg_field(ra),
    ))
}

fn store_word(ops: &[&str]) -> Result<Vec<u8>> {
    let rs = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit_raw(
        0xdf05_0800_680a_5000 | mem_reg_field(rs) | (ra << 20),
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
        let fixture = include_str!("../../../../fixtures/gas/tilepro/insn/core.txt");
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
        assert_eq!(count, 29);
    }

    #[test]
    fn encodes_immediate_and_case_edge_cases() {
        assert_eq!(
            hex(&encode("ADDI", "R1, R2, +0x3f").unwrap()),
            "005016f040f81930"
        );
        assert_eq!(
            hex(&encode("addi", "r1, r2, -1").unwrap()),
            "005016f040f81f30"
        );
        assert_eq!(
            hex(&encode("move", "r63, r62").unwrap()),
            "005016f0dfff3308"
        );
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
        assert_eq!(
            encode("move", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movei", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("lw", "r1"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("sw", "r1, r2, r3"),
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
            encode("and", "r64, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "r1, r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("movei", "r1, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lw", "r1, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("sw", "zz, r1"),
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
            encode("movei", "r1, 128"),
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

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

const RSEL_FULL: u32 = 7;
const FMT2_OP: u32 = 1 << 29;
const IO_BIT: u32 = 1 << 24;
const SUBOP_OR: u32 = 9;
const SUBOP_LDI: u32 = 2;
const SUBOP_HALT: u32 = 5;
const SUBOP_SLP: u32 = 15;

/// A classification of a PRU GAS adapter failure.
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

/// A PRU GAS adapter failure.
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

/// Convenience result alias for fallible PRU GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single PRU core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers Format 1 register/register and register/immediate ALU (`add`, `adc`, `sub`, `suc`,
/// `lsl`, `lsr`, `rsb`, `rsc`, `and`, `or`, `xor`, `not`, `min`, `max`, `clr`, `set`), the `mov`
/// macro, Format 2 `ldi`/`slp`, memory block transfers, and the fixed `nop`/`halt` forms. Register
/// operands are full-width `r0` through `r31`.
///
/// # Errors
///
/// Returns an [`Error`] for unknown mnemonics, malformed operands, wrong operand counts, or
/// immediates outside the GAS-compatible unsigned field ranges.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, nop_word()),
        "halt" => fixed(&ops, halt_word()),
        "add" => alu(&ops, 0),
        "adc" => alu(&ops, 1),
        "sub" => alu(&ops, 2),
        "suc" => alu(&ops, 3),
        "lsl" => alu(&ops, 4),
        "lsr" => alu(&ops, 5),
        "rsb" => alu(&ops, 6),
        "rsc" => alu(&ops, 7),
        "and" => alu(&ops, 8),
        "or" => alu(&ops, SUBOP_OR),
        "xor" => alu(&ops, 10),
        "not" => not(&ops),
        "min" => alu(&ops, 12),
        "max" => alu(&ops, 13),
        "clr" => alu(&ops, 14),
        "set" => alu(&ops, 15),
        "mov" => mov(&ops),
        "ldi" => ldi(&ops),
        "lbbo" => block_transfer(&ops, 0xf000_0000, false),
        "sbbo" => block_transfer(&ops, 0xe000_0000, false),
        "lbco" => block_transfer(&ops, 0x9000_0000, true),
        "sbco" => block_transfer(&ops, 0x8000_0000, true),
        "slp" => slp(&ops),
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

fn fixed(ops: &[&str], word: u32) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(emit32(word))
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit32(word: u32) -> Vec<u8> {
    word.to_le_bytes().to_vec()
}

fn is_register(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'r' | b'R'))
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

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn unsigned_field(text: &str, max: u64) -> Result<u32> {
    let body = text.strip_prefix('+').unwrap_or(text);
    if let Some(rest) = body.strip_prefix('-') {
        let _ = parse_unsigned(rest)?;
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let value = parse_unsigned(body)?;
    if value <= max {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn reg_field(reg: u32, reg_shift: u32, sel_shift: u32) -> u32 {
    (RSEL_FULL << sel_shift) | (reg << reg_shift)
}

fn rd_field(reg: u32) -> u32 {
    reg_field(reg, 0, 5)
}

fn rs1_field(reg: u32) -> u32 {
    reg_field(reg, 8, 13)
}

fn rs2_field(reg: u32) -> u32 {
    reg_field(reg, 16, 21)
}

fn subop_field(subop: u32) -> u32 {
    subop << 25
}

fn nop_word() -> u32 {
    subop_field(SUBOP_OR) | rs2_field(0) | rs1_field(0) | rd_field(0)
}

fn halt_word() -> u32 {
    FMT2_OP | subop_field(SUBOP_HALT)
}

fn alu(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs1 = parse_reg(operand(ops, 1)?)?;
    let right = operand(ops, 2)?;
    exact(ops, 3)?;
    let base = subop_field(subop) | rs1_field(rs1) | rd_field(rd);
    let word = if is_register(right) {
        base | rs2_field(parse_reg(right)?)
    } else {
        base | IO_BIT | (unsigned_field(right, 255)? << 16)
    };
    Ok(emit32(word))
}

fn not(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs1 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(
        subop_field(11) | IO_BIT | rs1_field(rs1) | rd_field(rd),
    ))
}

fn mov(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let rs1 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(
        subop_field(SUBOP_OR) | IO_BIT | rs1_field(rs1) | rd_field(rd),
    ))
}

fn ldi(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let imm = unsigned_field(operand(ops, 1)?, 65_535)?;
    exact(ops, 2)?;
    Ok(emit32(
        FMT2_OP | subop_field(SUBOP_LDI) | (imm << 8) | rd_field(rd),
    ))
}

fn offset_field(text: &str) -> Result<u32> {
    if is_register(text) {
        Ok(rs2_field(parse_reg(text)?))
    } else {
        Ok(IO_BIT | (unsigned_field(text, 255)? << 16))
    }
}

fn block_length_field(text: &str) -> Result<u32> {
    let length = unsigned_field(text, 124)?;
    if length == 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let encoded = length - 1;
    Ok(((encoded & 1) << 7) | (((encoded >> 1) & 7) << 13) | ((encoded >> 4) << 25))
}

fn block_transfer(ops: &[&str], opcode: u32, constant_base: bool) -> Result<Vec<u8>> {
    let reg = parse_reg(operand(ops, 0)?)?;
    let base = if constant_base {
        unsigned_field(operand(ops, 1)?, 31)?
    } else {
        parse_reg(operand(ops, 1)?)?
    };
    let offset = offset_field(operand(ops, 2)?)?;
    let length = block_length_field(operand(ops, 3)?)?;
    exact(ops, 4)?;
    Ok(emit32(opcode | length | offset | (base << 8) | reg))
}

fn slp(ops: &[&str]) -> Result<Vec<u8>> {
    let wake_on_status = unsigned_field(operand(ops, 0)?, 1)?;
    exact(ops, 1)?;
    Ok(emit32(
        FMT2_OP | subop_field(SUBOP_SLP) | (wake_on_status << 23),
    ))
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
        let fixture = include_str!("../../../../fixtures/gas/pru/insn/core.txt");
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
        assert_eq!(count, 49);
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(hex(&encode("ADD", "R1, R2, +5").unwrap()), "e1e20501");
        assert_eq!(hex(&encode("add", "r1, r2, 0").unwrap()), "e1e20001");
        assert_eq!(hex(&encode("add", "r1, r2, 0Xff").unwrap()), "e1e2ff01");
        assert_eq!(hex(&encode("ldi", "r1, 0").unwrap()), "e1000024");
        assert_eq!(hex(&encode("ldi", "r1, 65535").unwrap()), "e1ffff24");
        assert_eq!(hex(&encode("mov", "R31, R0").unwrap()), "ffe00013");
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
            encode("halt", "r1"),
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
            encode("mov", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ldi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ldi", "r1, 2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, 3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, 3, 4, 5"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("slp", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("slp", "0, 1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("add", "x1, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r1, r2.b0, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r1, r2, r32"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r1, r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "r1, 0x"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mov", "r1.b0, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("not", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("not", "r1.b0, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lbbo", "r1, x2, 3, 4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, xx, 4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, r32, 4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("add", "r1, r2, 256"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "r1, r2, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ldi", "r1, 65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ldi", "r1, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, 256, 4"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, 3, 0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lbbo", "r1, r2, 3, 125"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lbco", "r1, 32, 3, 4"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("slp", "2"),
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
}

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

/// A classification of a `VAX` GAS adapter failure.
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

/// A `VAX` GAS adapter failure.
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

/// Convenience result alias for fallible `VAX` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operand {
    Register(u8),
    Immediate(i64),
    Displacement { value: i64, base: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    Long,
}

/// Encodes a single `VAX` core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded register-direct core: fixed `nop`, one-register clear/increment/decrement,
/// test and push forms, plus two-register longword move and two-operand ALU forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, an immediate is out of range, or a non-register-direct operand form is requested.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, &[0x01]),
        "clrb" => unary_write(&ops, 0x94),
        "clrw" => unary_write(&ops, 0xb4),
        "clrl" => unary_write(&ops, 0xd4),
        "incl" => unary_write(&ops, 0xd6),
        "decl" => unary_write(&ops, 0xd7),
        "tstl" => unary_read(&ops, 0xd5, Width::Long),
        "pushl" => unary_read(&ops, 0xdd, Width::Long),
        "movl" => binary_read_write(&ops, 0xd0, Width::Long),
        "cmpl" => binary_read_read(&ops, 0xd1, Width::Long),
        "addl2" => binary_read_write(&ops, 0xc0, Width::Long),
        "subl2" => binary_read_write(&ops, 0xc2, Width::Long),
        "mull2" => binary_read_write(&ops, 0xc4, Width::Long),
        "bisl2" => binary_read_write(&ops, 0xc8, Width::Long),
        "bicl2" => binary_read_write(&ops, 0xca, Width::Long),
        "xorl2" => binary_read_write(&ops, 0xcc, Width::Long),
        "addl3" => ternary_read_read_write(&ops, 0xc1, Width::Long),
        "mull3" => ternary_read_read_write(&ops, 0xc5, Width::Long),
        "ashl" => ternary_read_read_write(&ops, 0x78, Width::Long),
        "brb" => branch_byte(&ops, 0x11),
        "bneq" => branch_byte(&ops, 0x12),
        "beql" => branch_byte(&ops, 0x13),
        "bgtr" => branch_byte(&ops, 0x14),
        "blss" => branch_byte(&ops, 0x19),
        "brw" => branch_word(&ops, 0x31),
        "ret" => fixed(&ops, &[0x04]),
        "rsb" => fixed(&ops, &[0x05]),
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

fn fixed(ops: &[&str], bytes: &[u8]) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(bytes.to_vec())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn unary_write(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let first = parse_operand(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    emit_write_operand(&mut bytes, first)?;
    Ok(bytes)
}

fn unary_read(ops: &[&str], opcode: u8, width: Width) -> Result<Vec<u8>> {
    let first = parse_operand(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    emit_read_operand(&mut bytes, first, width);
    Ok(bytes)
}

fn binary_read_write(ops: &[&str], opcode: u8, width: Width) -> Result<Vec<u8>> {
    let first = parse_operand(operand(ops, 0)?)?;
    let second = parse_operand(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    emit_read_operand(&mut bytes, first, width);
    emit_write_operand(&mut bytes, second)?;
    Ok(bytes)
}

fn binary_read_read(ops: &[&str], opcode: u8, width: Width) -> Result<Vec<u8>> {
    let first = parse_operand(operand(ops, 0)?)?;
    let second = parse_operand(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    emit_read_operand(&mut bytes, first, width);
    emit_read_operand(&mut bytes, second, width);
    Ok(bytes)
}

fn ternary_read_read_write(ops: &[&str], opcode: u8, width: Width) -> Result<Vec<u8>> {
    let first = parse_operand(operand(ops, 0)?)?;
    let second = parse_operand(operand(ops, 1)?)?;
    let third = parse_operand(operand(ops, 2)?)?;
    exact(ops, 3)?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    emit_read_operand(&mut bytes, first, width);
    emit_read_operand(&mut bytes, second, width);
    emit_write_operand(&mut bytes, third)?;
    Ok(bytes)
}

fn parse_operand(text: &str) -> Result<Operand> {
    match text.strip_prefix('$') {
        Some(immediate) => {
            let immediate = parse_immediate(immediate)?;
            Ok(Operand::Immediate(immediate))
        }
        None if text.contains('(') || text.contains(')') => parse_displacement(text),
        None => parse_reg(text).map(Operand::Register),
    }
}

fn parse_reg(text: &str) -> Result<u8> {
    let reg_text = text.strip_prefix('%').unwrap_or(text);
    let body = reg_text
        .strip_prefix('r')
        .or_else(|| reg_text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u8 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 15 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_immediate(text: &str) -> Result<i64> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = parse_unsigned(rest)?;
    let signed =
        i64::try_from(magnitude).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    let immediate = if negative { -signed } else { signed };
    if (-2_147_483_648..=4_294_967_295).contains(&immediate) {
        Ok(immediate)
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn parse_displacement(text: &str) -> Result<Operand> {
    let (value, rest) = text
        .split_once('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let base = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    Ok(Operand::Displacement {
        value: parse_immediate(value)?,
        base: parse_reg(base)?,
    })
}

fn emit_read_operand(bytes: &mut Vec<u8>, operand: Operand, width: Width) {
    match operand {
        Operand::Register(reg) => {
            bytes.push(0x50_u8 | reg);
        }
        Operand::Immediate(value) => {
            emit_immediate(bytes, value, width);
        }
        Operand::Displacement { value, base } => {
            emit_displacement(bytes, value, base);
        }
    }
}

fn emit_write_operand(bytes: &mut Vec<u8>, operand: Operand) -> Result<()> {
    match operand {
        Operand::Register(reg) => {
            bytes.push(0x50_u8 | reg);
            Ok(())
        }
        Operand::Displacement { value, base } => {
            emit_displacement(bytes, value, base);
            Ok(())
        }
        Operand::Immediate(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn emit_immediate(bytes: &mut Vec<u8>, value: i64, width: Width) {
    if (0..=63).contains(&value) {
        let [literal, _, _, _, _, _, _, _] = value.to_le_bytes();
        bytes.push(literal);
        return;
    }
    bytes.push(0x8f);
    match width {
        Width::Long => {
            emit_long_value(bytes, value);
        }
    }
}

fn emit_displacement(bytes: &mut Vec<u8>, value: i64, base: u8) {
    if (-128..=127).contains(&value) {
        let [disp, _, _, _, _, _, _, _] = value.to_le_bytes();
        bytes.push(0xa0_u8 | base);
        bytes.push(disp);
    } else if (-32_768..=32_767).contains(&value) {
        let [lo, hi, _, _, _, _, _, _] = value.to_le_bytes();
        bytes.push(0xc0_u8 | base);
        bytes.extend_from_slice(&[lo, hi]);
    } else {
        bytes.push(0xe0_u8 | base);
        emit_long_value(bytes, value);
    }
}

fn emit_long_value(bytes: &mut Vec<u8>, value: i64) {
    let [b0, b1, b2, b3, _, _, _, _] = value.to_le_bytes();
    bytes.extend_from_slice(&[b0, b1, b2, b3]);
}

fn branch_byte(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let target = parse_dot_offset(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let disp = target
        .checked_sub(2)
        .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    let disp = i8::try_from(disp).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    bytes.extend_from_slice(&disp.to_le_bytes());
    Ok(bytes)
}

fn branch_word(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let target = parse_dot_offset(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let disp = target
        .checked_sub(3)
        .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
    let disp = i16::try_from(disp).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    let mut bytes = Vec::new();
    bytes.push(opcode);
    bytes.extend_from_slice(&disp.to_le_bytes());
    Ok(bytes)
}

fn parse_dot_offset(text: &str) -> Result<i64> {
    let rest = text
        .strip_prefix('.')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    parse_immediate(rest)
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
        let fixture = include_str!("../../../../fixtures/gas/vax/insn/core.txt");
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
        assert_eq!(count, 66);
    }

    #[test]
    fn encodes_register_edge_cases() {
        assert_eq!(hex(&encode("CLRL", "R15").unwrap()), "d45f");
        assert_eq!(hex(&encode("movl", "r0, r15").unwrap()), "d0505f");
        assert_eq!(hex(&encode("pushl", "%r0").unwrap()), "dd50");
        assert_eq!(
            hex(&encode("movl", "40000(%r0), %r1").unwrap()),
            "d0e0409c000051"
        );
        assert_eq!(
            hex(&encode("movl", "2147483648(%r0), %r1").unwrap()),
            "d0e00000008051"
        );
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("addl", "%r0, %r1"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "%r0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("clrl", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("clrl", "%r0, %r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movl", "%r0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movl", "%r0, %r1, %r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addl3", "%r0, %r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("brb", ".+2, .+4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("clrl", "%x0"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("clrl", "%rz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("clrl", "%r16"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushl", "$zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushl", "4(%r0"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushl", "4%r0)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_and_unsupported_immediates() {
        assert_eq!(
            encode("clrl", "$0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("clrl", "$-1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("pushl", "$-2147483649"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("pushl", "$0x1_0000_0000"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushl", "$4294967296"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("pushl", "$18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movl", "%r0, $1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movl", "4294967296(%r0), %r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_or_out_of_range_branches() {
        assert_eq!(
            encode("brb", "2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("brb", ".+200"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("brb", ".-9223372036854775807"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("brw", ".+40000"),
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

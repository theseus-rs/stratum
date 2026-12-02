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

/// A classification of a TIC30 GAS adapter failure.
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

/// A TIC30 GAS adapter failure.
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

/// Convenience result alias for fallible TIC30 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single TIC30 core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers the seeded fixed no-operand instructions plus deterministic `r0` through `r7` register
/// ALU operations, immediate ALU operations, and simple `*arN` load/store addressing.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or the operand family is outside the covered core.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "idle" => fixed(&ops, 0x0600_0000),
        "idle2" => fixed(&ops, 0x0600_0001),
        "nop" => fixed(&ops, 0x0c80_0000),
        "lopower" => fixed(&ops, 0x1080_0001),
        "maxspeed" => fixed(&ops, 0x1080_0000),
        "sigi" => fixed(&ops, 0x1600_0000),
        "swi" => fixed(&ops, 0x6600_0000),
        "reti" => fixed(&ops, 0x7800_0000),
        "rets" => fixed(&ops, 0x7880_0000),
        "absf" => two_reg(&ops, 0x0000_0000),
        "absi" => two_reg(&ops, 0x0080_0000),
        "addf" => two_reg(&ops, 0x0180_0000),
        "addi" => two_reg_signed(&ops, 0x0200_0000),
        "and" => two_reg_unsigned(&ops, 0x0280_0000),
        "ash" => two_reg(&ops, 0x0380_0000),
        "fix" => two_reg(&ops, 0x0500_0000),
        "float" => two_reg(&ops, 0x0580_0000),
        "ldf" => load_or_two_reg(&ops, 0x0700_0000),
        "ldi" => two_reg_signed(&ops, 0x0800_0000),
        "lsh" => two_reg(&ops, 0x0980_0000),
        "mpyf" => two_reg(&ops, 0x0a00_0000),
        "mpyi" => two_reg(&ops, 0x0a80_0000),
        "negf" => two_reg(&ops, 0x0b80_0000),
        "negi" => two_reg(&ops, 0x0c00_0000),
        "not" => two_reg(&ops, 0x0d80_0000),
        "or" => two_reg_unsigned(&ops, 0x1000_0000),
        "stf" => store(&ops, 0x1440_0000),
        "sti" => store(&ops, 0x1540_0000),
        "subf" => two_reg(&ops, 0x1780_0000),
        "subi" => two_reg_signed(&ops, 0x1800_0000),
        "xor" => two_reg_unsigned(&ops, 0x1a80_0000),
        "addf3" => three_reg(&ops, 0x2080_0000),
        "addi3" => three_reg(&ops, 0x2100_0000),
        "and3" => three_reg(&ops, 0x2180_0000),
        "mpyf3" => three_reg(&ops, 0x2480_0000),
        "mpyi3" => three_reg(&ops, 0x2500_0000),
        "or3" => three_reg(&ops, 0x2580_0000),
        "subf3" => three_reg(&ops, 0x2680_0000),
        "subi3" => three_reg(&ops, 0x2700_0000),
        "xor3" => three_reg(&ops, 0x2800_0000),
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
    word.to_be_bytes().to_vec()
}

fn parse_reg(text: &str) -> Result<u32> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 7 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::UnknownRegister))
    }
}

fn two_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    match parse_reg(operand(ops, 0)?) {
        Ok(src) => return two_reg_from_src(ops, opcode, src),
        Err(error) if error.kind() == ErrorKind::UnknownRegister => return Err(error),
        Err(_) => {}
    }
    match parse_addr(operand(ops, 0)?) {
        Ok(src) => return two_reg_from_src(ops, opcode | 0x0040_0000, src),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnknownRegister | ErrorKind::ImmediateOutOfRange
            ) =>
        {
            return Err(error);
        }
        Err(_) => {}
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn two_reg_signed(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let src_text = operand(ops, 0)?;
    match parse_signed16(src_text) {
        Ok(src) => return two_reg_from_src(ops, opcode | 0x0060_0000, src),
        Err(error) if is_immediate_text(src_text) => return Err(error),
        Err(_) => {}
    }
    two_reg(ops, opcode)
}

fn two_reg_unsigned(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let src_text = operand(ops, 0)?;
    match parse_unsigned16(src_text) {
        Ok(src) => return two_reg_from_src(ops, opcode | 0x0060_0000, src),
        Err(error) if is_immediate_text(src_text) => return Err(error),
        Err(_) => {}
    }
    two_reg(ops, opcode)
}

fn two_reg_from_src(ops: &[&str], opcode: u32, src: u32) -> Result<Vec<u8>> {
    let dst = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (dst << 16) | src))
}

fn load_or_two_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    if let Ok(src) = parse_addr(operand(ops, 0)?) {
        return two_reg_from_src(ops, opcode | 0x0040_0000, src);
    }
    two_reg(ops, opcode)
}

fn store(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let src = parse_reg(operand(ops, 0)?)?;
    let dst = parse_addr(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (src << 16) | dst))
}

fn three_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let src1 = parse_reg(operand(ops, 0)?)?;
    let src2 = parse_reg(operand(ops, 1)?)?;
    let dst = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (dst << 16) | (src2 << 8) | src1))
}

#[inline(never)]
fn parse_signed16(text: &str) -> Result<u32> {
    let value = parse_i64(text)?;
    if (-32_768..=32_767).contains(&value) {
        let [lo, hi, ..] = value.to_le_bytes();
        Ok(u32::from(lo) | (u32::from(hi) << 8))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[inline(never)]
fn parse_unsigned16(text: &str) -> Result<u32> {
    let value = parse_i64(text)?;
    if (-32_768..=65_535).contains(&value) {
        let [lo, hi, ..] = value.to_le_bytes();
        Ok(u32::from(lo) | (u32::from(hi) << 8))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_i64(text: &str) -> Result<i64> {
    let text = text.trim();
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let radix = if body.starts_with("0x") || body.starts_with("0X") {
        16
    } else {
        10
    };
    let digits = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    if digits.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }

    let magnitude =
        i64::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if negative {
        Ok(-magnitude)
    } else {
        Ok(magnitude)
    }
}

fn is_immediate_text(text: &str) -> bool {
    matches!(
        text.trim().as_bytes().first(),
        Some(b'+' | b'-' | b'0'..=b'9')
    )
}

fn parse_ar(text: &str) -> Result<u32> {
    let body = text
        .strip_prefix("ar")
        .or_else(|| text.strip_prefix("AR"))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 7 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::UnknownRegister))
    }
}

fn parse_addr(text: &str) -> Result<u32> {
    let body = text
        .trim()
        .strip_prefix('*')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    if let Some(reg) = body.strip_suffix("++") {
        return Ok(0x2001 | (parse_ar(reg)? << 8));
    }
    if let Some(reg) = body.strip_suffix("--") {
        return Ok(0x2801 | (parse_ar(reg)? << 8));
    }
    if let Some(reg) = body.strip_prefix("++") {
        let (ar, disp) = parse_ar_disp(reg)?;
        return Ok(0x1000 | (ar << 8) | disp);
    }
    if let Some(reg) = body.strip_prefix("--") {
        let (ar, disp) = parse_ar_disp(reg)?;
        return Ok(0x1800 | (ar << 8) | disp);
    }
    if let Some(reg) = body.strip_prefix('+') {
        let (ar, disp) = parse_ar_disp(reg)?;
        return Ok((ar << 8) | disp);
    }
    if let Some(reg) = body.strip_prefix('-') {
        let (ar, disp) = parse_ar_disp(reg)?;
        return Ok(0x0800 | (ar << 8) | disp);
    }
    Ok(0xc000 | (parse_ar(body)? << 8))
}

#[inline(never)]
fn parse_ar_disp(text: &str) -> Result<(u32, u32)> {
    let (reg, rest) = text
        .split_once('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let disp = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let value = parse_i64(disp)?;
    if (0..=255).contains(&value) {
        let [disp, ..] = value.to_le_bytes();
        Ok((parse_ar(reg)?, u32::from(disp)))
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
        let fixture = include_str!("../../../../fixtures/gas/tic30/insn/core.txt");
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
        assert_eq!(count, 55);
    }

    #[test]
    fn encodes_register_edge_cases() {
        assert_eq!(hex(&encode("LDI", "R7, R0").unwrap()), "08000007");
        assert_eq!(hex(&encode("ldi", "r0, r7").unwrap()), "08070000");
        assert_eq!(hex(&encode("addi3", "r7, r0, r0").unwrap()), "21000007");
        assert_eq!(hex(&encode("addi3", "r0, r7, r0").unwrap()), "21000700");
        assert_eq!(hex(&encode("addi3", "r0, r0, r7").unwrap()), "21070000");
    }

    #[test]
    fn encodes_immediate_and_memory_edge_cases() {
        assert_eq!(hex(&encode("ldi", "-1, r2").unwrap()), "0862ffff");
        assert_eq!(hex(&encode("ldi", "0x12, r2").unwrap()), "08620012");
        assert_eq!(hex(&encode("ldi", "0X12, r2").unwrap()), "08620012");
        assert_eq!(hex(&encode("and", "65535, r2").unwrap()), "02e2ffff");
        assert_eq!(hex(&encode("ldi", "*-ar0(1), r2").unwrap()), "08420801");
        assert_eq!(hex(&encode("ldi", "*AR0, r2").unwrap()), "0842c000");
        assert_eq!(hex(&encode("ldi", "*++ar0(1), r2").unwrap()), "08421001");
        assert_eq!(hex(&encode("ldi", "*--ar0(1), r2").unwrap()), "08421801");
        assert_eq!(hex(&encode("ldi", "*ar0++, r2").unwrap()), "08422001");
        assert_eq!(hex(&encode("ldi", "*ar0--, r2").unwrap()), "08422801");
        assert_eq!(hex(&encode("ldi", "*+ar7(255), r6").unwrap()), "084607ff");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("add", "r1, r2"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "r0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ldi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ldi", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi3", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi3", "r1, r2, r3, r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "x1, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "rz, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "r8, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("and3", "r1, ar0, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*+ar0, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*+ar0(1, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "+, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*+ar8(1), r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ldi", "*+arz(1), r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*x0, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("ldi", "32768, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("and", "65536, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ldi", "*+ar0(256), r2"),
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

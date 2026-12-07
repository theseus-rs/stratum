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

/// A classification of a `XStormy16` GAS adapter failure.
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

/// A `XStormy16` GAS adapter failure.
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

/// Convenience result alias for fallible `XStormy16` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `XStormy16` core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded core: 16-bit `nop`, register-register `mov`/ALU/shift/bit forms,
/// 16-bit immediate `add`/`sub`/carry/shift/bit forms, 16-bit low-register `mov` with an
/// 8-bit immediate, 32-bit register/immediate `mov`/ALU forms, simple memory moves,
/// stack/control forms, and fixed numeric PC-relative branches.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x0000),
        "mov" => mov(&ops),
        "and" => reg_or_imm16(&ops, 0x4000, 0x3100),
        "or" => reg_or_imm16(&ops, 0x4200, 0x3110),
        "xor" => reg_or_imm16(&ops, 0x4400, 0x3120),
        "add" => add_sub(&ops, 0x4900, 0x5100, 0x3140),
        "sub" => add_sub(&ops, 0x4d00, 0x5500, 0x3160),
        "adc" => add_sub(&ops, 0x4b00, 0x5300, 0x3150),
        "sbc" => add_sub(&ops, 0x4f00, 0x5700, 0x3170),
        "not" => unary_reg(&ops, 0x30b0),
        "inc" => inc_dec(&ops, 0x3000),
        "dec" => inc_dec(&ops, 0x3040),
        "shr" => shift(&ops, 0x3c00, 0x3d00),
        "shl" => shift(&ops, 0x3e00, 0x3f00),
        "asr" => shift(&ops, 0x3600, 0x3700),
        "mul" => fixed(&ops, 0x00d0),
        "div" => fixed(&ops, 0x00c0),
        "ret" => fixed(&ops, 0x0003),
        "push" => unary_reg(&ops, 0x0080),
        "pop" => unary_reg(&ops, 0x0090),
        "br" => branch12(&ops, 0x1000),
        "bge" => branch8(&ops, 0xd000),
        "blt" => branch8(&ops, 0xd200),
        "bgt" => branch8(&ops, 0xd400),
        "ble" => branch8(&ops, 0xd600),
        "bnz" => branch8(&ops, 0xdd00),
        "bz" => branch8(&ops, 0xdf00),
        "mov.b" => mem_move(&ops, 0x7000, 0x7200),
        "movf" => mem_move(&ops, 0x7500, 0x7700),
        "set1" => bit_op(&ops, 0x0b00, 0x0900),
        "clr1" => bit_op(&ops, 0x0a00, 0x0800),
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
    word.to_le_bytes().to_vec()
}

fn emit32(first: u16, imm: u16) -> Vec<u8> {
    let mut bytes = emit16(first);
    bytes.extend_from_slice(&imm.to_le_bytes());
    bytes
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
    if number <= 15 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let text = text.trim();
    let body = text.strip_prefix('#').unwrap_or(text);
    let (negative, rest) = match body.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, body.strip_prefix('+').unwrap_or(body)),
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

fn uimm4_field(imm: i64) -> Result<u16> {
    if (0..=15).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm2_field(imm: i64) -> Result<u16> {
    if (0..=3).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm8_field(imm: i64) -> Result<u16> {
    if (0..=255).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn signed_field(imm: i64, min: i64, max: i64, mask: u16) -> Result<u16> {
    if (min..=max).contains(&imm) {
        Ok(u16::try_from(imm & i64::from(mask)).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm16_field(imm: i64) -> Result<u16> {
    if (-32_768..=65_535).contains(&imm) {
        Ok(u16::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_indirect_reg(text: &str) -> Result<u16> {
    let inner = text
        .trim()
        .strip_prefix('(')
        .and_then(|body| body.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_reg(inner.trim())
}

fn reg_or_imm16(ops: &[&str], opcode_reg: u16, opcode_imm: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let rs = parse_reg(second)?;
        Ok(emit16(opcode_reg | (rs << 4) | rd))
    } else {
        let imm = imm16_field(parse_imm(second)?)?;
        Ok(emit32(opcode_imm | rd, imm))
    }
}

fn add_sub(ops: &[&str], opcode_reg: u16, opcode_imm4: u16, opcode_imm16: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let rs = parse_reg(second)?;
        Ok(emit16(opcode_reg | (rs << 4) | rd))
    } else {
        let imm = parse_imm(second)?;
        match uimm4_field(imm) {
            Ok(field) => Ok(emit16(opcode_imm4 | (field << 4) | rd)),
            Err(_) => Ok(emit32(opcode_imm16 | rd, imm16_field(imm)?)),
        }
    }
}

fn unary_reg(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(opcode | rd))
}

fn inc_dec(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    match ops.len() {
        1 => Ok(emit16(opcode | rd)),
        2 => {
            let imm = uimm2_field(parse_imm(operand(ops, 1)?)?)?;
            Ok(emit16(opcode | (imm << 4) | rd))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn mov(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let rs = parse_reg(second)?;
        Ok(emit16(0x4600 | (rs << 4) | rd))
    } else {
        let imm = parse_imm(second)?;
        if rd <= 7 && uimm8_field(imm).is_ok() {
            Ok(emit16(0x2100 | (rd << 9) | uimm8_field(imm)?))
        } else {
            Ok(emit32(0x3130 | rd, imm16_field(imm)?))
        }
    }
}

fn shift(ops: &[&str], opcode_reg: u16, opcode_imm: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let rs = parse_reg(second)?;
        Ok(emit16(opcode_reg | (rs << 4) | rd))
    } else {
        let imm = uimm4_field(parse_imm(second)?)?;
        Ok(emit16(opcode_imm | (imm << 4) | rd))
    }
}

fn branch12(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let target = parse_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let displacement = signed_field((target & !1) - 2, -1024, 1023, 0x0fff)?;
    Ok(emit16(opcode | displacement))
}

fn branch8(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let target = parse_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let displacement = signed_field((target & !1) - 2, -128, 127, 0x00ff)?;
    Ok(emit16(opcode | displacement))
}

fn mem_move(ops: &[&str], load_opcode: u16, store_opcode: u16) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(first) {
        let rd = parse_reg(first)?;
        let rs = parse_indirect_reg(second)?;
        Ok(emit16(load_opcode | (rs << 4) | rd))
    } else {
        let rs = parse_indirect_reg(first)?;
        let rd = parse_reg(second)?;
        Ok(emit16(store_opcode | (rs << 4) | rd))
    }
}

fn bit_op(ops: &[&str], opcode_reg: u16, opcode_imm: u16) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_register(second) {
        let rs = parse_reg(second)?;
        Ok(emit16(opcode_reg | (rs << 4) | rd))
    } else {
        let bit = uimm4_field(parse_imm(second)?)?;
        Ok(emit16(opcode_imm | (bit << 4) | rd))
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
        let fixture = include_str!("../../../../fixtures/gas/xstormy16/insn/core.txt");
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
        assert_eq!(count, 70);
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(hex(&encode("MOV", "R0,#+255").unwrap()), "ff21");
        assert_eq!(hex(&encode("mov", "r0,#256").unwrap()), "30310001");
        assert_eq!(hex(&encode("mov", "r8,#-1").unwrap()), "3831ffff");
        assert_eq!(hex(&encode("add", "r1,#0").unwrap()), "0151");
        assert_eq!(hex(&encode("add", "r1,#-1").unwrap()), "4131ffff");
        assert_eq!(hex(&encode("sub", "r1,#65535").unwrap()), "6131ffff");
        assert_eq!(hex(&encode("and", "r1,#0x10").unwrap()), "01311000");
        assert_eq!(hex(&encode("shl", "r15,#15").unwrap()), "ff3f");
        assert_eq!(hex(&encode("inc", "r1,#0").unwrap()), "0130");
        assert_eq!(hex(&encode("br", "-1022").unwrap()), "001c");
        assert_eq!(hex(&encode("bz", "#-126").unwrap()), "80df");
        assert_eq!(hex(&encode("mov.b", "R0,(R15)").unwrap()), "f070");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("cmp", "r1,r2"),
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
            encode("add", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "r1,r2,r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("inc", "r1,#1,#2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("push", "r1,r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "x1,r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "rz,r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r16,r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r1,zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mov.b", "r1,r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("movf", "(r1),zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("mov", "r1,#65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "r1,#-32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shl", "r1,#16"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("or", "r1,#18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("inc", "r1,#4"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("br", "1026"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("bz", "130"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("set1", "r1,#16"),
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

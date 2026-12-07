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

/// A classification of an OR1K GAS adapter failure.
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

/// An OR1K GAS adapter failure.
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

/// Convenience result alias for fallible OR1K GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single OR1K core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers the seeded fixed-width 32-bit forms: `l.nop`, three-register ALU operations,
/// 16-bit immediate ALU operations, and `l.movhi`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "l.nop" => fixed(&ops, 0x1500_0000),
        "l.add" => reg_reg_reg(&ops, 0xe000_0000),
        "l.sub" => reg_reg_reg(&ops, 0xe000_0002),
        "l.and" => reg_reg_reg(&ops, 0xe000_0003),
        "l.or" => reg_reg_reg(&ops, 0xe000_0004),
        "l.xor" => reg_reg_reg(&ops, 0xe000_0005),
        "l.sll" => reg_reg_reg(&ops, 0xe000_0008),
        "l.srl" => reg_reg_reg(&ops, 0xe000_0048),
        "l.sra" => reg_reg_reg(&ops, 0xe000_0088),
        "l.mul" => reg_reg_reg(&ops, 0xe000_0306),
        "l.addi" => reg_reg_simm16(&ops, 0x9c00_0000),
        "l.andi" => reg_reg_uimm16(&ops, 0xa400_0000),
        "l.ori" => reg_reg_uimm16(&ops, 0xa800_0000),
        "l.xori" => reg_reg_simm16(&ops, 0xac00_0000),
        "l.movhi" => movhi(&ops),
        "l.lwz" => load(&ops, 0x8400_0000),
        "l.lws" => load(&ops, 0x8800_0000),
        "l.lbz" => load(&ops, 0x8c00_0000),
        "l.lbs" => load(&ops, 0x9000_0000),
        "l.lhz" => load(&ops, 0x9400_0000),
        "l.lhs" => load(&ops, 0x9800_0000),
        "l.sw" => store(&ops, 0xd400_0000),
        "l.sb" => store(&ops, 0xd800_0000),
        "l.sh" => store(&ops, 0xdc00_0000),
        "l.sfeq" => set_flag(&ops, 0x0),
        "l.sfne" => set_flag(&ops, 0x1),
        "l.sfgtu" => set_flag(&ops, 0x2),
        "l.sfgeu" => set_flag(&ops, 0x3),
        "l.sfltu" => set_flag(&ops, 0x4),
        "l.sfleu" => set_flag(&ops, 0x5),
        "l.sfgts" => set_flag(&ops, 0xa),
        "l.sfges" => set_flag(&ops, 0xb),
        "l.sflts" => set_flag(&ops, 0xc),
        "l.sfles" => set_flag(&ops, 0xd),
        "l.sfeqi" => set_flag_imm(&ops, 0x0),
        "l.sfnei" => set_flag_imm(&ops, 0x1),
        "l.extbs" => reg_reg_sec(&ops, 0x4c),
        "l.extbz" => reg_reg_sec(&ops, 0xcc),
        "l.exths" => reg_reg_sec(&ops, 0x0c),
        "l.exthz" => reg_reg_sec(&ops, 0x8c),
        "l.ff1" => reg_reg_sec(&ops, 0x0f),
        "l.fl1" => reg_reg_sec(&ops, 0x010f),
        "l.mulu" => reg_reg_reg(&ops, 0xe000_030b),
        "l.div" => reg_reg_reg(&ops, 0xe000_0309),
        "l.divu" => reg_reg_reg(&ops, 0xe000_030a),
        "l.sys" => k16(&ops, 0x2000_0000),
        "l.trap" => k16(&ops, 0x2100_0000),
        "l.rfe" => fixed(&ops, 0x2400_0000),
        "l.mfspr" => mfspr(&ops),
        "l.mtspr" => mtspr(&ops),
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
    if number <= 31 {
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

fn reg_reg_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let rb = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 21) | (ra << 16) | (rb << 11)))
}

fn reg_reg_simm16(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = simm16_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 21) | (ra << 16) | imm))
}

fn reg_reg_uimm16(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm16_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rd << 21) | (ra << 16) | imm))
}

fn movhi(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let imm = uimm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(0x1800_0000 | (rd << 21) | imm))
}

/// Parses an `IMM(rA)` memory operand into its signed displacement and base register.
///
/// GNU `as` requires an explicit displacement (it rejects a bare `(rA)`), so an empty
/// displacement is rejected here as well.
fn parse_mem(text: &str) -> Result<(i64, u32)> {
    let open = text
        .find('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let close = text
        .find(')')
        .filter(|close| *close > open)
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let imm_text = text.get(..open).unwrap_or("").trim();
    let reg_text = text
        .get(open + 1..close)
        .ok_or(Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let imm = parse_imm(imm_text)?;
    Ok((imm, parse_reg(reg_text)?))
}

fn load(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let (displacement, ra) = parse_mem(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let imm = simm16_field(displacement)?;
    Ok(emit32(opcode | (rd << 21) | (ra << 16) | imm))
}

fn store(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let (displacement, ra) = parse_mem(operand(ops, 0)?)?;
    let rb = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let field = simm16_field(displacement)?;
    let high = (field >> 11) & 0x1f;
    let low = field & 0x7ff;
    Ok(emit32(
        opcode | (high << 21) | (ra << 16) | (rb << 11) | low,
    ))
}

fn set_flag(ops: &[&str], condition: u32) -> Result<Vec<u8>> {
    let ra = parse_reg(operand(ops, 0)?)?;
    let rb = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(
        0xe400_0000 | (condition << 21) | (ra << 16) | (rb << 11),
    ))
}

fn set_flag_imm(ops: &[&str], condition: u32) -> Result<Vec<u8>> {
    let ra = parse_reg(operand(ops, 0)?)?;
    let imm = simm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(0xbc00_0000 | (condition << 21) | (ra << 16) | imm))
}

fn reg_reg_sec(ops: &[&str], secondary: u32) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(0xe000_0000 | (rd << 21) | (ra << 16) | secondary))
}

fn k16(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let imm = uimm16_field(parse_imm(operand(ops, 0)?)?)?;
    exact(ops, 1)?;
    Ok(emit32(opcode | imm))
}

fn mfspr(ops: &[&str]) -> Result<Vec<u8>> {
    let rd = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm16_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(0xb400_0000 | (rd << 21) | (ra << 16) | imm))
}

fn mtspr(ops: &[&str]) -> Result<Vec<u8>> {
    let ra = parse_reg(operand(ops, 0)?)?;
    let rb = parse_reg(operand(ops, 1)?)?;
    let field = uimm16_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    let high = (field >> 11) & 0x1f;
    let low = field & 0x7ff;
    Ok(emit32(
        0xc000_0000 | (high << 21) | (ra << 16) | (rb << 11) | low,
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
        let fixture = include_str!("../../../../fixtures/gas/or1k/insn/core.txt");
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
        assert_eq!(count, 51);
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(
            hex(&encode("l.addi", "r1, r2, -32768").unwrap()),
            "9c228000"
        );
        assert_eq!(
            hex(&encode("l.addi", "r1, r2, +32767").unwrap()),
            "9c227fff"
        );
        assert_eq!(hex(&encode("l.xori", "r3, r4, -1").unwrap()), "ac64ffff");
        assert_eq!(hex(&encode("l.andi", "r5, r6, 65535").unwrap()), "a4a6ffff");
        assert_eq!(hex(&encode("l.ori", "r7, r8, 0").unwrap()), "a8e80000");
        assert_eq!(hex(&encode("l.movhi", "r31, 0x10").unwrap()), "1be00010");
        assert_eq!(hex(&encode("L.ADD", "R1, R2, R3").unwrap()), "e0221800");
    }

    #[test]
    fn rejects_malformed_memory_operands() {
        // GNU `as` rejects a bare `(rA)`; a missing displacement, paren, or base register is an
        // invalid operand here too.
        for bad in ["r3, (r1)", "r3, 4r1", "r3, 4(r1", "r3, 4(r99)"] {
            assert!(encode("l.lwz", bad).is_err(), "expected error for {bad:?}");
        }
        assert!(encode("l.sw", "4(r1), r3, r4").is_err());
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("add", "r1, r2, r3"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("l.nop", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("l.add", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("l.add", "r1, r2, r3, r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("l.movhi", "r1, 1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("l.and", "x1, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("l.and", "rz, r2, r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("l.add", "r99, r2, r3"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("l.addi", "r1, r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("l.addi", "r1, r2, 32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("l.addi", "r1, r2, -32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("l.andi", "r1, r2, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("l.movhi", "r1, 65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("l.ori", "r1, r2, 18446744073709551615"),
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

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

/// A classification of a SPU GAS adapter failure.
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

/// A SPU GAS adapter failure.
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

/// Convenience result alias for fallible SPU GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single SPU core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers the seeded fixed-width 32-bit forms: `nop`/`lnop`, RR ALU operations, signed RI10
/// immediate operations, fixed-displacement loads/stores, and RI16/RI18 immediates.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x4020_0000),
        "lnop" => fixed(&ops, 0x0020_0000),
        "sf" => reg_reg_reg(&ops, 0x0800_0000),
        "or" => reg_reg_reg(&ops, 0x0820_0000),
        "sfh" => reg_reg_reg(&ops, 0x0900_0000),
        "nor" => reg_reg_reg(&ops, 0x0920_0000),
        "rot" => reg_reg_reg(&ops, 0x0b00_0000),
        "rotm" => reg_reg_reg(&ops, 0x0b20_0000),
        "shl" => reg_reg_reg(&ops, 0x0b60_0000),
        "roth" => reg_reg_reg(&ops, 0x0b80_0000),
        "shlh" => reg_reg_reg(&ops, 0x0be0_0000),
        "a" => reg_reg_reg(&ops, 0x1800_0000),
        "ah" => reg_reg_reg(&ops, 0x1900_0000),
        "nand" => reg_reg_reg(&ops, 0x1920_0000),
        "and" => reg_reg_reg(&ops, 0x1820_0000),
        "stqd" => reg_mem_simm10_quad(&ops, 0x2400_0000),
        "stqa" => reg_abs_simm14_quad(&ops, 0x2080_0000),
        "stqx" => reg_reg_reg(&ops, 0x2880_0000),
        "lqa" => reg_abs_simm14_quad(&ops, 0x3080_0000),
        "lqd" => reg_mem_simm10_quad(&ops, 0x3400_0000),
        "lqx" => reg_reg_reg(&ops, 0x3880_0000),
        "cgti" => reg_reg_simm10(&ops, 0x4c00_0000),
        "cgt" => reg_reg_reg(&ops, 0x4800_0000),
        "xor" => reg_reg_reg(&ops, 0x4820_0000),
        "cgthi" => reg_reg_simm10(&ops, 0x4d00_0000),
        "cgth" => reg_reg_reg(&ops, 0x4900_0000),
        "eqv" => reg_reg_reg(&ops, 0x4920_0000),
        "cgtbi" => reg_reg_simm10(&ops, 0x4e00_0000),
        "cgtb" => reg_reg_reg(&ops, 0x4a00_0000),
        "clgti" => reg_reg_simm10(&ops, 0x5c00_0000),
        "clgt" => reg_reg_reg(&ops, 0x5800_0000),
        "andc" => reg_reg_reg(&ops, 0x5820_0000),
        "clgthi" => reg_reg_simm10(&ops, 0x5d00_0000),
        "clgth" => reg_reg_reg(&ops, 0x5900_0000),
        "orc" => reg_reg_reg(&ops, 0x5920_0000),
        "clgtbi" => reg_reg_simm10(&ops, 0x5e00_0000),
        "clgtb" => reg_reg_reg(&ops, 0x5a00_0000),
        "iohl" => reg_imm16_bits(&ops, 0x6080_0000),
        "ceqi" => reg_reg_simm10(&ops, 0x7c00_0000),
        "ceq" => reg_reg_reg(&ops, 0x7800_0000),
        "mpy" => reg_reg_reg(&ops, 0x7880_0000),
        "mpyh" => reg_reg_reg(&ops, 0x78a0_0000),
        "mpys" => reg_reg_reg(&ops, 0x78e0_0000),
        "ceqhi" => reg_reg_simm10(&ops, 0x7d00_0000),
        "ceqh" => reg_reg_reg(&ops, 0x7900_0000),
        "mpyu" => reg_reg_reg(&ops, 0x7980_0000),
        "ceqbi" => reg_reg_simm10(&ops, 0x7e00_0000),
        "ceqb" => reg_reg_reg(&ops, 0x7a00_0000),
        "ori" => reg_reg_simm10(&ops, 0x0400_0000),
        "sfhi" => reg_reg_simm10(&ops, 0x0d00_0000),
        "roti" => reg_reg_simm7(&ops, 0x0f00_0000),
        "rotmi" => reg_reg_simm7(&ops, 0x0f20_0000),
        "shli" => reg_reg_simm7(&ops, 0x0f60_0000),
        "rothi" => reg_reg_simm7(&ops, 0x0f80_0000),
        "shlhi" => reg_reg_simm7(&ops, 0x0fe0_0000),
        "andi" => reg_reg_simm10(&ops, 0x1400_0000),
        "ai" => reg_reg_simm10(&ops, 0x1c00_0000),
        "ahi" => reg_reg_simm10(&ops, 0x1d00_0000),
        "xori" => reg_reg_simm10(&ops, 0x4400_0000),
        "il" => reg_simm16(&ops, 0x4080_0000),
        "ilhu" => reg_imm16_bits(&ops, 0x4100_0000),
        "ilh" => reg_imm16_bits(&ops, 0x4180_0000),
        "ila" => reg_uimm18(&ops, 0x4200_0000),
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
    let body = text.strip_prefix('$').unwrap_or(text);
    let number: u32 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 127 {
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

fn simm10_field(imm: i64) -> Result<u32> {
    if (-512..=511).contains(&imm) {
        Ok(u32::try_from(imm & 0x03ff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm7_field(imm: i64) -> Result<u32> {
    if (-64..=63).contains(&imm) {
        Ok(u32::try_from(imm & 0x7f).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm16_field(imm: i64) -> Result<u32> {
    if (-32_768..=32_767).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm16_bits_field(imm: i64) -> Result<u32> {
    if (-32_768..=65_535).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm18_field(imm: i64) -> Result<u32> {
    if (0..=262_143).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn quad_offset_field(imm: i64, bits: u32) -> Result<u32> {
    if imm % 16 != 0 {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let shifted = imm / 16;
    let min = -(1_i64 << (bits - 1));
    let max = (1_i64 << (bits - 1)) - 1;
    if (min..=max).contains(&shifted) {
        let mask = (1_i64 << bits) - 1;
        Ok(u32::try_from(shifted & mask).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_mem(text: &str) -> Result<(i64, u32)> {
    let (offset, rest) = text
        .split_once('(')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let reg = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    Ok((parse_imm(offset.trim())?, parse_reg(reg.trim())?))
}

fn reg_reg_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let rb = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (rb << 14) | (ra << 7) | rt))
}

fn reg_reg_simm10(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = simm10_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (imm << 14) | (ra << 7) | rt))
}

fn reg_reg_simm7(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = simm7_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(opcode | (imm << 14) | (ra << 7) | rt))
}

fn reg_mem_simm10_quad(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let (offset, ra) = parse_mem(operand(ops, 1)?)?;
    let imm = quad_offset_field(offset, 10)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (imm << 14) | (ra << 7) | rt))
}

fn reg_simm16(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = simm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (imm << 7) | rt))
}

fn reg_imm16_bits(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = imm16_bits_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (imm << 7) | rt))
}

fn reg_abs_simm14_quad(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = quad_offset_field(parse_imm(operand(ops, 1)?)?, 14)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (imm << 9) | rt))
}

fn reg_uimm18(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = uimm18_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(opcode | (imm << 7) | rt))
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
        let fixture = include_str!("../../../../fixtures/gas/spu/insn/core.txt");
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
        assert_eq!(count, 73);
    }

    #[test]
    fn encodes_immediate_and_register_edge_cases() {
        assert_eq!(hex(&encode("AI", "$0, $0, +0").unwrap()), "1c000000");
        assert_eq!(hex(&encode("ai", "$0,$0,-512").unwrap()), "1c800000");
        assert_eq!(hex(&encode("ori", "127,126,511").unwrap()), "047fff7f");
        assert_eq!(hex(&encode("roti", "$0,$0,63").unwrap()), "0f0fc000");
        assert_eq!(hex(&encode("roti", "$0,$0,-64").unwrap()), "0f100000");
        assert_eq!(hex(&encode("il", "$0,0x7fff").unwrap()), "40bfff80");
        assert_eq!(hex(&encode("il", "$0,-32768").unwrap()), "40c00000");
        assert_eq!(hex(&encode("ilhu", "$1,65535").unwrap()), "417fff81");
        assert_eq!(hex(&encode("iohl", "$1,-1").unwrap()), "60ffff81");
        assert_eq!(hex(&encode("ila", "$0,262143").unwrap()), "43ffff80");
        assert_eq!(hex(&encode("lqd", "$1,-16($2)").unwrap()), "34ffc101");
        assert_eq!(hex(&encode("lqa", "$1,-16").unwrap()), "30fffe01");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("add", "$1,$2,$3"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "$0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("a", "$1,$2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("a", "$1,$2,$3,$4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("il", "$1"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("ila", "$1,2,3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lqd", "$1,16($2),$3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lqa", "$1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ilhu", "$1,2,3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "r1,$2,$3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "$z,$2,$3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "$128,$2,$3"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ai", "$1,$2,zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqd", "$1,16"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqd", "$1,16($2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqd", "$1,zz($2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqd", "$1,16($z)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqd", "$1,4($2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lqa", "$1,4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("ai", "$1,$2,512"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ori", "$1,$2,-513"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("il", "$1,32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("il", "$1,-32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ila", "$1,-1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ila", "$1,262144"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ila", "$1,18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("roti", "$1,$2,64"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("roti", "$1,$2,-65"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ilhu", "$1,65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("iohl", "$1,-32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lqd", "$1,8192($2)"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lqa", "$1,524288"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lqa", "$1,-524304"),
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

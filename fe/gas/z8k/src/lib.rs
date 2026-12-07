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

/// A classification of a `Z8000` GAS adapter failure.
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

/// A `Z8000` GAS adapter failure.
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

/// Convenience result alias for fallible `Z8000` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `Z8000` core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers seeded word and byte register ALU/load forms, simple register-indirect and displacement
/// memory operands, register unary operations, short immediates, shifts, rotates, and stack ops.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, an immediate is out of range, or an operand family is outside the covered core.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x8d07),
        "add" => word_reg_imm_or_mem(&ops, 0x81, 0x01, Some(0x41)),
        "sub" => word_reg_imm_or_mem(&ops, 0x83, 0x03, None),
        "or" => word_reg_imm_or_mem(&ops, 0x85, 0x05, None),
        "and" => word_reg_imm_or_mem(&ops, 0x87, 0x07, None),
        "xor" => word_reg_imm_or_mem(&ops, 0x89, 0x09, None),
        "cp" => word_reg_imm_or_mem(&ops, 0x8b, 0x0b, None),
        "adc" => word_reg_reg(&ops, 0xb5),
        "sbc" => word_reg_reg(&ops, 0xb7),
        "addb" => byte_reg_reg(&ops, 0x80),
        "subb" => byte_reg_reg(&ops, 0x82),
        "orb" => byte_reg_reg(&ops, 0x84),
        "andb" => byte_reg_reg(&ops, 0x86),
        "xorb" => byte_reg_reg(&ops, 0x88),
        "cpb" => byte_reg_reg(&ops, 0x8a),
        "ld" => ld(&ops),
        "ldb" => byte_reg_reg(&ops, 0xa0),
        "ldk" => ldk(&ops),
        "com" => unary_reg(&ops, 0x0),
        "neg" => unary_reg(&ops, 0x2),
        "clr" => unary_reg(&ops, 0x8),
        "test" => unary_reg(&ops, 0x4),
        "extsb" => extsb(&ops),
        "inc" => inc_dec(&ops, 0xa9),
        "dec" => inc_dec(&ops, 0xab),
        "sla" => long_shift(&ops, 0x9, 1),
        "sra" => long_shift(&ops, 0x9, -1),
        "sll" => long_shift(&ops, 0x1, 1),
        "srl" => long_shift(&ops, 0x1, -1),
        "rl" => rotate(&ops, 0x0),
        "rr" => rotate(&ops, 0x4),
        "rlc" => rotate(&ops, 0x8),
        "rrc" => rotate(&ops, 0xc),
        "push" => stack(&ops, 0x93, true),
        "pop" => stack(&ops, 0x97, false),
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

fn parse_word_reg(text: &str) -> Result<u16> {
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("rr") || lower.starts_with("rh") || lower.starts_with("rl") {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let body = lower
        .strip_prefix('r')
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

fn parse_byte_reg(text: &str) -> Result<u16> {
    let lower = text.to_ascii_lowercase();
    let (prefix, offset) = if let Some(body) = lower.strip_prefix("rh") {
        (body, 0)
    } else if let Some(body) = lower.strip_prefix("rl") {
        (body, 8)
    } else if lower.starts_with('r') {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    } else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let number: u16 = prefix
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 7 {
        Ok(number + offset)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_hash_imm(text: &str) -> Result<i64> {
    let inner = text
        .trim()
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_imm(inner.trim())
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

fn imm16_field(imm: i64) -> Result<u16> {
    if (-32_768..=65_535).contains(&imm) {
        Ok(u16::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn count4_field(imm: i64) -> Result<u16> {
    if (1..=16).contains(&imm) {
        Ok(u16::try_from(imm - 1).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn small_signed4_field(imm: i64) -> Result<u16> {
    if (-8..=7).contains(&imm) {
        Ok(u16::try_from(imm & 0xf).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn count1_to_16(imm: i64) -> Result<u16> {
    if (1..=16).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn count1_to_2(imm: i64) -> Result<u16> {
    if (1..=2).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn is_hash_immediate(text: &str) -> bool {
    text.trim().starts_with('#')
}

#[derive(Clone, Copy)]
enum Memory {
    Indirect(u16),
    Direct(u16),
    Indexed { base: u16, displacement: u16 },
}

fn parse_indirect(text: &str) -> Result<Option<u16>> {
    match text.trim().strip_prefix('@') {
        Some(reg) => Ok(Some(parse_word_reg(reg.trim())?)),
        None => Ok(None),
    }
}

fn parse_memory(text: &str) -> Result<Option<Memory>> {
    let text = text.trim();
    if let Some(reg) = parse_indirect(text)? {
        return Ok(Some(Memory::Indirect(reg)));
    }
    if let Some(body) = text.strip_suffix(')') {
        let (displacement, reg) = body
            .split_once('(')
            .ok_or(Error::new(ErrorKind::InvalidOperand))?;
        return Ok(Some(Memory::Indexed {
            base: parse_word_reg(reg.trim())?,
            displacement: imm16_field(parse_imm(displacement.trim())?)?,
        }));
    }
    if text.starts_with("0x") || text.starts_with("0X") {
        return Ok(Some(Memory::Direct(imm16_field(parse_imm(text)?)?)));
    }
    Ok(None)
}

fn word_reg_reg(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let dst = parse_word_reg(operand(ops, 0)?)?;
    let src = parse_word_reg(operand(ops, 1)?)?;
    Ok(emit16((opcode << 8) | (src << 4) | dst))
}

fn byte_reg_reg(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let dst = parse_byte_reg(operand(ops, 0)?)?;
    let src = parse_byte_reg(operand(ops, 1)?)?;
    Ok(emit16((opcode << 8) | (src << 4) | dst))
}

fn word_reg_imm_or_mem(
    ops: &[&str],
    reg_opcode: u16,
    imm_opcode: u16,
    indexed_opcode: Option<u16>,
) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let dst = operand(ops, 0)?;
    if is_hash_immediate(dst) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let dst = parse_word_reg(dst)?;
    let src = operand(ops, 1)?;
    if is_hash_immediate(src) {
        let imm = imm16_field(parse_hash_imm(src)?)?;
        let mut bytes = emit16((imm_opcode << 8) | dst);
        bytes.extend_from_slice(&imm.to_be_bytes());
        Ok(bytes)
    } else if let Some(memory) = parse_memory(src)? {
        match memory {
            Memory::Indirect(base) => Ok(emit16((imm_opcode << 8) | (base << 4) | dst)),
            Memory::Direct(displacement) => {
                let opcode = indexed_opcode.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                let mut bytes = emit16((opcode << 8) | dst);
                bytes.extend_from_slice(&displacement.to_be_bytes());
                Ok(bytes)
            }
            Memory::Indexed { base, displacement } => {
                let opcode = indexed_opcode.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                let mut bytes = emit16((opcode << 8) | (base << 4) | dst);
                bytes.extend_from_slice(&displacement.to_be_bytes());
                Ok(bytes)
            }
        }
    } else {
        let src = parse_word_reg(src)?;
        Ok(emit16((reg_opcode << 8) | (src << 4) | dst))
    }
}

fn ld(ops: &[&str]) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let dst = operand(ops, 0)?;
    let src = operand(ops, 1)?;
    if let Some(memory) = parse_memory(dst)? {
        let src = parse_word_reg(src)?;
        match memory {
            Memory::Indirect(base) => Ok(emit16(0x2f00 | (base << 4) | src)),
            Memory::Direct(displacement) => {
                let mut bytes = emit16(0x6f00 | src);
                bytes.extend_from_slice(&displacement.to_be_bytes());
                Ok(bytes)
            }
            Memory::Indexed { base, displacement } => {
                let mut bytes = emit16(0x6f00 | (base << 4) | src);
                bytes.extend_from_slice(&displacement.to_be_bytes());
                Ok(bytes)
            }
        }
    } else {
        word_reg_imm_or_mem(ops, 0xa1, 0x21, Some(0x61))
    }
}

fn unary_reg(ops: &[&str], subcode: u16) -> Result<Vec<u8>> {
    let reg = parse_word_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(0x8d00 | (reg << 4) | subcode))
}

fn extsb(ops: &[&str]) -> Result<Vec<u8>> {
    exact(ops, 1)?;
    let reg = parse_word_reg(operand(ops, 0)?)?;
    Ok(emit16(0xb100 | (reg << 4)))
}

fn inc_dec(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let reg = parse_word_reg(operand(ops, 0)?)?;
    let count = count4_field(parse_hash_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit16((opcode << 8) | (reg << 4) | count))
}

fn ldk(ops: &[&str]) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let reg = parse_word_reg(operand(ops, 0)?)?;
    let imm = small_signed4_field(parse_hash_imm(operand(ops, 1)?)?)?;
    Ok(emit16(0xbd00 | (reg << 4) | imm))
}

fn long_shift(ops: &[&str], subcode: u16, sign: i64) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let reg = parse_word_reg(operand(ops, 0)?)?;
    let count = count1_to_16(parse_hash_imm(operand(ops, 1)?)?)?;
    let signed_count = i64::from(count) * sign;
    let imm = imm16_field(signed_count)?;
    let mut bytes = emit16(0xb300 | (reg << 4) | subcode);
    bytes.extend_from_slice(&imm.to_be_bytes());
    Ok(bytes)
}

fn rotate(ops: &[&str], base_subcode: u16) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let reg = parse_word_reg(operand(ops, 0)?)?;
    let count = count1_to_2(parse_hash_imm(operand(ops, 1)?)?)?;
    Ok(emit16(
        0xb300 | (reg << 4) | base_subcode | ((count - 1) << 1),
    ))
}

fn stack(ops: &[&str], opcode: u16, memory_first: bool) -> Result<Vec<u8>> {
    exact(ops, 2)?;
    let first = operand(ops, 0)?;
    let second = operand(ops, 1)?;
    if memory_first {
        let base = parse_indirect(first)?.ok_or(Error::new(ErrorKind::InvalidOperand))?;
        let reg = parse_word_reg(second)?;
        Ok(emit16((opcode << 8) | (base << 4) | reg))
    } else {
        let reg = parse_word_reg(first)?;
        let base = parse_indirect(second)?.ok_or(Error::new(ErrorKind::InvalidOperand))?;
        Ok(emit16((opcode << 8) | (base << 4) | reg))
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
        let fixture = include_str!("../../../../fixtures/gas/z8k/insn/core.txt");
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
    fn encodes_register_and_immediate_edge_cases() {
        assert_eq!(hex(&encode("ADD", "R0, R15").unwrap()), "81f0");
        assert_eq!(hex(&encode("sub", "r15, r14").unwrap()), "83ef");
        assert_eq!(hex(&encode("clr", "R15").unwrap()), "8df8");
        assert_eq!(hex(&encode("inc", "r1, #+2").unwrap()), "a911");
        assert_eq!(hex(&encode("dec", "r15, #16").unwrap()), "abff");
        assert_eq!(hex(&encode("ld", "r1, #0X10").unwrap()), "21010010");
        assert_eq!(hex(&encode("ld", "r1, #-1").unwrap()), "2101ffff");
        assert_eq!(hex(&encode("cp", "r1, #-32768").unwrap()), "0b018000");
        assert_eq!(hex(&encode("ldb", "RL1, RH2").unwrap()), "a029");
        assert_eq!(hex(&encode("ld", "r1, 0X1234").unwrap()), "61011234");
        assert_eq!(hex(&encode("add", "r1, 0x12(r2)").unwrap()), "41210012");
        assert_eq!(hex(&encode("srl", "r4, #+4").unwrap()), "b341fffc");
        assert_eq!(hex(&encode("rrc", "r1, #2").unwrap()), "b31e");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "r1, r2"),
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
            encode("add", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("clr", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("inc", "r1"),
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
            encode("add", "r16, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld", "r1, nope"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld", "r1, #zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("inc", "r1, 1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld", "r1, 0xzz(r2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("push", "r15, r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldb", "nope, rl1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldb", "rh8, rl1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldb", "rhz, rl1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("ld", "r1, #65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "r1, #-32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("inc", "r1, #0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("dec", "r1, #17"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "r1, #18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ldk", "r1, #8"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sla", "r1, #17"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("rl", "r1, #3"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_forms() {
        assert_eq!(
            encode("ld", "rr2, r4"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ld", "rh0, r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ld", "rl0, r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("add", "#1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ldb", "r1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("sub", "r1, 0x12(r2)"),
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
        assert_eq!(encode("xorb", "rl1, rl2").unwrap(), [0x88, 0xa9]);
        assert_eq!(encode("cpb", "rl1, rl2").unwrap(), [0x8a, 0xa9]);
    }
}

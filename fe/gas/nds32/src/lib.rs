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

/// A classification of an `NDS32` GAS adapter failure.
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

/// An `NDS32` GAS adapter failure.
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

/// Convenience result alias for fallible `NDS32` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `NDS32` core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the regular 32-bit seeded core: three-register ALU operations, register-register and
/// immediate shifts, immediate ALU operations, loads and stores, numeric control transfers, and
/// fixed system forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, op6(0x20) | 0x09),
        "add" => reg_reg_reg(&ops, 0x00),
        "sub" => reg_reg_reg(&ops, 0x01),
        "and" => reg_reg_reg(&ops, 0x02),
        "xor" => reg_reg_reg(&ops, 0x03),
        "or" => reg_reg_reg(&ops, 0x04),
        "nor" => reg_reg_reg(&ops, 0x05),
        "slt" => reg_reg_reg(&ops, 0x06),
        "slts" => reg_reg_reg(&ops, 0x07),
        "slli" => shift_imm5(&ops, 0x08),
        "srli" => shift_imm5(&ops, 0x09),
        "srai" => shift_imm5(&ops, 0x0a),
        "rotri" => shift_imm5(&ops, 0x0b),
        "sll" => reg_reg_reg(&ops, 0x0c),
        "srl" => reg_reg_reg(&ops, 0x0d),
        "sra" => reg_reg_reg(&ops, 0x0e),
        "rotr" => reg_reg_reg(&ops, 0x0f),
        "seb" => reg_reg_op(&ops, 0x20, 0x10),
        "seh" => reg_reg_op(&ops, 0x20, 0x11),
        "zeh" => reg_reg_op(&ops, 0x20, 0x13),
        "wsbh" => reg_reg_op(&ops, 0x20, 0x14),
        "max" => reg_reg_reg_op(&ops, 0x21, 0x00),
        "min" => reg_reg_reg_op(&ops, 0x21, 0x01),
        "ave" => reg_reg_reg_op(&ops, 0x21, 0x02),
        "ffb" => reg_reg_reg_op(&ops, 0x21, 0x0e),
        "ffmism" => reg_reg_reg_op(&ops, 0x21, 0x0f),
        "mul" => reg_reg_reg_op(&ops, 0x21, 0x24),
        "flmism" => reg_reg_reg_op(&ops, 0x21, 0x4f),
        "mulsr64" => reg_reg_reg_op(&ops, 0x21, 0x68),
        "mulr64" => reg_reg_reg_op(&ops, 0x21, 0x69),
        "abs" => reg_reg_op(&ops, 0x21, 0x03),
        "clips" => reg_reg_imm5_op(&ops, 0x21, 0x04),
        "clo" => reg_reg_op(&ops, 0x21, 0x06),
        "clz" => reg_reg_op(&ops, 0x21, 0x07),
        "ffbi" => reg_reg_imm5_mid(&ops, 0x21, 0x4e),
        "addi" => reg_reg_simm15(&ops, 0x28),
        "subri" => reg_reg_simm15(&ops, 0x29),
        "andi" => reg_reg_uimm15(&ops, 0x2a),
        "xori" => reg_reg_uimm15(&ops, 0x2b),
        "ori" => reg_reg_uimm15(&ops, 0x2c),
        "slti" => reg_reg_simm15(&ops, 0x2e),
        "sltsi" => reg_reg_simm15(&ops, 0x2f),
        "movi" => reg_simm20(&ops, 0x22),
        "sethi" => reg_uimm20(&ops, 0x23),
        "lbi" => load_store(&ops, 0x00, 1),
        "lhi" => load_store(&ops, 0x01, 2),
        "lwi" => load_store(&ops, 0x02, 4),
        "sbi" => load_store(&ops, 0x08, 1),
        "shi" => load_store(&ops, 0x09, 2),
        "swi" => load_store(&ops, 0x0a, 4),
        "lwi.bi" => post_index(&ops, 0x06, 4),
        "swi.bi" => post_index(&ops, 0x0e, 4),
        "beqz" => branch_zero(&ops, 0x02),
        "bnez" => branch_zero(&ops, 0x03),
        "j" => jump(&ops, 0x48),
        "jal" => jump(&ops, 0x49),
        "break" => sys_imm15(&ops, 0x0a),
        "syscall" => sys_imm15(&ops, 0x0b),
        "iret" => fixed(&ops, op6(0x32) | 0x04),
        "isb" => fixed(&ops, op6(0x32) | 0x09),
        "msync" => fixed(&ops, op6(0x32) | 0x0c),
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

const fn op6(value: u32) -> u32 {
    value << 25
}

fn emit32(word: u32) -> Vec<u8> {
    word.to_be_bytes().to_vec()
}

fn parse_reg(text: &str) -> Result<u32> {
    let body = text
        .strip_prefix("$r")
        .or_else(|| text.strip_prefix("$R"))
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

fn simm15_field(imm: i64) -> Result<u32> {
    if (-16_384..=16_383).contains(&imm) {
        Ok(u32::try_from(imm & 0x7fff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm15_field(imm: i64) -> Result<u32> {
    if (0..=32_767).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm5_field(imm: i64) -> Result<u32> {
    if (0..=31).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn simm20_field(imm: i64) -> Result<u32> {
    if (-524_288..=524_287).contains(&imm) {
        Ok(u32::try_from(imm & 0x0f_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn uimm20_field(imm: i64) -> Result<u32> {
    if (0..=1_048_575).contains(&imm) {
        Ok(u32::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn scaled_simm15_field(imm: i64, scale: i64) -> Result<u32> {
    if imm % scale != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    simm15_field(imm / scale)
}

fn halfword_simm16_field(imm: i64) -> Result<u32> {
    if imm % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let scaled = imm / 2;
    if (-32_768..=32_767).contains(&scaled) {
        Ok(u32::try_from(scaled & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn halfword_simm24_field(imm: i64) -> Result<u32> {
    if imm % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let scaled = imm / 2;
    if (-8_388_608..=8_388_607).contains(&scaled) {
        Ok(u32::try_from(scaled & 0x00ff_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_mem(text: &str) -> Result<(u32, i64)> {
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let (base, offset) = split_mem_inner(inner)?;
    Ok((parse_reg(base)?, offset))
}

fn split_mem_inner(inner: &str) -> Result<(&str, i64)> {
    if let Some((base, offset)) = inner.split_once('+') {
        Ok((base.trim(), parse_imm(offset.trim())?))
    } else if let Some((base, offset)) = inner.split_once('-') {
        Ok((base.trim(), -parse_imm(offset.trim())?))
    } else {
        Ok((inner, 0))
    }
}

fn parse_base_mem(text: &str) -> Result<u32> {
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?
        .trim();
    parse_reg(inner)
}

fn reg_reg_reg(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    reg_reg_reg_op(ops, 0x20, subop)
}

fn reg_reg_reg_op(ops: &[&str], opcode: u32, subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let rb = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    Ok(emit32(
        op6(opcode) | (rt << 20) | (ra << 15) | (rb << 10) | subop,
    ))
}

fn reg_reg_op(ops: &[&str], opcode: u32, subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32(op6(opcode) | (rt << 20) | (ra << 15) | subop))
}

fn reg_reg_imm5_op(ops: &[&str], opcode: u32, subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm5_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(
        op6(opcode) | (rt << 20) | (ra << 15) | (imm << 10) | subop,
    ))
}

fn reg_reg_imm5_mid(ops: &[&str], opcode: u32, subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm5_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(
        op6(opcode) | (rt << 20) | (ra << 15) | (imm << 7) | subop,
    ))
}

fn shift_imm5(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm5_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(
        op6(0x20) | (rt << 20) | (ra << 15) | (imm << 10) | subop,
    ))
}

fn reg_reg_simm15(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = simm15_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(op6(opcode) | (rt << 20) | (ra << 15) | imm))
}

fn reg_reg_uimm15(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_reg(operand(ops, 1)?)?;
    let imm = uimm15_field(parse_imm(operand(ops, 2)?)?)?;
    exact(ops, 3)?;
    Ok(emit32(op6(opcode) | (rt << 20) | (ra << 15) | imm))
}

fn reg_simm20(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = simm20_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(op6(opcode) | (rt << 20) | imm))
}

fn reg_uimm20(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = uimm20_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(op6(opcode) | (rt << 20) | imm))
}

fn load_store(ops: &[&str], opcode: u32, scale: i64) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let (ra, offset) = parse_mem(operand(ops, 1)?)?;
    let imm = scaled_simm15_field(offset, scale)?;
    exact(ops, 2)?;
    Ok(emit32(op6(opcode) | (rt << 20) | (ra << 15) | imm))
}

fn post_index(ops: &[&str], opcode: u32, scale: i64) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let ra = parse_base_mem(operand(ops, 1)?)?;
    let imm = scaled_simm15_field(parse_imm(operand(ops, 2)?)?, scale)?;
    exact(ops, 3)?;
    Ok(emit32(op6(opcode) | (rt << 20) | (ra << 15) | imm))
}

fn branch_zero(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let rt = parse_reg(operand(ops, 0)?)?;
    let imm = halfword_simm16_field(parse_imm(operand(ops, 1)?)?)?;
    exact(ops, 2)?;
    Ok(emit32(op6(0x27) | (rt << 20) | (subop << 16) | imm))
}

fn jump(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    let imm = halfword_simm24_field(parse_imm(operand(ops, 0)?)?)?;
    exact(ops, 1)?;
    Ok(emit32((opcode << 24) | imm))
}

fn sys_imm15(ops: &[&str], subop: u32) -> Result<Vec<u8>> {
    let imm = uimm15_field(parse_imm(operand(ops, 0)?)?)?;
    exact(ops, 1)?;
    Ok(emit32(op6(0x32) | (imm << 5) | subop))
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
        let fixture = include_str!("../../../../fixtures/gas/nds32/insn/core.txt");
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
        assert_eq!(count, 67);
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(
            hex(&encode("ADDI", "$R1, $R2, +16383").unwrap()),
            "50113fff"
        );
        assert_eq!(
            hex(&encode("addi", "$r1, $r2, -16384").unwrap()),
            "50114000"
        );
        assert_eq!(
            hex(&encode("andi", "$r3, $r4, 0X7fff").unwrap()),
            "54327fff"
        );
        assert_eq!(hex(&encode("ori", "$r5, $r6, 0").unwrap()), "58530000");
        assert_eq!(hex(&encode("slli", "$r7, $r8, 0").unwrap()), "40740008");
        assert_eq!(hex(&encode("srai", "$r9, $r10, 31").unwrap()), "40957c0a");
        assert_eq!(hex(&encode("movi", "$r1, -524288").unwrap()), "44180000");
        assert_eq!(hex(&encode("movi", "$r1, 524287").unwrap()), "4417ffff");
        assert_eq!(hex(&encode("sethi", "$r1, 0xfffff").unwrap()), "461fffff");
        assert_eq!(hex(&encode("lwi", "$r1, [$r2 - 4]").unwrap()), "04117fff");
        assert_eq!(hex(&encode("lwi", "$r1, [$r2]").unwrap()), "04110000");
        assert_eq!(hex(&encode("beqz", "$r1, -65536").unwrap()), "4e128000");
        assert_eq!(hex(&encode("j", "-4").unwrap()), "48fffffe");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("mov", "$r1, $r2"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "$r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "$r1, $r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "$r1, $r2, $r3, $r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi", "$r1, $r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("srli", "$r1, $r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("seb", "$r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("clips", "$r1, $r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movi", "$r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lwi", "$r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lwi", "$r1, [$r2], 4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("lwi.bi", "$r1, [$r2]"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("beqz", "$r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("j", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("break", ""),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("iret", "0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "r1, $r2, $r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "$rz, $r2, $r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "$r32, $r2, $r3"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "$r1, $r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("addi", "$r1, $r2, 0xzz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("srli", "$r1, $r2, zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lwi", "$r1, 0($r2)"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lwi", "$r1, [$r2 + zz]"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("lwi.bi", "$r1, [$r2 + 4], 4"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addi", "$r1, $r2, 16384"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "$r1, $r2, -16385"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("andi", "$r1, $r2, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ori", "$r1, $r2, 32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("slli", "$r1, $r2, 32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("xori", "$r1, $r2, 18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movi", "$r1, 524288"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movi", "$r1, -524289"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sethi", "$r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sethi", "$r1, 1048576"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lwi", "$r1, [$r2 + 2]"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lbi", "$r1, [$r2 + 16384]"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lwi.bi", "$r1, [$r2], 2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("beqz", "$r1, 3"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("beqz", "$r1, 65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("j", "3"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("j", "16777216"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("break", "-1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("syscall", "32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("clips", "$r1, $r2, 32"),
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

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

/// A classification of a TIC4X GAS adapter failure.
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

/// A TIC4X GAS adapter failure.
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

/// Convenience result alias for fallible TIC4X GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum RegisterClass {
    Any,
    Float,
}

/// Encodes a single TIC4X core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers deterministic 32-bit register-only forms: `nop`, two-register data-processing
/// instructions, and three-register ALU instructions over the TIC4X general register file.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, a register is outside the covered register set, or an immediate-only form is requested.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0x0c80_0000),
        "absf" => reg_reg(&ops, 0x0000_0000, RegisterClass::Float),
        "absi" => reg_reg(&ops, 0x0080_0000, RegisterClass::Any),
        "addc" => two_or_three(&ops, 0x0100_0000, 0x2000_0000, RegisterClass::Any),
        "addf" => two_or_three(&ops, 0x0180_0000, 0x2080_0000, RegisterClass::Float),
        "addi" => alu_any(&ops, 0x0200_0000, 0x2100_0000, 0x0260_0000),
        "and" => alu_any(&ops, 0x0280_0000, 0x2180_0000, 0x02e0_0000),
        "andn" => two_or_three(&ops, 0x0300_0000, 0x2200_0000, RegisterClass::Any),
        "ash" => two_or_three(&ops, 0x0380_0000, 0x2280_0000, RegisterClass::Any),
        "cmpf" => reg_reg(&ops, 0x0400_0000, RegisterClass::Float),
        "cmpi" => reg_or_imm_reg(&ops, 0x0480_0000, 0x04e0_0000, RegisterClass::Any),
        "fix" => reg_reg(&ops, 0x0500_0000, RegisterClass::Float),
        "float" => reg_reg(&ops, 0x0580_0000, RegisterClass::Float),
        "ldi" => load_like(&ops, 0x0800_0000, 0x0860_0000, 0x0820_0000, 0x0840_0000),
        "ldiu" => imm_reg(&ops, 0x5060_0000),
        "ldf" => ldf(&ops),
        "lsh" => alu_any(&ops, 0x0980_0000, 0x2400_0000, 0x09e0_0000),
        "mpyf" => two_or_three(&ops, 0x0a00_0000, 0x2480_0000, RegisterClass::Float),
        "mpyi" => alu_any(&ops, 0x0a80_0000, 0x2500_0000, 0x0ae0_0000),
        "negb" => reg_reg(&ops, 0x0b00_0000, RegisterClass::Any),
        "negf" => reg_reg(&ops, 0x0b80_0000, RegisterClass::Float),
        "negi" => reg_reg(&ops, 0x0c00_0000, RegisterClass::Any),
        "norm" => reg_reg(&ops, 0x0d00_0000, RegisterClass::Float),
        "not" => reg_reg(&ops, 0x0d80_0000, RegisterClass::Any),
        "or" => alu_any(&ops, 0x1000_0000, 0x2580_0000, 0x1060_0000),
        "rnd" => reg_reg(&ops, 0x1100_0000, RegisterClass::Float),
        "stf" => store_like(&ops, 0x1440_0000, RegisterClass::Float),
        "sti" => store_like(&ops, 0x1540_0000, RegisterClass::Any),
        "subb" => two_or_three(&ops, 0x1680_0000, 0x2600_0000, RegisterClass::Any),
        "subc" => reg_reg(&ops, 0x1700_0000, RegisterClass::Any),
        "subf" => two_or_three(&ops, 0x1780_0000, 0x2680_0000, RegisterClass::Float),
        "subi" => alu_any(&ops, 0x1800_0000, 0x2700_0000, 0x1860_0000),
        "tstb" => reg_reg(&ops, 0x1a00_0000, RegisterClass::Any),
        "xor" => alu_any(&ops, 0x1a80_0000, 0x2800_0000, 0x1ae0_0000),
        "lda" => load_address(&ops),
        "ldp" => one_imm(&ops, 0x5070_0000),
        "ldpk" => one_imm(&ops, 0x1f70_0000),
        "push" => stack_reg(&ops, 0x0f20_0000),
        "pop" => stack_reg(&ops, 0x0e20_0000),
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

fn two_or_three(
    ops: &[&str],
    two_opcode: u32,
    three_opcode: u32,
    class: RegisterClass,
) -> Result<Vec<u8>> {
    match ops {
        [_, _] => reg_reg(ops, two_opcode, class),
        [_, _, _] => reg_reg_reg(ops, three_opcode, class),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn alu_any(ops: &[&str], two_opcode: u32, three_opcode: u32, imm_opcode: u32) -> Result<Vec<u8>> {
    match ops {
        [src, _] if starts_immediate(src) => imm_reg(ops, imm_opcode),
        [_, _] => reg_reg(ops, two_opcode, RegisterClass::Any),
        [_, _, _] => reg_reg_reg(ops, three_opcode, RegisterClass::Any),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn reg_or_imm_reg(
    ops: &[&str],
    reg_opcode: u32,
    imm_opcode: u32,
    class: RegisterClass,
) -> Result<Vec<u8>> {
    match ops {
        [src, _] if starts_immediate(src) => imm_reg(ops, imm_opcode),
        [_, _] => reg_reg(ops, reg_opcode, class),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn reg_reg(ops: &[&str], opcode: u32, class: RegisterClass) -> Result<Vec<u8>> {
    match ops {
        [src, dst] => {
            let src = checked_reg(src, class)?;
            let dst = checked_reg(dst, class)?;
            Ok(emit32(opcode | src | (dst << 16)))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn imm_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    match ops {
        [imm, dst] => {
            let imm = imm16_field(parse_imm(imm)?)?;
            let dst = checked_reg(dst, RegisterClass::Any)?;
            Ok(emit32(opcode | (dst << 16) | imm))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn one_imm(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    match ops {
        [imm] => {
            let imm = imm16_field(parse_imm(imm)?)?;
            Ok(emit32(opcode | imm))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn load_like(
    ops: &[&str],
    reg_opcode: u32,
    imm_opcode: u32,
    direct_opcode: u32,
    indirect_opcode: u32,
) -> Result<Vec<u8>> {
    match ops {
        [src, dst] if starts_immediate(src) => imm_reg(ops, imm_opcode),
        [src, dst] if src.trim_start().starts_with('@') => {
            let src = direct_address(src)?;
            let dst = checked_reg(dst, RegisterClass::Any)?;
            Ok(emit32(direct_opcode | (dst << 16) | src))
        }
        [src, dst] if src.trim_start().starts_with('*') => {
            let src = indirect_address(src)?;
            let dst = checked_reg(dst, RegisterClass::Any)?;
            Ok(emit32(indirect_opcode | (dst << 16) | src))
        }
        [_, _] => reg_reg(ops, reg_opcode, RegisterClass::Any),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn ldf(ops: &[&str]) -> Result<Vec<u8>> {
    match ops {
        [src, dst] if starts_immediate(src) => {
            let imm = float_immediate(src)?;
            let dst = checked_reg(dst, RegisterClass::Float)?;
            Ok(emit32(0x0760_0000 | (dst << 16) | imm))
        }
        [src, dst] if src.trim_start().starts_with('*') => {
            let src = indirect_address(src)?;
            let dst = checked_reg(dst, RegisterClass::Float)?;
            Ok(emit32(0x0740_0000 | (dst << 16) | src))
        }
        [_, _] => reg_reg(ops, 0x0700_0000, RegisterClass::Float),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn store_like(ops: &[&str], indirect_opcode: u32, class: RegisterClass) -> Result<Vec<u8>> {
    match ops {
        [src, dst] if dst.trim_start().starts_with('@') => {
            let src = checked_reg(src, class)?;
            let dst = direct_address(dst)?;
            Ok(emit32((indirect_opcode - 0x0020_0000) | (src << 16) | dst))
        }
        [src, dst] if dst.trim_start().starts_with('*') => {
            let src = checked_reg(src, class)?;
            let dst = indirect_address(dst)?;
            Ok(emit32(indirect_opcode | (src << 16) | dst))
        }
        [_, _] => Err(Error::new(ErrorKind::UnsupportedForm)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn load_address(ops: &[&str]) -> Result<Vec<u8>> {
    match ops {
        [src, dst] if src.trim_start().starts_with('@') => {
            let src = direct_address(src)?;
            let dst = parse_ar_reg(dst)?;
            Ok(emit32(0x1ea0_0000 | (dst << 16) | src))
        }
        [src, dst] if src.trim_start().starts_with('*') => {
            let src = indirect_address(src)?;
            let dst = parse_ar_reg(dst)?;
            Ok(emit32(0x1ec0_0000 | (dst << 16) | src))
        }
        [_, _] => Err(Error::new(ErrorKind::UnsupportedForm)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn stack_reg(ops: &[&str], opcode: u32) -> Result<Vec<u8>> {
    match ops {
        [reg] => {
            let reg = checked_reg(reg, RegisterClass::Any)?;
            Ok(emit32(opcode | (reg << 16)))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn reg_reg_reg(ops: &[&str], opcode: u32, class: RegisterClass) -> Result<Vec<u8>> {
    match ops {
        [src1, src2, dst] => {
            let src1 = checked_reg(src1, class)?;
            let src2 = checked_reg(src2, class)?;
            let dst = checked_reg(dst, class)?;
            Ok(emit32(opcode | src1 | (src2 << 8) | (dst << 16)))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn checked_reg(text: &str, class: RegisterClass) -> Result<u32> {
    if starts_immediate(text) {
        reject_immediate(text)
    } else {
        let code = parse_reg(text)?;
        check_register_class(code, class)
    }
}

fn check_register_class(code: u32, class: RegisterClass) -> Result<u32> {
    match class {
        RegisterClass::Any => Ok(code),
        RegisterClass::Float => {
            if (code <= 7) || (0x1c..=0x1f).contains(&code) {
                Ok(code)
            } else {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        }
    }
}

fn parse_reg(text: &str) -> Result<u32> {
    let lower = text.to_ascii_lowercase();
    let text = lower.as_str();
    if let Some(code) = named_reg_code(text) {
        Ok(code)
    } else if let Some(body) = text.strip_prefix("ar") {
        parse_numbered_reg(body, 7, 8)
    } else if let Some(body) = text.strip_prefix('r') {
        parse_r_reg(body)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_r_reg(body: &str) -> Result<u32> {
    let number = parse_reg_number(body)?;
    match number {
        0..=7 => Ok(number),
        8..=11 => Ok(number + 0x14),
        _ => Err(Error::new(ErrorKind::UnknownRegister)),
    }
}

fn parse_numbered_reg(body: &str, maximum: u32, base: u32) -> Result<u32> {
    let number = parse_reg_number(body)?;
    if number <= maximum {
        Ok(base + number)
    } else {
        Err(Error::new(ErrorKind::UnknownRegister))
    }
}

fn parse_ar_reg(text: &str) -> Result<u32> {
    let lower = text.to_ascii_lowercase();
    let body = lower
        .strip_prefix("ar")
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_numbered_reg(body, 7, 8)
}

fn parse_reg_number(body: &str) -> Result<u32> {
    body.parse::<u32>()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn named_reg_code(text: &str) -> Option<u32> {
    match text {
        "dp" => Some(0x10),
        "ir0" => Some(0x11),
        "ir1" => Some(0x12),
        "bk" => Some(0x13),
        "sp" => Some(0x14),
        "st" => Some(0x15),
        "die" => Some(0x16),
        "iie" => Some(0x17),
        "iif" => Some(0x18),
        "rs" => Some(0x19),
        "re" => Some(0x1a),
        "rc" => Some(0x1b),
        _ => None,
    }
}

fn starts_immediate(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'+' | b'-' | b'0'..=b'9'))
}

fn reject_immediate(text: &str) -> Result<u32> {
    let _ = parse_imm(text)?;
    Err(Error::new(ErrorKind::UnsupportedForm))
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

fn imm16_field(imm: i64) -> Result<u32> {
    if (-32_768..=65_535).contains(&imm) {
        Ok(u32::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn direct_address(text: &str) -> Result<u32> {
    let body = text
        .trim_start()
        .strip_prefix('@')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    imm16_field(parse_imm(body)?)
}

fn indirect_address(text: &str) -> Result<u32> {
    let body = text
        .trim_start()
        .strip_prefix('*')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let lower = body.to_ascii_lowercase();
    let body = lower.as_str();
    if let Some(rest) = body.strip_prefix("++") {
        indirect_prepost(rest, 0x1000, Some((0x5000, 0x9000)))
    } else if let Some(rest) = body.strip_prefix("--") {
        indirect_prepost(rest, 0x1800, None)
    } else if let Some(rest) = body.strip_prefix('+') {
        indirect_prepost(rest, 0x0000, None)
    } else if let Some(rest) = body.strip_prefix('-') {
        indirect_prepost(rest, 0x0800, None)
    } else {
        indirect_ar_tail(body)
    }
}

fn indirect_ar_tail(text: &str) -> Result<u32> {
    let (ar, tail) = split_ar_tail(text)?;
    if tail.is_empty() {
        Ok(0xc000 | (ar << 8))
    } else if let Some(rest) = tail.strip_prefix("++") {
        indirect_tail(ar, rest, 0x2000, Some((0x6000, 0xa000)))
    } else if let Some(rest) = tail.strip_prefix("--") {
        indirect_tail(ar, rest, 0x2800, None)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn indirect_prepost(text: &str, numeric_mode: u32, ir_modes: Option<(u32, u32)>) -> Result<u32> {
    let (ar, tail) = split_ar_tail(text)?;
    indirect_tail(ar, tail, numeric_mode, ir_modes)
}

fn indirect_tail(
    ar: u32,
    tail: &str,
    numeric_mode: u32,
    ir_modes: Option<(u32, u32)>,
) -> Result<u32> {
    let modifier = parse_modifier(tail)?;
    match modifier {
        Modifier::Displacement(value) => Ok(numeric_mode | (ar << 8) | value),
        Modifier::Ir0 => ir_modes
            .map(|(ir0, _)| ir0 | (ar << 8))
            .ok_or(Error::new(ErrorKind::UnsupportedForm)),
        Modifier::Ir1 => ir_modes
            .map(|(_, ir1)| ir1 | (ar << 8))
            .ok_or(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn split_ar_tail(text: &str) -> Result<(u32, &str)> {
    let body = text
        .strip_prefix("ar")
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let split = body
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(body.len());
    let number = body
        .get(..split)
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let tail = body
        .get(split..)
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let ar = parse_reg_number(number)?;
    if ar <= 7 {
        Ok((ar, tail))
    } else {
        Err(Error::new(ErrorKind::UnknownRegister))
    }
}

#[derive(Clone, Copy)]
enum Modifier {
    Displacement(u32),
    Ir0,
    Ir1,
}

fn parse_modifier(text: &str) -> Result<Modifier> {
    if text.is_empty() {
        return Ok(Modifier::Displacement(1));
    }
    let inner = text
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    match inner.trim().to_ascii_lowercase().as_str() {
        "ir0" => Ok(Modifier::Ir0),
        "ir1" => Ok(Modifier::Ir1),
        value => {
            let displacement = imm8_field(parse_imm(value)?)?;
            Ok(Modifier::Displacement(displacement))
        }
    }
}

fn imm8_field(imm: i64) -> Result<u32> {
    if (-128..=255).contains(&imm) {
        Ok(u32::try_from(imm & 0xff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn float_immediate(text: &str) -> Result<u32> {
    match text.trim() {
        "0.0" | "0" => Ok(0x8000),
        "1.0" | "1" => Ok(0x0000),
        "2.0" | "2" => Ok(0x1000),
        "-1.0" | "-1" => Ok(0xf800),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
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
        let fixture = include_str!("../../../../fixtures/gas/tic4x/insn/core.txt");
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
        assert_eq!(count, 64);
    }

    #[test]
    fn encodes_register_edge_cases() {
        assert_eq!(hex(&encode("LDI", "R8, R9").unwrap()), "1c001d08");
        assert_eq!(hex(&encode("addi", "ar0, dp, rc").unwrap()), "08101b21");
        assert_eq!(hex(&encode("addi", "die, iie, iif").unwrap()), "16171821");
        assert_eq!(hex(&encode("ldi", "ir0, bk").unwrap()), "11001308");
        assert_eq!(hex(&encode("addf", "r8, r9, r10").unwrap()), "1c1d9e20");
    }

    #[test]
    fn encodes_memory_and_immediate_edge_cases() {
        assert_eq!(hex(&encode("ldi", "65535, r4").unwrap()), "ffff6408");
        assert_eq!(hex(&encode("ldf", "0.0, r0").unwrap()), "00806007");
        assert_eq!(hex(&encode("ldf", "-1.0, r2").unwrap()), "00f86207");
        assert_eq!(hex(&encode("ldf", "2.0, r3").unwrap()), "00106307");
        assert_eq!(hex(&encode("ldf", "r1, r2").unwrap()), "01000207");
        assert_eq!(hex(&encode("ldi", "*+ar0(5), r1").unwrap()), "05004108");
        assert_eq!(hex(&encode("ldi", "*-ar0(5), r1").unwrap()), "05084108");
        assert_eq!(hex(&encode("ldi", "*ar0--(5), r1").unwrap()), "05284108");
        assert_eq!(hex(&encode("ldi", "*++ar0(ir1), r1").unwrap()), "00904108");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("rol", "r1, r2"),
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
            encode("ldi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("absf", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addi", "r1, r2, r3, r4"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ldp", "1, 2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("push", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("addc", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("cmpi", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("ldiu", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("ldf", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("lda", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("sti", "r1"),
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
            encode("ldi", "arx, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "+, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "@x, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*x, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldi", "*ar0+, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_unknown_registers_and_unsupported_forms() {
        assert_eq!(
            encode("and", "r12, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("and", "ar8, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("addf", "ar0, r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ldf", "3.0, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("addf", "1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("sti", "r1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("lda", "r1, ar1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ldi", "*+ar0(ir0), r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("lda", "@16, ar8"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ldi", "*ar8, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("addi", "18446744073709551615, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("addi", "0xffffffffffffffff, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ldi", "@65536, r2"),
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
        let error = Error::new(ErrorKind::Backend);
        assert_eq!(error.kind(), ErrorKind::Backend);
        assert_eq!(error.to_string(), "backend encoding failed");
        assert_eq!(
            core::error::Error::source(&error).map(ToString::to_string),
            Some(String::from("backend encoding failed"))
        );
    }

    #[test]
    fn result_alias_is_usable() {
        let result: Result<()> = Ok(());
        assert!(result.is_ok());
    }

    #[test]
    fn internal_three_register_count_guard_is_covered() {
        assert_eq!(
            super::reg_reg_reg(&["r1", "r2"], 0, super::RegisterClass::Any),
            Err(Error::new(ErrorKind::OperandCount))
        );
        for (name, code) in [
            ("ir1", 0x12),
            ("sp", 0x14),
            ("st", 0x15),
            ("rs", 0x19),
            ("re", 0x1a),
        ] {
            assert_eq!(super::named_reg_code(name), Some(code));
        }
    }
}

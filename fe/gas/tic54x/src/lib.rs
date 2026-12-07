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

/// A classification of a TIC54X GAS adapter failure.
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

/// A TIC54X GAS adapter failure.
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

/// Convenience result alias for fallible TIC54X GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Acc {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpecialReg {
    Asm,
    Arp,
    Dp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ar {
    Ar0,
    Ar1,
    Ar2,
    Ar3,
    Ar4,
    Ar5,
    Ar6,
    Ar7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusBit {
    Cmpt,
    Frct,
    C16,
    Sxm,
    Ovm,
    Intm,
}

/// Encodes a single TIC54X core instruction into the little-endian 16-bit words GNU `as` emits.
///
/// Covers short, deterministic, symbol-free core forms: fixed no-operand returns/control forms,
/// accumulator unary and accumulator shift/ALU forms, `ld` accumulator/immediate forms, and small
/// immediate `rpt`/`frame`/`intr`/`trap`/`idle` forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong count,
/// an immediate is out of range, or the operand combination is outside the covered core.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, 0xf495),
        "ret" => fixed(&ops, 0xfc00),
        "retd" => fixed(&ops, 0xfe00),
        "reset" => fixed(&ops, 0xf7e0),
        "rete" => fixed(&ops, 0xf4eb),
        "reted" => fixed(&ops, 0xf6eb),
        "retf" => fixed(&ops, 0xf49b),
        "retfd" => fixed(&ops, 0xf69b),
        "estop" => fixed(&ops, 0xf4f0),
        "sat" => acc_src1(&ops, 0xf483),
        "exp" => acc_src1(&ops, 0xf48e),
        "rol" => acc_src1(&ops, 0xf491),
        "ror" => acc_src1(&ops, 0xf490),
        "sftc" => acc_src1(&ops, 0xf494),
        "max" => acc_dst(&ops, 0xf486),
        "min" => acc_dst(&ops, 0xf487),
        "mpya" => acc_dst(&ops, 0xf48c),
        "abs" => acc_optional_dst(&ops, 0xf485),
        "neg" => acc_optional_dst(&ops, 0xf484),
        "cmpl" => acc_optional_dst(&ops, 0xf493),
        "norm" => acc_optional_dst(&ops, 0xf48f),
        "add" => encode_alu(&ops, 0xf400, 0x0080, 0xf000),
        "sub" => encode_alu(&ops, 0xf420, 0x0880, 0xf010),
        "and" => encode_alu(&ops, 0xf080, 0x1880, 0xf030),
        "or" => encode_alu(&ops, 0xf0a0, 0x1a80, 0xf040),
        "xor" => encode_alu(&ops, 0xf0c0, 0x1c80, 0xf050),
        "ld" => encode_ld(&ops),
        "ldu" => indirect_acc(&ops, 0x1280),
        "stl" => acc_indirect(&ops, 0x8080),
        "sth" => acc_indirect(&ops, 0x8280),
        "ldm" => ldm(&ops),
        "stm" => stm(&ops),
        "pshm" => ar_word(&ops, 0x4a10),
        "popm" => ar_word(&ops, 0x8a10),
        "mar" => mar(&ops),
        "cmpr" => cmpr(&ops),
        "ssbx" => status_bit(&ops, 0xf700),
        "rsbx" => status_bit(&ops, 0xf600),
        "rpt" => encode_rpt(&ops),
        "frame" => signed_immediate_word(&ops, 0xee00, signed8_field),
        "intr" => unsigned_immediate_word(&ops, 0xf7c0, unsigned5_field),
        "trap" => unsigned_immediate_word(&ops, 0xf4c0, unsigned5_field),
        "idle" => encode_idle(&ops),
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

fn emit32_words(first: u16, second: u16) -> Vec<u8> {
    let mut bytes = emit16(first);
    bytes.extend_from_slice(&second.to_le_bytes());
    bytes
}

fn parse_acc(text: &str) -> Result<Acc> {
    if text.eq_ignore_ascii_case("a") {
        Ok(Acc::A)
    } else if text.eq_ignore_ascii_case("b") {
        Ok(Acc::B)
    } else if text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        Err(Error::new(ErrorKind::UnknownRegister))
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_special(text: &str) -> Result<SpecialReg> {
    if text.eq_ignore_ascii_case("asm") {
        Ok(SpecialReg::Asm)
    } else if text.eq_ignore_ascii_case("arp") {
        Ok(SpecialReg::Arp)
    } else if text.eq_ignore_ascii_case("dp") {
        Ok(SpecialReg::Dp)
    } else {
        Err(Error::new(ErrorKind::UnknownRegister))
    }
}

fn parse_ar(text: &str) -> Result<Ar> {
    let body = text
        .strip_prefix("ar")
        .or_else(|| text.strip_prefix("AR"))
        .ok_or_else(|| register_error(text))?;
    match body {
        "0" => Ok(Ar::Ar0),
        "1" => Ok(Ar::Ar1),
        "2" => Ok(Ar::Ar2),
        "3" => Ok(Ar::Ar3),
        "4" => Ok(Ar::Ar4),
        "5" => Ok(Ar::Ar5),
        "6" => Ok(Ar::Ar6),
        "7" => Ok(Ar::Ar7),
        _ => Err(Error::new(ErrorKind::UnknownRegister)),
    }
}

fn register_error(text: &str) -> Error {
    if text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        Error::new(ErrorKind::UnknownRegister)
    } else {
        Error::new(ErrorKind::InvalidOperand)
    }
}

fn parse_indirect_ar(text: &str) -> Result<Ar> {
    let body = text
        .strip_prefix('*')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_ar(body)
}

fn parse_mar_ar(text: &str) -> Result<(Ar, bool)> {
    let body = text
        .strip_prefix('*')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    if let Some(reg) = body.strip_suffix('+') {
        Ok((parse_ar(reg)?, true))
    } else if let Some(reg) = body.strip_suffix('-') {
        Ok((parse_ar(reg)?, false))
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_status_bit(text: &str) -> Result<StatusBit> {
    if text.eq_ignore_ascii_case("cmpt") {
        Ok(StatusBit::Cmpt)
    } else if text.eq_ignore_ascii_case("frct") {
        Ok(StatusBit::Frct)
    } else if text.eq_ignore_ascii_case("c16") {
        Ok(StatusBit::C16)
    } else if text.eq_ignore_ascii_case("sxm") {
        Ok(StatusBit::Sxm)
    } else if text.eq_ignore_ascii_case("ovm") {
        Ok(StatusBit::Ovm)
    } else if text.eq_ignore_ascii_case("intm") {
        Ok(StatusBit::Intm)
    } else {
        Err(register_error(text))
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

fn parse_hash_imm(text: &str) -> Result<i64> {
    let body = text
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_imm(body)
}

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn signed5_field(imm: i64) -> Result<u16> {
    if (-16..=15).contains(&imm) {
        Ok(u16::try_from(imm & 0x1f).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn signed8_field(imm: i64) -> Result<u16> {
    if (-128..=127).contains(&imm) {
        Ok(u16::try_from(imm & 0xff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned3_field(imm: i64) -> Result<u16> {
    if (0..=7).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned4_field(imm: i64) -> Result<u16> {
    if (0..=15).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned5_field(imm: i64) -> Result<u16> {
    if (0..=31).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned8_field(imm: i64) -> u16 {
    u16::try_from(imm).unwrap_or(0)
}

fn unsigned9_field(imm: i64) -> Result<u16> {
    if (0..=511).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned16_field(imm: i64) -> Result<u16> {
    if (0..=65_535).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn lk_field(imm: i64) -> Result<u16> {
    if (-32_768..=65_535).contains(&imm) {
        Ok(u16::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

impl Acc {
    const fn src(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0200,
        }
    }

    const fn dst(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0100,
        }
    }

    const fn imm_alu_dst(self) -> u16 {
        match self {
            Self::A => 0,
            Self::B => 0x0300,
        }
    }
}

impl Ar {
    const fn field(self) -> u16 {
        match self {
            Self::Ar0 => 0,
            Self::Ar1 => 1,
            Self::Ar2 => 2,
            Self::Ar3 => 3,
            Self::Ar4 => 4,
            Self::Ar5 => 5,
            Self::Ar6 => 6,
            Self::Ar7 => 7,
        }
    }
}

impl StatusBit {
    const fn field(self) -> u16 {
        match self {
            Self::Cmpt => 0xb5,
            Self::Frct => 0xb6,
            Self::C16 => 0xb7,
            Self::Sxm => 0xb8,
            Self::Ovm => 0xb9,
            Self::Intm => 0xbb,
        }
    }
}

fn acc_src1(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let src = parse_acc(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | src.dst()))
}

fn acc_dst(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let dst = parse_acc(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | dst.dst()))
}

fn acc_optional_dst(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let src = parse_acc(operand(ops, 0)?)?;
    let dst = match ops.len() {
        1 => src,
        2 => parse_acc(operand(ops, 1)?)?,
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok(emit16(base | src.src() | dst.dst()))
}

fn acc_shift(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let src = parse_acc(operand(ops, 0)?)?;
    match ops.len() {
        1 => Ok(emit16(base | src.src() | src.dst())),
        2 => acc_shift_two(ops, base, src),
        3 => {
            let shift = signed5_field(parse_imm(operand(ops, 1)?)?)?;
            let dst = parse_acc(operand(ops, 2)?)?;
            Ok(emit16(base | src.src() | dst.dst() | shift))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn acc_shift_two(ops: &[&str], base: u16, src: Acc) -> Result<Vec<u8>> {
    let second = operand(ops, 1)?;
    match parse_acc(second) {
        Ok(dst) => Ok(emit16(base | src.src() | dst.dst())),
        Err(Error {
            kind: ErrorKind::UnknownRegister,
        }) => Err(Error::new(ErrorKind::UnknownRegister)),
        Err(_) => {
            let shift = signed5_field(parse_imm(second)?)?;
            Ok(emit16(base | src.src() | src.dst() | shift))
        }
    }
}

fn encode_alu(ops: &[&str], acc_base: u16, indirect_base: u16, imm_base: u16) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    if first.starts_with('*') {
        indirect_acc(ops, indirect_base)
    } else if first.starts_with('#') {
        immediate_acc(ops, imm_base)
    } else {
        acc_shift(ops, acc_base)
    }
}

fn immediate_acc(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    let dst = parse_acc(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32_words(base | dst.imm_alu_dst(), lk_field(imm)?))
}

fn indirect_acc(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let src = parse_indirect_ar(operand(ops, 0)?)?;
    let dst = parse_acc(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | src.field() | dst.dst()))
}

fn acc_indirect(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let src = parse_acc(operand(ops, 0)?)?;
    let dst = parse_indirect_ar(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(base | src.dst() | dst.field()))
}

fn encode_ld(ops: &[&str]) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    if first.starts_with('#') {
        encode_ld_immediate(ops)
    } else if first.starts_with('*') {
        indirect_acc(ops, 0x1080)
    } else {
        acc_shift(ops, 0xf440)
    }
}

fn encode_ld_immediate(ops: &[&str]) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    let second = operand(ops, 1)?;
    match ops.len() {
        2 => match parse_acc(second) {
            Ok(acc) => ld_immediate_acc(imm, acc),
            Err(_) => match parse_special(second)? {
                SpecialReg::Asm => Ok(emit16(0xed00 | signed5_field(imm)?)),
                SpecialReg::Arp => Ok(emit16(0xf4a0 | unsigned3_field(imm)?)),
                SpecialReg::Dp => Ok(emit16(0xea00 | unsigned9_field(imm)?)),
            },
        },
        3 => {
            let shift = unsigned4_field(parse_imm(second)?)?;
            let dst = parse_acc(operand(ops, 2)?)?;
            if shift == 0 {
                ld_immediate_acc(imm, dst)
            } else {
                Ok(emit32_words(0xf020 | dst.dst() | shift, lk_field(imm)?))
            }
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn ldm(ops: &[&str]) -> Result<Vec<u8>> {
    let src = parse_ar(operand(ops, 0)?)?;
    let dst = parse_acc(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(0x4810 | src.field() | dst.dst()))
}

fn stm(ops: &[&str]) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    let dst = parse_ar(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit32_words(0x7710 | dst.field(), lk_field(imm)?))
}

fn ar_word(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let reg = parse_ar(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | reg.field()))
}

fn mar(ops: &[&str]) -> Result<Vec<u8>> {
    let (reg, increment) = parse_mar_ar(operand(ops, 0)?)?;
    exact(ops, 1)?;
    let base = if increment { 0x6d90 } else { 0x6d88 };
    Ok(emit16(base | reg.field()))
}

fn cmpr(ops: &[&str]) -> Result<Vec<u8>> {
    let mode = unsigned3_field(parse_imm(operand(ops, 0)?)?)?;
    if mode > 3 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let reg = parse_ar(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16(0xf4a8 | (mode << 8) | reg.field()))
}

fn status_bit(ops: &[&str], base: u16) -> Result<Vec<u8>> {
    let bit = parse_status_bit(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | bit.field()))
}

fn ld_immediate_acc(imm: i64, acc: Acc) -> Result<Vec<u8>> {
    if (0..=255).contains(&imm) {
        Ok(emit16(0xe800 | acc.dst() | unsigned8_field(imm)))
    } else {
        Ok(emit32_words(0xf020 | acc.dst(), lk_field(imm)?))
    }
}

fn encode_rpt(ops: &[&str]) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    if (0..=255).contains(&imm) {
        Ok(emit16(0xec00 | unsigned8_field(imm)))
    } else {
        Ok(emit32_words(0xf070, unsigned16_field(imm)?))
    }
}

fn signed_immediate_word(
    ops: &[&str],
    base: u16,
    field: fn(i64) -> Result<u16>,
) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | field(imm)?))
}

fn unsigned_immediate_word(
    ops: &[&str],
    base: u16,
    field: fn(i64) -> Result<u16>,
) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(emit16(base | field(imm)?))
}

fn encode_idle(ops: &[&str]) -> Result<Vec<u8>> {
    let imm = parse_hash_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    match imm {
        1 => Ok(emit16(0xf4e1)),
        2 => Ok(emit16(0xf6e1)),
        3 => Ok(emit16(0xf5e1)),
        _ => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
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
        let fixture = include_str!("../../../../fixtures/gas/tic54x/insn/core.txt");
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
        assert_eq!(count, 90);
    }

    #[test]
    fn encodes_edge_cases() {
        assert_eq!(hex(&encode("ADD", "B,+15,A").unwrap()), "0ff6");
        assert_eq!(hex(&encode("ld", "#0x10,a").unwrap()), "10e8");
        assert_eq!(hex(&encode("ld", "#1,0,a").unwrap()), "01e8");
        assert_eq!(hex(&encode("ld", "#65535,b").unwrap()), "20f1ffff");
        assert_eq!(hex(&encode("rpt", "#65535").unwrap()), "70f0ffff");
        assert_eq!(hex(&encode("idle", "#1").unwrap()), "e1f4");
        assert_eq!(hex(&encode("idle", "#2").unwrap()), "e1f6");
        assert_eq!(hex(&encode("mar", "*ar4+").unwrap()), "946d");
        assert_eq!(hex(&encode("mar", "*ar5-").unwrap()), "8d6d");
        assert_eq!(hex(&encode("pshm", "ar6").unwrap()), "164a");
        assert_eq!(hex(&encode("popm", "ar7").unwrap()), "178a");
    }

    #[test]
    fn rejects_unknown_mnemonics_and_registers() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "a"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
        assert_eq!(
            encode("add", "c"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ld", "#1,foo"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ldm", "ar8,a"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ldm", "foo,a"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("ssbx", "nope"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(encode("nop", "a"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("sat", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("max", "a,b"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("abs", "a,b,a"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "a,1,b,a"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("ld", "#1"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("ld", "#1,0,a,b"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("rpt", "#1,#2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("add", "1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "a,zz"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("add", "a,#1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld", "1,a"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("frame", "127"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ldm", "*ar0,a"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mar", "*ar0"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ssbx", "1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("trap", "#zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("add", "a,16"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("frame", "#128"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("intr", "#32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "#8,ARP"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "#16,ASM"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "#1,16,a"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "#512,DP"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "#65536,a"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("rpt", "#-1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("idle", "#0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("cmpr", "4,ar0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("rpt", "#18446744073709551615"),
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

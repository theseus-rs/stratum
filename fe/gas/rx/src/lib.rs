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

/// A classification of an RX GAS adapter failure.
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

/// An RX GAS adapter failure.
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

/// Convenience result alias for fallible RX GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single RX core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded short, deterministic core: fixed system instructions, register/immediate
/// ALU/data movement, register indirect/displacement loads and stores, register-register
/// extensions, and compact shift/rotate forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, an immediate is outside the covered compact range, or an operand combination is outside
/// this seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, &[0x03]),
        "brk" => fixed(&ops, &[0x00]),
        "rts" => fixed(&ops, &[0x02]),
        "rtfi" => fixed(&ops, &[0x7f, 0x94]),
        "wait" => fixed(&ops, &[0x7f, 0x96]),
        "int" => int(&ops),
        "pushm" => reg_range(&ops, 0x6e),
        "popm" => reg_range(&ops, 0x6f),
        "mov" | "mov.l" => mov(&ops, Size::Long),
        "mov.b" => mov(&ops, Size::Byte),
        "mov.w" => mov(&ops, Size::Word),
        "add" => alu_reg_or_imm(&ops, 0x4b, 0x62, ImmAlu::Add),
        "sub" => reg_reg_only(&ops, 0x43),
        "cmp" => alu_reg_or_imm(&ops, 0x47, 0x61, ImmAlu::Cmp),
        "mul" => reg_reg_only(&ops, 0x4f),
        "and" => alu_reg_or_imm(&ops, 0x53, 0x64, ImmAlu::And),
        "or" => alu_reg_or_imm(&ops, 0x57, 0x65, ImmAlu::Or),
        "xor" => ext_reg_or_imm(&ops, 0xfc, 0x37, 0xd0),
        "tst" => ext_reg_or_imm(&ops, 0xfc, 0x33, 0xc0),
        "not" => reg_reg_ext(&ops, 0xfc, 0x3b),
        "neg" => reg_reg_ext(&ops, 0xfc, 0x07),
        "adc" => reg_reg_ext(&ops, 0xfc, 0x0b),
        "sbb" => reg_reg_ext(&ops, 0xfc, 0x03),
        "abs" => reg_reg_ext(&ops, 0xfc, 0x0f),
        "max" => reg_reg_ext(&ops, 0xfc, 0x13),
        "min" => reg_reg_ext(&ops, 0xfc, 0x17),
        "emul" => reg_reg_ext(&ops, 0xfc, 0x1b),
        "emulu" => reg_reg_ext(&ops, 0xfc, 0x1f),
        "div" => reg_reg_ext(&ops, 0xfc, 0x23),
        "divu" => reg_reg_ext(&ops, 0xfc, 0x27),
        "revw" => reg_reg_ext(&ops, 0xfd, 0x65),
        "revl" => reg_reg_ext(&ops, 0xfd, 0x67),
        "rotr" => rotate_reg_or_imm5(&ops, 0xfd, 0x64, 0x6c),
        "rotl" => rotate_reg_or_imm5(&ops, 0xfd, 0x66, 0x6e),
        "shll" => shift_reg_or_imm5(&ops, 0xfd, 0x62, 0x6c),
        "shlr" => shift_reg_or_imm5(&ops, 0xfd, 0x60, 0x68),
        "shar" => shift_reg_or_imm5(&ops, 0xfd, 0x61, 0x6a),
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

fn is_immediate(text: &str) -> bool {
    text.trim_start().starts_with('#')
}

fn parse_reg(text: &str) -> Result<u8> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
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

fn parse_imm(text: &str) -> Result<i64> {
    let body = text
        .trim()
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?
        .trim();
    parse_signed_number(body)
}

fn parse_signed_number(text: &str) -> Result<i64> {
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

fn imm4_field(imm: i64) -> Result<u8> {
    if (0..=15).contains(&imm) {
        Ok(u8::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm5_field(imm: i64) -> Result<u8> {
    if (0..=31).contains(&imm) {
        Ok(u8::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn u4_field(imm: i64) -> Result<u8> {
    if (0..=15).contains(&imm) {
        Ok(u8::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn u8_field(imm: i64) -> Result<u8> {
    if (0..=255).contains(&imm) {
        Ok(u8::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn i8_bits(imm: i64) -> Result<u8> {
    match i8::try_from(imm) {
        Ok(value) => {
            let [byte] = value.to_le_bytes();
            Ok(byte)
        }
        Err(_) => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
    }
}

fn u16_field(imm: i64) -> Result<u16> {
    if (0..=65_535).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn i16_bits(imm: i64) -> Result<u16> {
    match i16::try_from(imm) {
        Ok(value) => Ok(u16::from_le_bytes(value.to_le_bytes())),
        Err(_) => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
    }
}

fn i32_or_u32_bits(imm: i64) -> Result<u32> {
    if imm.is_negative() {
        match i32::try_from(imm) {
            Ok(value) => Ok(u32::from_le_bytes(value.to_le_bytes())),
            Err(_) => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
        }
    } else {
        match u32::try_from(imm) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
        }
    }
}

fn reg_pair(source: u8, dest: u8) -> u8 {
    (source << 4) | dest
}

#[derive(Clone, Copy)]
enum Size {
    Byte,
    Word,
    Long,
}

impl Size {
    const fn scale(self) -> i64 {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Long => 4,
        }
    }

    const fn reg_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcf,
            Self::Word => 0xdf,
            Self::Long => 0xef,
        }
    }

    const fn load_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcc,
            Self::Word => 0xdc,
            Self::Long => 0xec,
        }
    }

    const fn store_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xc3,
            Self::Word => 0xd3,
            Self::Long => 0xe3,
        }
    }

    const fn postinc_opcode(self) -> u8 {
        match self {
            Self::Byte => 0x28,
            Self::Word => 0x29,
            Self::Long => 0x2a,
        }
    }

    const fn predec_opcode(self) -> u8 {
        match self {
            Self::Byte => 0x24,
            Self::Word => 0x25,
            Self::Long => 0x26,
        }
    }

    const fn compact_load_base(self) -> u8 {
        match self {
            Self::Byte => 0x88,
            Self::Word => 0x98,
            Self::Long => 0xa8,
        }
    }

    const fn compact_store_base(self) -> u8 {
        match self {
            Self::Byte => 0x80,
            Self::Word => 0x90,
            Self::Long => 0xa0,
        }
    }

    const fn disp_load_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcd,
            Self::Word => 0xdd,
            Self::Long => 0xed,
        }
    }

    const fn disp_store_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xc7,
            Self::Word => 0xd7,
            Self::Long => 0xe7,
        }
    }
}

#[derive(Clone, Copy)]
enum Mem {
    Indirect(u8),
    PostInc(u8),
    PreDec(u8),
    Displacement { displacement: i64, base: u8 },
}

#[derive(Clone, Copy)]
enum ImmAlu {
    Add,
    Cmp,
    And,
    Or,
}

fn emit16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn emit32(value: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn int(ops: &[&str]) -> Result<Vec<u8>> {
    let imm = u4_field(parse_imm(operand(ops, 0)?)?)?;
    exact(ops, 1)?;
    Ok([0x75, 0x60, imm].to_vec())
}

fn reg_range(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let text = operand(ops, 0)?;
    exact(ops, 1)?;
    let (start_text, end_text) = text
        .split_once('-')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let start = parse_reg(start_text.trim())?;
    let end = parse_reg(end_text.trim())?;
    if start == 0 || start > end {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok([opcode, reg_pair(start, end)].to_vec())
}

fn mov(ops: &[&str], size: Size) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let second = operand(ops, 1)?;
    exact(ops, 2)?;
    if is_immediate(first) {
        if matches!(size, Size::Long) {
            return mov_imm(first, second);
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if let Ok(mem) = parse_mem(first) {
        let dest = parse_reg(second)?;
        return mov_load(size, mem, dest);
    }
    if let Ok(mem) = parse_mem(second) {
        let source = parse_reg(first)?;
        return mov_store(size, source, mem);
    }
    let source = parse_reg(first)?;
    let dest = parse_reg(second)?;
    Ok([size.reg_opcode(), reg_pair(source, dest)].to_vec())
}

fn mov_imm(first: &str, second: &str) -> Result<Vec<u8>> {
    let imm = parse_imm(first)?;
    let dest = parse_reg(second)?;
    if (0..=15).contains(&imm) {
        return Ok([0x66, reg_pair(u4_field(imm)?, dest)].to_vec());
    }
    if (0..=255).contains(&imm) {
        return Ok([0x75, 0x40 | dest, u8_field(imm)?].to_vec());
    }
    if (-128..=-1).contains(&imm) {
        return Ok([0xfb, (dest << 4) | 0x06, i8_bits(imm)?].to_vec());
    }
    if (0..=65_535).contains(&imm) {
        let mut bytes = [0xfb, (dest << 4) | 0x0a].to_vec();
        emit16(u16_field(imm)?, &mut bytes);
        return Ok(bytes);
    }
    let mut bytes = [0xfb, (dest << 4) | 0x02].to_vec();
    emit32(i32_or_u32_bits(imm)?, &mut bytes);
    Ok(bytes)
}

fn parse_mem(text: &str) -> Result<Mem> {
    let trimmed = text.trim();
    if let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        if let Some(reg) = inner.strip_suffix('+') {
            return Ok(Mem::PostInc(parse_reg(reg.trim())?));
        }
        if let Some(reg) = inner.strip_prefix('-') {
            return Ok(Mem::PreDec(parse_reg(reg.trim())?));
        }
        return Ok(Mem::Indirect(parse_reg(inner.trim())?));
    }
    let (disp_text, rest) = trimmed
        .split_once('[')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let reg_text = rest
        .strip_suffix(']')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let displacement = parse_signed_number(disp_text.trim())?;
    Ok(Mem::Displacement {
        displacement,
        base: parse_reg(reg_text.trim())?,
    })
}

fn mov_load(size: Size, mem: Mem, dest: u8) -> Result<Vec<u8>> {
    match mem {
        Mem::Indirect(base) => Ok([size.load_opcode(), reg_pair(base, dest)].to_vec()),
        Mem::PostInc(base) => Ok([0xfd, size.postinc_opcode(), reg_pair(base, dest)].to_vec()),
        Mem::PreDec(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Mem::Displacement { displacement, base } => mov_displacement(
            size,
            size.compact_load_base(),
            size.disp_load_opcode(),
            base,
            dest,
            displacement,
        ),
    }
}

fn mov_store(size: Size, source: u8, mem: Mem) -> Result<Vec<u8>> {
    match mem {
        Mem::Indirect(base) => Ok([size.store_opcode(), reg_pair(base, source)].to_vec()),
        Mem::PreDec(base) => Ok([0xfd, size.predec_opcode(), reg_pair(base, source)].to_vec()),
        Mem::PostInc(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Mem::Displacement { displacement, base } => mov_displacement(
            size,
            size.compact_store_base(),
            size.disp_store_opcode(),
            base,
            source,
            displacement,
        ),
    }
}

fn mov_displacement(
    size: Size,
    compact_base: u8,
    disp_opcode: u8,
    base: u8,
    reg: u8,
    displacement: i64,
) -> Result<Vec<u8>> {
    let scale = size.scale();
    if displacement.is_negative() || displacement % scale != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let units = displacement / scale;
    if (0..=31).contains(&units) {
        let field = u8_field(units)?;
        let split = ((field & 0x01) << 3) | ((field & 0x02) << 6);
        return Ok([compact_base + (field >> 2), reg_pair(base, reg) | split].to_vec());
    }
    if (0..=255).contains(&units) {
        return Ok([disp_opcode, reg_pair(base, reg), u8_field(units)?].to_vec());
    }
    Err(Error::new(ErrorKind::ImmediateOutOfRange))
}

fn reg_reg(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let source = parse_reg(operand(ops, 0)?)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok([opcode, reg_pair(source, dest)].to_vec())
}

fn reg_reg_only(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    if is_immediate(operand(ops, 0)?) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    reg_reg(ops, opcode)
}

fn reg_reg_ext(ops: &[&str], prefix: u8, opcode: u8) -> Result<Vec<u8>> {
    if is_immediate(operand(ops, 0)?) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let source = parse_reg(operand(ops, 0)?)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok([prefix, opcode, reg_pair(source, dest)].to_vec())
}

fn alu_reg_or_imm(ops: &[&str], reg_opcode: u8, imm_opcode: u8, kind: ImmAlu) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if is_immediate(first) {
        let imm = parse_imm(first)?;
        if (0..=15).contains(&imm) {
            return Ok([imm_opcode, reg_pair(imm4_field(imm)?, dest)].to_vec());
        }
        match kind {
            ImmAlu::Add => add_imm(imm, dest),
            ImmAlu::Cmp => cmp_imm(imm, dest),
            ImmAlu::And => logic_imm(imm, dest, 0x20),
            ImmAlu::Or => logic_imm(imm, dest, 0x30),
        }
    } else {
        let source = parse_reg(first)?;
        Ok([reg_opcode, reg_pair(source, dest)].to_vec())
    }
}

fn add_imm(imm: i64, dest: u8) -> Result<Vec<u8>> {
    if (-128..=127).contains(&imm) {
        return Ok([0x71, reg_pair(dest, dest), i8_bits(imm)?].to_vec());
    }
    let mut bytes = [0x72, reg_pair(dest, dest)].to_vec();
    emit16(i16_bits(imm)?, &mut bytes);
    Ok(bytes)
}

fn cmp_imm(imm: i64, dest: u8) -> Result<Vec<u8>> {
    if (-128..=-1).contains(&imm) {
        return Ok([0x75, dest, i8_bits(imm)?].to_vec());
    }
    if (0..=255).contains(&imm) {
        return Ok([0x75, 0x50 | dest, u8_field(imm)?].to_vec());
    }
    let mut bytes = [0x76, dest].to_vec();
    emit16(i16_bits(imm)?, &mut bytes);
    Ok(bytes)
}

fn logic_imm(imm: i64, dest: u8, high_nibble: u8) -> Result<Vec<u8>> {
    if (0..=127).contains(&imm) {
        return Ok([0x75, high_nibble | dest, u8_field(imm)?].to_vec());
    }
    let mut bytes = [0x76, high_nibble | dest].to_vec();
    emit16(u16_field(imm)?, &mut bytes);
    Ok(bytes)
}

fn ext_reg_or_imm(
    ops: &[&str],
    reg_prefix: u8,
    reg_opcode: u8,
    high_nibble: u8,
) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if is_immediate(first) {
        let imm = parse_imm(first)?;
        if (0..=127).contains(&imm) {
            return Ok([0xfd, 0x74, high_nibble | dest, u8_field(imm)?].to_vec());
        }
        let mut bytes = [0xfd, 0x78, high_nibble | dest].to_vec();
        emit16(u16_field(imm)?, &mut bytes);
        Ok(bytes)
    } else {
        let source = parse_reg(first)?;
        Ok([reg_prefix, reg_opcode, reg_pair(source, dest)].to_vec())
    }
}

fn shift_reg_or_imm5(
    ops: &[&str],
    reg_prefix: u8,
    reg_opcode: u8,
    imm_opcode: u8,
) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if is_immediate(first) {
        let imm = imm5_field(parse_imm(first)?)?;
        let opcode = imm_opcode | (imm >> 4);
        Ok([opcode, reg_pair(imm & 0x0f, dest)].to_vec())
    } else {
        let source = parse_reg(first)?;
        Ok([reg_prefix, reg_opcode, reg_pair(source, dest)].to_vec())
    }
}

fn rotate_reg_or_imm5(
    ops: &[&str],
    reg_prefix: u8,
    reg_opcode: u8,
    imm_opcode: u8,
) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let dest = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if is_immediate(first) {
        let imm = imm5_field(parse_imm(first)?)?;
        let opcode = imm_opcode | (imm >> 4);
        Ok([reg_prefix, opcode, reg_pair(imm & 0x0f, dest)].to_vec())
    } else {
        let source = parse_reg(first)?;
        Ok([reg_prefix, reg_opcode, reg_pair(source, dest)].to_vec())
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
        let fixture = include_str!("../../../../fixtures/gas/rx/insn/core.txt");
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
        assert_eq!(count, 99);
    }

    #[test]
    fn encodes_case_and_immediate_edges() {
        assert_eq!(hex(&encode("MOV", "R15, R0").unwrap()), "eff0");
        assert_eq!(hex(&encode("mov", "#0xf, r2").unwrap()), "66f2");
        assert_eq!(hex(&encode("mov", "#-1, r1").unwrap()), "fb16ff");
        assert_eq!(hex(&encode("add", "#+1, r2").unwrap()), "6212");
        assert_eq!(hex(&encode("cmp", "#-1, r1").unwrap()), "7501ff");
        assert_eq!(hex(&encode("shlr", "#0x1f, r15").unwrap()), "69ff");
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
        assert_eq!(encode("xor", ""), Err(Error::new(ErrorKind::OperandCount)));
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
            encode("add", "#zz, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "#1, x2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("mov", "#4294967296, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "#40000, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shll", "#32, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shll", "#18446744073709551615, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("int", "#16"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_forms() {
        assert_eq!(
            encode("not", "#1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("sub", "#1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("pushm", "r0-r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("pushm", "r3-r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.b", "#1, r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.b", "[-r1], r2"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.b", "r2, [r1+]"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
    }

    #[test]
    fn rejects_new_malformed_forms() {
        assert_eq!(
            encode("int", "5"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushm", "r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("pushm", "r1-r16"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        for bad in [
            "1r1], r2",
            "1[r1, r2",
            "1[rz], r2",
            "[r1, r2",
            "[r1], x2",
            "r2, [rz]",
            "r2, 1[rz]",
        ] {
            assert!(
                encode("mov.b", bad).is_err(),
                "expected malformed mov.b error for {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_new_immediate_ranges() {
        assert_eq!(
            encode("add", "#32768, r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("cmp", "#32768, r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("and", "#65536, r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("xor", "#65536, r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.b", "-1[r1], r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.b", "256[r1], r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.w", "3[r1], r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.l", "1024[r1], r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            super::imm4_field(16),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            super::u8_field(256),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            super::i8_bits(128),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            super::u16_field(65_536),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(super::i32_or_u32_bits(-1), Ok(u32::MAX));
        assert_eq!(
            super::i32_or_u32_bits(-2_147_483_649),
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

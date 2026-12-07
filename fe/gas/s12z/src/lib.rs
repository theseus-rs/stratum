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

const PAGE2_PREBYTE: u8 = 0x1b;

/// A classification of a S12Z GAS adapter failure.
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

/// A S12Z GAS adapter failure.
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

/// Convenience result alias for fallible S12Z GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
struct Register {
    code: u8,
    bytes: u8,
    data: bool,
}

impl Register {
    const fn new(code: u8, bytes: u8, data: bool) -> Self {
        Self { code, bytes, data }
    }
}

/// Encodes a single S12Z core instruction into the big-endian bytes GNU `as` emits.
///
/// Covers deterministic short core forms: inherent control instructions, data-register `tfr`,
/// `mov` transfers, register/direct/immediate `ld`/`st`/ALU operations, and simple stack,
/// shift, and address-register forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, an immediate is out of range, or the operand combination is outside this core seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, &[0x01]),
        "bgnd" => fixed(&ops, &[0x00]),
        "rts" => fixed(&ops, &[0x05]),
        "swi" => fixed(&ops, &[0xff]),
        "stop" => fixed(&ops, &[PAGE2_PREBYTE, 0x05]),
        "wai" => fixed(&ops, &[PAGE2_PREBYTE, 0x06]),
        "tfr" => tfr(&ops, 0x9e),
        "mov.b" => mov_sized(&ops, 0x1c, 0x0c, 1),
        "mov.w" => mov_sized(&ops, 0x1d, 0x0d, 2),
        "mov.l" => mov_sized(&ops, 0x1f, 0x0f, 4),
        "inc" => reg_inherent(&ops, 0x30),
        "clr" => reg_inherent(&ops, 0x38),
        "dec" => reg_inherent(&ops, 0x40),
        "ror" => reg_postbyte_inherent(&ops, 0x24),
        "rol" => reg_postbyte_inherent(&ops, 0x64),
        "psh" => stack_reg(&ops, 0x00),
        "pul" => stack_reg(&ops, 0x80),
        "ld" => load(&ops),
        "st" => store(&ops),
        "lea" => lea(&ops),
        "add" => reg_alu(&ops, 0x50, 0x60, false),
        "adc" => reg_alu(&ops, 0x50, 0x60, true),
        "and" => reg_alu(&ops, 0x58, 0x68, false),
        "sub" => reg_alu(&ops, 0x70, 0x80, false),
        "sbc" => reg_alu(&ops, 0x70, 0x80, true),
        "cmp" => reg_alu(&ops, 0xe0, 0xf0, false),
        "or" => reg_alu(&ops, 0x78, 0x88, false),
        "eor" => reg_alu(&ops, 0x78, 0x88, true),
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

fn parse_reg(text: &str) -> Result<Register> {
    let lower = text.trim().to_ascii_lowercase();
    match lower.as_str() {
        "d2" => Ok(Register::new(0, 2, true)),
        "d3" => Ok(Register::new(1, 2, true)),
        "d4" => Ok(Register::new(2, 2, true)),
        "d5" => Ok(Register::new(3, 2, true)),
        "d0" => Ok(Register::new(4, 1, true)),
        "d1" => Ok(Register::new(5, 1, true)),
        "d6" => Ok(Register::new(6, 4, true)),
        "d7" => Ok(Register::new(7, 4, true)),
        "x" => Ok(Register::new(8, 3, false)),
        "y" => Ok(Register::new(9, 3, false)),
        "s" => Ok(Register::new(10, 3, false)),
        _ if lower.is_empty() => Err(Error::new(ErrorKind::InvalidOperand)),
        _ if lower.starts_with('d') || lower.chars().all(char::is_alphanumeric) => {
            Err(Error::new(ErrorKind::UnknownRegister))
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn parse_data_reg(text: &str) -> Result<Register> {
    let reg = parse_reg(text)?;
    if reg.data {
        Ok(reg)
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let body = text
        .trim()
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    parse_signed(body)
}

fn parse_addr(text: &str) -> Result<u16> {
    let value = parse_unsigned(text.trim())?;
    u16::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn parse_signed(text: &str) -> Result<i64> {
    let text = text.trim();
    let (negative, rest) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let magnitude = parse_unsigned(rest)?;
    let signed =
        i64::try_from(magnitude).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    if negative { Ok(-signed) } else { Ok(signed) }
}

fn parse_unsigned(text: &str) -> Result<u64> {
    if text.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn imm_bytes(imm: i64, size: u8) -> Result<Vec<u8>> {
    match size {
        1 => {
            if (-128..=255).contains(&imm) {
                Ok(low_bytes(imm, size))
            } else {
                Err(Error::new(ErrorKind::ImmediateOutOfRange))
            }
        }
        2 => {
            if (-32_768..=65_535).contains(&imm) {
                Ok(low_bytes(imm, size))
            } else {
                Err(Error::new(ErrorKind::ImmediateOutOfRange))
            }
        }
        4 => {
            if (-2_147_483_648..=4_294_967_295).contains(&imm) {
                Ok(low_bytes(imm, size))
            } else {
                Err(Error::new(ErrorKind::ImmediateOutOfRange))
            }
        }
        _ => Err(Error::new(ErrorKind::Backend)),
    }
}

fn low_bytes(imm: i64, size: u8) -> Vec<u8> {
    imm.to_be_bytes()
        .into_iter()
        .skip(8 - usize::from(size))
        .collect()
}

fn data_reg_postbyte(reg: Register) -> Result<u8> {
    if reg.data {
        Ok(0xb8 | reg.code)
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn addr_reg_opcode(reg: Register) -> Result<u8> {
    if reg.data {
        Err(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(reg.code)
    }
}

fn opcode_with_reg(opcode: u8, reg: Register) -> Result<u8> {
    if reg.data {
        Ok(opcode | reg.code)
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn tfr(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let reg1 = parse_reg(operand(ops, 0)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(Vec::from([opcode, (reg1.code << 4) | reg2.code]))
}

enum MovOperand {
    Imm(i64),
    Reg(Register),
    Addr(u16),
}

enum RegOrAddr {
    Reg(Register),
    Addr(u16),
}

fn parse_reg_or_addr(text: &str) -> Result<RegOrAddr> {
    let trimmed = text.trim();
    match parse_unsigned(trimmed) {
        Ok(value) => Ok(RegOrAddr::Addr(
            u16::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?,
        )),
        Err(_) => Ok(RegOrAddr::Reg(parse_data_reg(trimmed)?)),
    }
}

fn parse_mov_operand(text: &str) -> Result<MovOperand> {
    if text.trim().starts_with('#') {
        Ok(MovOperand::Imm(parse_imm(text)?))
    } else {
        match parse_reg_or_addr(text)? {
            RegOrAddr::Reg(reg) => Ok(MovOperand::Reg(reg)),
            RegOrAddr::Addr(addr) => Ok(MovOperand::Addr(addr)),
        }
    }
}

fn mov_sized(ops: &[&str], opcode: u8, imm_opcode: u8, size: u8) -> Result<Vec<u8>> {
    let src = parse_mov_operand(operand(ops, 0)?)?;
    let dst = parse_mov_operand(operand(ops, 1)?)?;
    exact(ops, 2)?;
    match (src, dst) {
        (MovOperand::Imm(imm), MovOperand::Addr(addr)) => {
            let mut bytes = Vec::from([imm_opcode]);
            bytes.extend_from_slice(&imm_bytes(imm, size)?);
            bytes.extend_from_slice(&addr.to_be_bytes());
            Ok(bytes)
        }
        (MovOperand::Reg(src), MovOperand::Reg(dst)) => Ok(Vec::from([
            opcode,
            data_reg_postbyte(src)?,
            data_reg_postbyte(dst)?,
        ])),
        (MovOperand::Reg(src), MovOperand::Addr(addr)) => {
            let mut bytes = Vec::from([opcode, data_reg_postbyte(src)?]);
            bytes.extend_from_slice(&addr.to_be_bytes());
            Ok(bytes)
        }
        (MovOperand::Addr(addr), MovOperand::Reg(dst)) => {
            let mut bytes = Vec::from([opcode]);
            bytes.extend_from_slice(&addr.to_be_bytes());
            bytes.push(data_reg_postbyte(dst)?);
            Ok(bytes)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn reg_inherent(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let reg = parse_data_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(Vec::from([opcode_with_reg(opcode, reg)?]))
}

fn reg_postbyte_inherent(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let reg = parse_data_reg(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(Vec::from([0x10, opcode, data_reg_postbyte(reg)?]))
}

fn stack_reg(ops: &[&str], base: u8) -> Result<Vec<u8>> {
    let mask = stack_mask(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(Vec::from([0x04, base | mask]))
}

fn stack_mask(text: &str) -> Result<u8> {
    let lower = text.trim().to_ascii_lowercase();
    match lower.as_str() {
        "d3" => Ok(0x01),
        "d2" => Ok(0x02),
        "d1" => Ok(0x04),
        "d0" => Ok(0x08),
        "d5" => Ok(0x50),
        "d4" => Ok(0x60),
        "d7" => Ok(0x44),
        "d6" => Ok(0x48),
        "x" => Ok(0x42),
        "y" => Ok(0x41),
        "cch" => Ok(0x20),
        _ if lower.is_empty() => Err(Error::new(ErrorKind::InvalidOperand)),
        _ if lower.chars().all(char::is_alphanumeric) => {
            Err(Error::new(ErrorKind::UnknownRegister))
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn load(ops: &[&str]) -> Result<Vec<u8>> {
    let dst = parse_data_reg(operand(ops, 0)?)?;
    let src = operand(ops, 1)?;
    exact(ops, 2)?;
    if src.trim().starts_with('#') {
        reg_imm(dst, 0x90, parse_imm(src)?, false)
    } else {
        match parse_reg_or_addr(src)? {
            RegOrAddr::Reg(src) => reg_reg(dst, src, 0xa0, false),
            RegOrAddr::Addr(addr) => reg_direct(dst, 0xa0, addr),
        }
    }
}

fn store(ops: &[&str]) -> Result<Vec<u8>> {
    let src = parse_data_reg(operand(ops, 0)?)?;
    let dst = operand(ops, 1)?;
    exact(ops, 2)?;
    match parse_reg_or_addr(dst)? {
        RegOrAddr::Reg(dst) => reg_reg(src, dst, 0xc0, false),
        RegOrAddr::Addr(addr) => reg_direct(src, 0xc0, addr),
    }
}

fn lea(ops: &[&str]) -> Result<Vec<u8>> {
    let reg = parse_reg(operand(ops, 0)?)?;
    let addr = parse_addr(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = Vec::from([addr_reg_opcode(reg)?]);
    bytes.extend_from_slice(&addr.to_be_bytes());
    Ok(bytes)
}

fn reg_alu(ops: &[&str], imm_opcode: u8, reg_opcode: u8, page2: bool) -> Result<Vec<u8>> {
    let dst = parse_data_reg(operand(ops, 0)?)?;
    let src = operand(ops, 1)?;
    exact(ops, 2)?;
    if src.trim().starts_with('#') {
        reg_imm(dst, imm_opcode, parse_imm(src)?, page2)
    } else {
        let src = parse_data_reg(src)?;
        reg_reg(dst, src, reg_opcode, page2)
    }
}

fn reg_imm(dst: Register, opcode: u8, imm: i64, page2: bool) -> Result<Vec<u8>> {
    let mut bytes = prefixed_opcode(opcode_with_reg(opcode, dst)?, page2);
    bytes.extend_from_slice(&imm_bytes(imm, dst.bytes)?);
    Ok(bytes)
}

fn reg_direct(dst: Register, opcode: u8, addr: u16) -> Result<Vec<u8>> {
    let mut bytes = Vec::from([opcode_with_reg(opcode, dst)?]);
    bytes.extend_from_slice(&addr.to_be_bytes());
    Ok(bytes)
}

fn reg_reg(dst: Register, src: Register, opcode: u8, page2: bool) -> Result<Vec<u8>> {
    let mut bytes = prefixed_opcode(opcode_with_reg(opcode, dst)?, page2);
    bytes.push(data_reg_postbyte(src)?);
    Ok(bytes)
}

fn prefixed_opcode(opcode: u8, page2: bool) -> Vec<u8> {
    if page2 {
        Vec::from([PAGE2_PREBYTE, opcode])
    } else {
        Vec::from([opcode])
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
        let fixture = include_str!("../../../../fixtures/gas/s12z/insn/core.txt");
        let mut count = 0;
        for line in fixture.lines() {
            let line = line.trim_end();
            if line.starts_with('#') {
                continue;
            }
            let fields = line.split_once('\t');
            assert!(fields.is_some());
            let (expected, insn) = fields.unwrap();
            let parts = insn.split_once(char::is_whitespace);
            let (mnemonic, operands) = match parts {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (insn, ""),
            };
            let bytes = encode(mnemonic, operands).unwrap();
            assert_eq!(hex(&bytes), expected, "instruction {insn:?}");
            count += 1;
        }
        assert_eq!(count, 71);
    }

    #[test]
    fn encodes_register_map_and_case_variants() {
        assert_eq!(hex(&encode("TFR", "D3, D4").unwrap()), "9e12");
        assert_eq!(hex(&encode("tfr", "d5, d6").unwrap()), "9e36");
        assert_eq!(hex(&encode("tfr", "d7, x").unwrap()), "9e78");
        assert_eq!(hex(&encode("tfr", "y, s").unwrap()), "9e9a");
        assert_eq!(hex(&encode("mov.l", "d3, d4").unwrap()), "1fb9ba");
        assert_eq!(hex(&encode("mov.l", "d5, d6").unwrap()), "1fbbbe");
        assert_eq!(hex(&encode("mov.b", "d0, d1").unwrap()), "1cbcbd");
        assert_eq!(hex(&encode("mov.w", "d2, d3").unwrap()), "1db8b9");
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(hex(&encode("add", "d0, #+0x7f").unwrap()), "547f");
        assert_eq!(hex(&encode("sub", "d0, #-128").unwrap()), "7480");
        assert_eq!(hex(&encode("add", "d2, #-32768").unwrap()), "508000");
        assert_eq!(hex(&encode("and", "d2, #65535").unwrap()), "58ffff");
        assert_eq!(
            hex(&encode("add", "d6, #-2147483648").unwrap()),
            "5680000000"
        );
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "d0, d1"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "d0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("tfr", "d0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "d0, d1, d2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("inc", ""), Err(Error::new(ErrorKind::OperandCount)));
    }

    #[test]
    fn rejects_bad_operands_and_forms() {
        assert_eq!(
            encode("add", "d8, d1"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("add", "%d0, d1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "x, d1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.l", "d0, x"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.b", "#1, d0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.b", "0x12, 0x34"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("psh", "%d0"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("psh", "bogus"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("lea", "d0, 0x1234"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("lea", "x, bogus"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("st", "d0, #1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "d0, 1"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("add", "d0, #"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("add", "d0, #256"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "d2, #-32769"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "d6, #4294967296"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "d6, #18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "d0, #256"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.b", "#256, 0x1234"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("lea", "x, 0x10000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld", "d0, 0x10000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("st", "d0, 0x10000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov.b", "d0, 0x10000"),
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
    fn backend_guard_reports_backend_error() {
        assert_eq!(super::imm_bytes(0, 3), Err(Error::new(ErrorKind::Backend)));
        let non_data = super::Register::new(8, 3, false);
        assert_eq!(
            super::data_reg_postbyte(non_data),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            super::opcode_with_reg(0x30, non_data),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            super::reg_imm(non_data, 0x50, 0, false),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            super::reg_reg(non_data, non_data, 0x60, false),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
    }

    #[test]
    fn parser_error_paths_are_stable() {
        assert_eq!(
            super::parse_reg("").err(),
            Some(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            super::stack_mask(""),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            super::parse_imm("1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            super::parse_imm("#not-a-number"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("tfr", "d8, d0"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("tfr", "d0, d8"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("tfr", "d0, d1, d2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov.l", "x, d0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("mov.l", "d0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov.l", "d0, d1, d2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("inc", "d0, d1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "d0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("psh", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("psh", "d0, d1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ld", "x, #1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(encode("ld", "d0"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("ld", "d0, d1, d2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("st", "x, 0x1234"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(encode("st", "d0"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("lea", "x"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("mov.b", "d0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov.b", "d0, d1, d2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov.b", "d0, x"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ror", "x"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("ror", "d0, d1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        for (reg, mask) in [
            ("d3", 0x01),
            ("d2", 0x02),
            ("d1", 0x04),
            ("d5", 0x50),
            ("d4", 0x60),
            ("d7", 0x44),
        ] {
            assert_eq!(encode("psh", reg).unwrap(), [0x04, mask]);
        }
    }
}

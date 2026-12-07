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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// A classification of a RL78 GAS adapter failure.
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

/// A RL78 GAS adapter failure.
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

/// Convenience result alias for fallible RL78 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reg8 {
    X,
    A,
    C,
    B,
    E,
    D,
    L,
    H,
}

impl Reg8 {
    const fn code(self) -> u8 {
        match self {
            Self::X => 0,
            Self::A => 1,
            Self::C => 2,
            Self::B => 3,
            Self::E => 4,
            Self::D => 5,
            Self::L => 6,
            Self::H => 7,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reg16 {
    Ax,
    Bc,
    De,
    Hl,
}

impl Reg16 {
    const fn code(self) -> u8 {
        match self {
            Self::Ax => 1,
            Self::Bc => 3,
            Self::De => 5,
            Self::Hl => 7,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mem {
    Direct(u16),
    IndirectDe,
    IndirectHl,
}

/// Encodes a single RL78 instruction into the little-endian bytes GNU `as` emits.
///
/// Covers seeded one- through three-byte RL78 core forms: `nop`, byte and word moves,
/// accumulator ALU operations, byte increments/decrements, bit set/clear, shifts/rotates,
/// stack operations, and common control instructions.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, an immediate/address does not fit its field, or the operand form is not in this seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, &[0x00]),
        "ret" => fixed(&ops, &[0xd7]),
        "reti" => fixed(&ops, &[0x61, 0xfc]),
        "halt" => fixed(&ops, &[0x61, 0xed]),
        "stop" => fixed(&ops, &[0x61, 0xfd]),
        "brk" => fixed(&ops, &[0x61, 0xcc]),
        "ei" => fixed(&ops, &[0x71, 0x7a, 0xfa]),
        "di" => fixed(&ops, &[0x71, 0x7b, 0xfa]),
        "mov" => mov(&ops),
        "movw" => movw(&ops),
        "add" => alu(&ops, 0x0c, 0x08, 0x0f),
        "addc" => alu(&ops, 0x1c, 0x18, 0x1f),
        "sub" => alu(&ops, 0x2c, 0x28, 0x2f),
        "subc" => alu(&ops, 0x3c, 0x38, 0x3f),
        "cmp" => alu(&ops, 0x4c, 0x48, 0x4f),
        "and" => alu(&ops, 0x5c, 0x58, 0x5f),
        "or" => alu(&ops, 0x6c, 0x68, 0x6f),
        "xor" => alu(&ops, 0x7c, 0x78, 0x7f),
        "inc" => inc_dec(&ops, 0x80, 0xa0),
        "dec" => inc_dec(&ops, 0x90, 0xb0),
        "oneb" => bit_set_clear(&ops, 0xe0, 0xe5),
        "clrb" => bit_set_clear(&ops, 0xf0, 0xf5),
        "shl" => shift(&ops, 0x09),
        "shr" => shift(&ops, 0x0a),
        "sar" => shift(&ops, 0x0b),
        "rol" => rotate(&ops, 0xeb),
        "ror" => rotate(&ops, 0xdb),
        "push" => push_pop(&ops, 0xc0, 0),
        "pop" => push_pop(&ops, 0xc0, 1),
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

fn operand<'a>(ops: &'a [&str], index: usize) -> Result<&'a str> {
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
    exact(ops, 0)?;
    Ok(bytes.to_vec())
}

fn one(byte: u8) -> Vec<u8> {
    vec![byte]
}

fn two(first: u8, second: u8) -> Vec<u8> {
    vec![first, second]
}

fn direct(first: u8, address: u16) -> Vec<u8> {
    let [low, high] = address.to_le_bytes();
    vec![first, low, high]
}

fn parse_reg8(text: &str) -> Result<Reg8> {
    match text.trim().to_ascii_lowercase().as_str() {
        "x" => Ok(Reg8::X),
        "a" => Ok(Reg8::A),
        "c" => Ok(Reg8::C),
        "b" => Ok(Reg8::B),
        "e" => Ok(Reg8::E),
        "d" => Ok(Reg8::D),
        "l" => Ok(Reg8::L),
        "h" => Ok(Reg8::H),
        "" => Err(Error::new(ErrorKind::InvalidOperand)),
        _ => Err(Error::new(ErrorKind::UnknownRegister)),
    }
}

fn parse_reg16(text: &str) -> Result<Reg16> {
    match text.trim().to_ascii_lowercase().as_str() {
        "ax" => Ok(Reg16::Ax),
        "bc" => Ok(Reg16::Bc),
        "de" => Ok(Reg16::De),
        "hl" => Ok(Reg16::Hl),
        "" => Err(Error::new(ErrorKind::InvalidOperand)),
        _ => Err(Error::new(ErrorKind::UnknownRegister)),
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let trimmed = text.trim();
    let body = trimmed.strip_prefix('#').unwrap_or(trimmed);
    let (negative, digits) = match body.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, body.strip_prefix('+').unwrap_or(body)),
    };
    let magnitude = parse_unsigned(digits)?;
    let signed =
        i64::try_from(magnitude).map_err(|_err| Error::new(ErrorKind::ImmediateOutOfRange))?;
    if negative { Ok(-signed) } else { Ok(signed) }
}

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_err| Error::new(ErrorKind::InvalidOperand))
}

fn imm8(text: &str) -> Result<u8> {
    let imm = parse_imm(text)?;
    u8::try_from(imm).map_err(|_err| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn imm16(text: &str) -> Result<u16> {
    let imm = parse_imm(text)?;
    u16::try_from(imm).map_err(|_err| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn is_mem_like(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.starts_with('!') || trimmed.starts_with('[') || trimmed.ends_with(']')
}

fn parse_mem(text: &str) -> Result<Mem> {
    let trimmed = text.trim();
    if let Some(address) = trimmed.strip_prefix('!') {
        return Ok(Mem::Direct(imm16(address)?));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "[de]" => Ok(Mem::IndirectDe),
        "[hl]" => Ok(Mem::IndirectHl),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn mov(ops: &[&str]) -> Result<Vec<u8>> {
    let dst = operand(ops, 0)?;
    let src = operand(ops, 1)?;
    exact(ops, 2)?;
    if dst.eq_ignore_ascii_case("a") {
        return mov_to_a(src);
    }
    if src.eq_ignore_ascii_case("a") {
        return mov_from_a(dst);
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn mov_to_a(src: &str) -> Result<Vec<u8>> {
    if src.trim().starts_with('#') {
        return Ok(two(0x51, imm8(src)?));
    }
    match parse_mem(src) {
        Ok(Mem::Direct(address)) => Ok(direct(0x8f, address)),
        Ok(Mem::IndirectDe) => Ok(one(0x89)),
        Ok(Mem::IndirectHl) => Ok(one(0x8b)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(src) {
                Ok(one(0x60 + parse_reg8(src)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn mov_from_a(dst: &str) -> Result<Vec<u8>> {
    match parse_mem(dst) {
        Ok(Mem::Direct(address)) => Ok(direct(0x9f, address)),
        Ok(Mem::IndirectDe) => Ok(one(0x99)),
        Ok(Mem::IndirectHl) => Ok(one(0x9b)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(dst) {
                Ok(one(0x70 + parse_reg8(dst)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn movw(ops: &[&str]) -> Result<Vec<u8>> {
    let dst = operand(ops, 0)?;
    let src = operand(ops, 1)?;
    exact(ops, 2)?;
    if src.trim().starts_with('#') {
        let reg = parse_reg16(dst)?;
        let [low, high] = imm16(src)?.to_le_bytes();
        return Ok(vec![0x2f + reg.code(), low, high]);
    }
    if dst.eq_ignore_ascii_case("ax") {
        return movw_to_ax(src);
    }
    if src.eq_ignore_ascii_case("ax") {
        return movw_from_ax(dst);
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn movw_to_ax(src: &str) -> Result<Vec<u8>> {
    match parse_mem(src) {
        Ok(Mem::Direct(address)) => Ok(direct(0xaf, address)),
        Ok(Mem::IndirectDe | Mem::IndirectHl) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(src) {
                Ok(one(0x10 + parse_reg16(src)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn movw_from_ax(dst: &str) -> Result<Vec<u8>> {
    match parse_mem(dst) {
        Ok(Mem::Direct(address)) => Ok(direct(0xbf, address)),
        Ok(Mem::IndirectDe | Mem::IndirectHl) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(dst) {
                Ok(one(0x0f + parse_reg16(dst)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn alu(ops: &[&str], imm_opcode: u8, reg_base: u8, direct_opcode: u8) -> Result<Vec<u8>> {
    let dst = operand(ops, 0)?;
    let src = operand(ops, 1)?;
    exact(ops, 2)?;
    if !dst.eq_ignore_ascii_case("a") {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if src.trim().starts_with('#') {
        return Ok(two(imm_opcode, imm8(src)?));
    }
    match parse_mem(src) {
        Ok(Mem::Direct(address)) => Ok(direct(direct_opcode, address)),
        Ok(Mem::IndirectDe | Mem::IndirectHl) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(src) {
                Ok(two(0x61, reg_base + parse_reg8(src)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn inc_dec(ops: &[&str], reg_base: u8, direct_opcode: u8) -> Result<Vec<u8>> {
    let operand_text = operand(ops, 0)?;
    exact(ops, 1)?;
    match parse_mem(operand_text) {
        Ok(Mem::Direct(address)) => Ok(direct(direct_opcode, address)),
        Ok(Mem::IndirectDe | Mem::IndirectHl) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(operand_text) {
                Ok(one(reg_base + parse_reg8(operand_text)?.code()))
            } else {
                Err(error)
            }
        }
    }
}

fn bit_set_clear(ops: &[&str], reg_base: u8, direct_opcode: u8) -> Result<Vec<u8>> {
    let operand_text = operand(ops, 0)?;
    exact(ops, 1)?;
    match parse_mem(operand_text) {
        Ok(Mem::Direct(address)) => Ok(direct(direct_opcode, address)),
        Ok(Mem::IndirectDe | Mem::IndirectHl) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Err(error) => {
            if error.kind() == ErrorKind::InvalidOperand && !is_mem_like(operand_text) {
                let reg = parse_reg8(operand_text)?;
                if matches!(reg, Reg8::X | Reg8::A) {
                    Ok(one(reg_base + reg.code()))
                } else {
                    Err(Error::new(ErrorKind::UnsupportedForm))
                }
            } else {
                Err(error)
            }
        }
    }
}

fn shift(ops: &[&str], kind: u8) -> Result<Vec<u8>> {
    let dst = operand(ops, 0)?;
    let count = operand(ops, 1)?;
    exact(ops, 2)?;
    if !dst.eq_ignore_ascii_case("a") {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let count = imm8(count)?;
    if (1..=15).contains(&count) {
        Ok(two(0x31, (count << 4) | kind))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn rotate(ops: &[&str], opcode: u8) -> Result<Vec<u8>> {
    let dst = operand(ops, 0)?;
    let count = operand(ops, 1)?;
    exact(ops, 2)?;
    if !dst.eq_ignore_ascii_case("a") {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if imm8(count)? == 1 {
        Ok(two(0x61, opcode))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn push_pop(ops: &[&str], base: u8, pop_adjust: u8) -> Result<Vec<u8>> {
    let reg = parse_reg16(operand(ops, 0)?)?;
    exact(ops, 1)?;
    Ok(one(base + reg.code() - pop_adjust))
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
        let fixture = include_str!("../../../../fixtures/gas/rl78/insn/core.txt");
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
        assert_eq!(count, 96);
    }

    #[test]
    fn accepts_case_and_spaces() {
        assert_eq!(hex(&encode(" MOV ", " A , #0X2a ").unwrap()), "512a");
        assert_eq!(hex(&encode("ADD", "A, X").unwrap()), "6108");
        assert_eq!(hex(&encode("movw", "AX, BC").unwrap()), "13");
        assert_eq!(hex(&encode("mov", "a, [HL]").unwrap()), "8b");
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("mul", "a, x"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(encode("nop", "a"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(encode("mov", "a"), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("mov", "a, x, b"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(encode("push", ""), Err(Error::new(ErrorKind::OperandCount)));
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("mov", "a, []"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mov", "a, #zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("movw", "ax, #0x"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("mov", "[bad], a"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("movw", "ax, !zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("movw", "!zz, ax"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "a, !zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("inc", "!zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("oneb", "!zz"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("push", ","),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_unknown_registers() {
        assert_eq!(
            encode("mov", "a, q"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("movw", "ax, iy"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("push", "sp"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("mov", "a, #256"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "a, #-1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movw", "ax, #65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "a, !65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "!65536, a"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movw", "ax, !65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movw", "!65536, ax"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("add", "a, !65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("inc", "!65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("oneb", "!65536"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "a, #18446744073709551615"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shl", "a, 0"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ror", "a, 2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn rejects_unsupported_forms() {
        assert_eq!(
            encode("mov", "b, c"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movw", "bc, de"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movw", "ax, [hl]"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("movw", "[de], ax"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("add", "x, a"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("add", "a, [hl]"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("inc", "[de]"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("oneb", "b"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("clrb", "[hl]"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("shr", "x, 1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("rol", "x, 1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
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
        assert_eq!(
            super::parse_reg8(""),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            super::parse_reg16(""),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }
}

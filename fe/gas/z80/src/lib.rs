#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of a Z80 GAS adapter failure.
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

/// A Z80 GAS adapter failure.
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
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnknownMnemonic)
                }
            }
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible Z80 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single Z80 instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::z80());
    let mnemonic = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, &mnemonic, operands)?;
    let mnemonic = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_z80::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
    let count = parts.len();
    parts
        .into_iter()
        .enumerate()
        .map(|(index, operand)| parse_operand(module, mnemonic, index, count, operand))
        .collect()
}

fn parse_operand(
    module: &mut AsmModule,
    mnemonic: &str,
    index: usize,
    count: usize,
    operand: &str,
) -> Result<Operand> {
    if is_condition_position(mnemonic, index, count)
        && let Some(name) = condition_code(operand)
    {
        return Ok(Operand::ConditionCode(module.intern(name)?));
    }
    parse_non_condition_operand(module, operand)
}

fn is_condition_position(mnemonic: &str, index: usize, count: usize) -> bool {
    index == 0 && matches!(mnemonic, "call" | "jp" | "jr") && count == 2
        || index == 0 && mnemonic == "ret" && count == 1
}

fn parse_non_condition_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if operand.starts_with('(') {
        return parse_memory(module, operand);
    }
    if let Some((name, class, index)) = register(operand) {
        let register = register_operand(module, name, class, index)?;
        return Ok(Operand::Register(register));
    }
    if let Some(name) = condition_code(operand) {
        return Ok(Operand::ConditionCode(module.intern(name)?));
    }
    let value = parse_integer(operand)?;
    Ok(Operand::Immediate(Expr::Integer(value)))
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    let inner = operand
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?
        .trim();
    if let Some(((name, class, index), displacement)) = indexed_memory(inner) {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_operand(module, name, class, index)?);
        memory.displacement = Some(Expr::Integer(displacement));
        return Ok(Operand::Memory(memory));
    }
    if let Some((name, class, index)) = register(inner) {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_operand(module, name, class, index)?);
        return Ok(Operand::Memory(memory));
    }
    let value = parse_integer(inner)?;
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(value));
    Ok(Operand::Memory(memory))
}

fn indexed_memory(inner: &str) -> Option<((&'static str, &'static str, u16), i128)> {
    let lower = inner.to_ascii_lowercase();
    let (base, rest) = lower
        .strip_prefix("ix")
        .map(|rest| (("ix", "r16", 5), rest.trim()))
        .or_else(|| {
            lower
                .strip_prefix("iy")
                .map(|rest| (("iy", "r16", 6), rest.trim()))
        })?;
    if rest.is_empty() {
        return Some((base, 0));
    }
    let displacement = rest.strip_prefix('+').unwrap_or(rest);
    let displacement = parse_integer(displacement.trim()).ok()?;
    Some((base, displacement))
}

fn register(name: &str) -> Option<(&'static str, &'static str, u16)> {
    match name.to_ascii_lowercase().as_str() {
        "b" => Some(("b", "r8", 0)),
        "c" => Some(("c", "r8", 1)),
        "d" => Some(("d", "r8", 2)),
        "e" => Some(("e", "r8", 3)),
        "h" => Some(("h", "r8", 4)),
        "l" => Some(("l", "r8", 5)),
        "a" | "acc" | "accumulator" => Some(("a", "r8", 7)),
        "bc" => Some(("bc", "r16", 0)),
        "de" => Some(("de", "r16", 1)),
        "hl" => Some(("hl", "r16", 2)),
        "sp" => Some(("sp", "r16", 3)),
        "af" => Some(("af", "r16", 4)),
        "ix" => Some(("ix", "r16", 5)),
        "iy" => Some(("iy", "r16", 6)),
        "af'" | "af_alt" | "afprime" | "af_prime" => Some(("af_alt", "r16", 7)),
        "i" => Some(("i", "special", 0)),
        "r" => Some(("r", "special", 1)),
        _ => None,
    }
}

fn register_operand(
    module: &mut AsmModule,
    name: &str,
    class: &str,
    index: u16,
) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(class)?),
        index: Some(index),
    })
}

fn condition_code(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "nz" => Some("nz"),
        "z" => Some("z"),
        "nc" => Some("nc"),
        "c" => Some("c"),
        "po" => Some("po"),
        "pe" => Some("pe"),
        "p" => Some("p"),
        "m" => Some("m"),
        _ => None,
    }
}

fn parse_integer(text: &str) -> Result<i128> {
    let (negative, raw) = match text.strip_prefix('-') {
        Some(raw) => (true, raw),
        None => match text.strip_prefix('+') {
            Some(raw) => (false, raw),
            None => (false, text),
        },
    };
    if raw.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let (radix, digits) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (16, hex)
        } else {
            (10, raw)
        };
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, condition_code, encode, indexed_memory, parse_integer,
        parse_non_condition_operand, register,
    };
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_asm::AsmModule;
    use stratum_oir::TargetSpec;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + (value - 10)),
            _ => '?',
        }
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        encode(mnemonic, operands)
            .ok()
            .map_or_default(|bytes| hex(&bytes))
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |error| error.kind())
    }

    #[test]
    fn register_memory_and_immediate_forms_encode() {
        assert_eq!(enc("nop", ""), "00");
        assert_eq!(enc("ld", "a,b"), "78");
        assert_eq!(enc("ld", "b,17"), "0611");
        assert_eq!(enc("ld", "(ix+5),a"), "dd7705");
        assert_eq!(enc("ld", "a,(iy-3)"), "fd7efd");
    }

    #[test]
    fn alu_bit_stack_and_control_forms_encode() {
        assert_eq!(enc("add", "a,b"), "80");
        assert_eq!(enc("cp", "17"), "fe11");
        assert_eq!(enc("bit", "3,a"), "cb5f");
        assert_eq!(enc("set", "4,(hl)"), "cbe6");
        assert_eq!(enc("push", "bc"), "c5");
        assert_eq!(enc("ret", "z"), "c8");
    }

    #[test]
    fn parse_and_backend_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("ld", "a"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("ld", "a,not_int"), ErrorKind::InvalidOperand);
        assert_eq!(err("ld", "(bad),a"), ErrorKind::InvalidOperand);
    }

    #[test]
    fn parser_and_error_contract_are_complete() {
        assert_eq!(nibble(16), '?');
        assert_eq!(err("ld", "(ix+1,a"), ErrorKind::InvalidOperand);
        assert_eq!(err("ld", "(ix+bad),a"), ErrorKind::InvalidOperand);
        assert_eq!(enc("ld", "a,(0x1234)"), "3a3412");
        assert_eq!(enc("ld", "a,(ix)"), "dd7e00");
        assert_eq!(indexed_memory("hl"), None);
        assert_eq!(indexed_memory("IX + 2").map(|value| value.1), Some(2));
        let mut module = AsmModule::from_target_spec(TargetSpec::z80());
        assert!(parse_non_condition_operand(&mut module, "").is_err());
        assert!(parse_non_condition_operand(&mut module, "b").is_ok());
        assert!(parse_non_condition_operand(&mut module, "nz").is_ok());

        for name in [
            "b",
            "c",
            "d",
            "e",
            "h",
            "l",
            "a",
            "acc",
            "accumulator",
            "bc",
            "de",
            "hl",
            "sp",
            "af",
            "ix",
            "iy",
            "af'",
            "af_alt",
            "afprime",
            "af_prime",
            "i",
            "r",
        ] {
            assert!(register(name).is_some(), "{name}");
        }
        assert_eq!(register("bad"), None);
        for name in ["nz", "z", "nc", "c", "po", "pe", "p", "m"] {
            assert!(condition_code(name).is_some(), "{name}");
        }
        assert_eq!(condition_code("bad"), None);
        assert_ne!(enc("jp", "nz,0x1234"), "");
        assert_ne!(enc("jr", "z,2"), "");
        assert_ne!(enc("call", "c,0x1234"), "");

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("42", Ok(42)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }
        for text in ["", "+", "-", "0xgg", "bad"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::UnknownRegister, "unknown register"),
            (ErrorKind::InvalidOperand, "malformed operand"),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::ImmediateOutOfRange, "immediate out of range"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn condition_positions_and_integer_bounds_are_checked() {
        assert_eq!(enc("jp", "0x1234"), "c33412");
        assert_eq!(err("jp", "a,0x1234"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("ret", "b"), ErrorKind::UnknownMnemonic);
        for text in ["++1", "0x+1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }
}

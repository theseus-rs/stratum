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

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an `MSP430` GAS adapter failure.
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

/// An `MSP430` GAS adapter failure.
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
                if what.contains("register") {
                    Self::new(ErrorKind::UnknownRegister)
                } else if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("register") {
                    Self::new(ErrorKind::UnknownRegister)
                } else if what.contains("operand") || what.contains("suffix") {
                    Self::new(ErrorKind::UnsupportedForm)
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

/// Convenience result alias for fallible `MSP430` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `MSP430` instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::msp430());
    let mnemonic = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let mnemonic = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_msp430::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    split_operands(operands)
        .into_iter()
        .map(|operand| parse_operand(module, operand.trim()))
        .collect()
}

fn split_operands(operands: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(operands.split_at(index).0.split_at(start).1);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(operands.split_at(start).1);
    parts
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if let Some(immediate) = operand.strip_prefix('#') {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(immediate)?)));
    }
    if let Some(absolute) = operand.strip_prefix('&') {
        return memory_operand(module, None, Some(parse_integer(absolute)?));
    }
    if let Some(autoincrement) = operand
        .strip_prefix('@')
        .and_then(|text| text.strip_suffix('+'))
    {
        let register =
            parse_register(autoincrement).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        return Ok(Operand::TargetSpecific {
            kind: module.intern("autoincrement")?,
            fields: alloc_prelude::vec![Operand::Register(register_operand(module, &register)?)],
        });
    }
    if let Some(indirect) = operand.strip_prefix('@') {
        let register =
            parse_register(indirect).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        return memory_operand(module, Some(&register), None);
    }
    if let Some(memory) = parse_indexed_memory(module, operand)? {
        return Ok(memory);
    }
    if let Some(register) = parse_register(operand) {
        return register_operand(module, &register).map(Operand::Register);
    }
    Ok(Operand::Immediate(Expr::Integer(parse_integer(operand)?)))
}

fn parse_indexed_memory(module: &mut AsmModule, operand: &str) -> Result<Option<Operand>> {
    let Some((displacement, rest)) = operand.split_once('(') else {
        return Ok(None);
    };
    let register = rest
        .strip_suffix(')')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let register =
        parse_register(register).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
    let displacement = parse_integer(displacement)?;
    let memory = memory_operand(module, Some(&register), Some(displacement))?;
    Ok(Some(memory))
}

fn memory_operand(
    module: &mut AsmModule,
    base: Option<&ParsedRegister>,
    displacement: Option<i128>,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    if let Some(base) = base {
        memory.base = Some(register_operand(module, base)?);
    }
    memory.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn register_operand(module: &mut AsmModule, register: &ParsedRegister) -> Result<Register> {
    Ok(Register {
        name: module.intern(&register.name)?,
        class: Some(module.intern("gpr")?),
        index: Some(register.index),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedRegister {
    name: String,
    index: u16,
}

fn parse_register(text: &str) -> Option<ParsedRegister> {
    let name = text
        .trim()
        .trim_start_matches(['$', '%'])
        .to_ascii_lowercase();
    let index = match name.as_str() {
        "pc" => 0,
        "sp" => 1,
        "sr" | "cg1" => 2,
        "cg2" => 3,
        _ => parse_numbered(&name, "r", 16)?,
    };
    Some(ParsedRegister {
        name: register_name(index),
        index,
    })
}

fn parse_numbered(name: &str, prefix: &str, limit: u16) -> Option<u16> {
    let raw = name.strip_prefix(prefix)?;
    if raw.is_empty() {
        return None;
    }
    let value = raw.parse::<u16>().ok()?;
    (value < limit).then_some(value)
}

fn register_name(index: u16) -> String {
    match index {
        0 => String::from("pc"),
        1 => String::from("sp"),
        2 => String::from("sr"),
        _ => format!("r{index}"),
    }
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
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
        } else if let Some(binary) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
            (2, binary)
        } else if let Some(octal) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
            (8, octal)
        } else if let Some(octal) = raw.strip_prefix('0')
            && !octal.is_empty()
        {
            (8, octal)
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
    use super::*;
    use core::error::Error as _;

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
    fn base_addressing_forms_encode() {
        assert_eq!(enc("nop", ""), "0343");
        assert_eq!(enc("mov", "r4,r5"), "0544");
        assert_eq!(enc("mov", "#0x1234,r6"), "36403412");
        assert_eq!(enc("mov", "@r8,r9"), "2948");
        assert_eq!(enc("mov", "@r8+,r9"), "3948");
        assert_eq!(enc("mov", "4(r8),r9"), "19480400");
        assert_eq!(enc("mov", "r9,4(r8)"), "88490400");
        assert_eq!(enc("mov", "&0x200,r10"), "1a420002");
        assert_eq!(enc("mov", "r10,&0x204"), "824a0402");
    }

    #[test]
    fn emulated_jump_and_msp430x_forms_encode() {
        assert_eq!(enc("jmp", "0"), "003c");
        assert_eq!(enc("ret", ""), "3041");
        assert_eq!(enc("tst", "r13"), "0d93");
        assert_eq!(enc("mova", "#0x12345,r6"), "86014523");
        assert_eq!(enc("mova", "@r7+,r8"), "1807");
        assert_eq!(enc("pushm.a", "#3,r10"), "2a14");
        assert_eq!(enc("movx.a", "#0x12345,r4"), "801874404523");
        assert_eq!(enc("popx.a", "r6"), "00187641");
    }

    #[test]
    fn malformed_forms_report_stable_error_kinds() {
        assert_eq!(err("not_an_instruction", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("mov", "bad,r4"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov", "@bad,r4"), ErrorKind::UnknownRegister);
        assert_eq!(err(".word", "0x10000"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    fn parser_register_and_error_contract_are_complete() {
        assert_eq!(nibble(16), '?');
        let mut module = AsmModule::from_target_spec(TargetSpec::msp430());
        assert!(parse_operand(&mut module, "").is_err());
        for text in ["@bad+", "@bad", "4(r1", "4(bad)"] {
            assert!(parse_operand(&mut module, text).is_err(), "{text}");
        }
        assert!(parse_indexed_memory(&mut module, "r1").is_ok_and(|value| value.is_none()));

        for (name, index, canonical) in [
            ("pc", 0, "pc"),
            ("sp", 1, "sp"),
            ("sr", 2, "sr"),
            ("cg1", 2, "sr"),
            ("cg2", 3, "r3"),
            ("r15", 15, "r15"),
        ] {
            let register = parse_register(name);
            assert_eq!(
                register.as_ref().map(|register| register.index),
                Some(index)
            );
            assert_eq!(
                register.map(|register| register.name),
                Some(String::from(canonical))
            );
        }
        assert_eq!(parse_register("r16"), None);
        assert_eq!(parse_numbered("r", "r", 16), None);
        assert_eq!(register_name(0), "pc");
        assert_eq!(register_name(1), "sp");
        assert_eq!(register_name(2), "sr");
        assert_eq!(register_name(4), "r4");

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0b101010", Ok(42)),
            ("0o52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected);
        }
        for text in ["", "+", "-", "0xgg", "0b2", "0o8", "09", "bad"] {
            assert!(parse_integer(text).is_err());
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
                stratum_asm::Error::Malformed("register"),
                ErrorKind::UnknownRegister,
            ),
            (
                stratum_asm::Error::Malformed("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("register"),
                ErrorKind::UnknownRegister,
            ),
            (
                stratum_asm::Error::Unsupported("suffix"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownItem, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn covers_remaining_parser_and_error_branches() {
        assert_eq!(split_operands("4(r8,r9),r10"), ["4(r8,r9)", "r10"]);
        for text in ["++1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
        assert_eq!(
            Error::from(stratum_asm::Error::Unsupported("operand")).kind(),
            ErrorKind::UnsupportedForm
        );
    }
}

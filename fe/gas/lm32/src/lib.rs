#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an LM32 GAS adapter failure.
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
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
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

/// An LM32 GAS adapter failure.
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
                if what.contains("operand count") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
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

/// Convenience result alias for fallible LM32 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single LM32 instruction through the public-manual-derived backend.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, or the
/// requested operand combination is outside the documented subset.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::lm32());
    let mnemonic_text = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let mnemonic = module.intern(&mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_lm32::backend().encode_instruction(&module, &instruction)?)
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
    let mut start = 0_usize;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = operands.split_at(index).0.split_at(start).1.trim();
                parts.push(part);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    let tail = operands.split_at(start).1.trim();
    parts.push(tail);
    parts
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    let text = operand.trim();
    if let Some(register) = register_index(text) {
        return register_operand(module, text, register).map(Operand::Register);
    }
    if let Some(csr) = csr_index(text) {
        let kind = module.intern("csr")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: alloc::vec![Operand::Immediate(Expr::Integer(i128::from(csr)))],
        });
    }
    if let Some(memory) = parse_memory(module, text)? {
        return Ok(Operand::Memory(memory));
    }
    Ok(Operand::Immediate(Expr::Integer(
        parse_integer_or_modifier(text)?,
    )))
}

fn register_operand(module: &mut AsmModule, name: &str, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(&name.to_ascii_lowercase())?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn register_index(operand: &str) -> Option<u8> {
    let lower = operand.trim().to_ascii_lowercase();
    match lower.as_str() {
        "ba" => Some(31),
        "gp" => Some(26),
        _ => {
            let number = lower.strip_prefix('r')?.parse::<u8>().ok()?;
            if number <= 31 { Some(number) } else { None }
        }
    }
}

fn csr_index(operand: &str) -> Option<u8> {
    match operand.trim().to_ascii_uppercase().as_str() {
        "IE" => Some(0),
        "IM" => Some(1),
        "IP" => Some(2),
        "ICC" => Some(3),
        "DCC" => Some(4),
        "CC" => Some(5),
        "CFG" => Some(6),
        _ => None,
    }
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Option<MemoryOperand>> {
    let Some(inner) = operand
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
    else {
        return Ok(None);
    };
    let (base, displacement) = split_base_displacement(inner)?;
    let base_index = register_index(base).ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let mut memory = MemoryOperand::new();
    memory.base = Some(register_operand(module, base, base_index)?);
    memory.displacement = Some(Expr::Integer(parse_integer_or_modifier(displacement)?));
    Ok(Some(memory))
}

fn split_base_displacement(text: &str) -> Result<(&str, &str)> {
    let text = text.trim();
    for (index, ch) in text.char_indices().skip(1) {
        if ch == '+' || ch == '-' {
            let (base, displacement) = text.split_at(index);
            return Ok((base.trim(), displacement.trim()));
        }
    }
    if register_index(text).is_some() {
        Ok((text, "0"))
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_integer_or_modifier(text: &str) -> Result<i128> {
    let text = text.trim();
    if text == "." {
        return Ok(0);
    }
    if let Some(inner) = text
        .strip_prefix("hi(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok((parse_integer(inner)? >> 16) & 0xffff);
    }
    if let Some(inner) = text
        .strip_prefix("lo(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(parse_integer(inner)? & 0xffff);
    }
    parse_integer(text)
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
    use super::{
        Error, ErrorKind, csr_index, encode, parse_integer, parse_integer_or_modifier,
        register_index, split_base_displacement, split_operands,
    };
    use alloc::{format, string::String};
    use core::error::Error as _;
    use core::fmt::Write as _;

    fn enc(mnemonic: &str, operands: &str) -> String {
        encode(mnemonic, operands)
            .ok()
            .map_or_else(String::new, |bytes| {
                let mut text = String::new();
                for byte in bytes {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "fmt::Write for String is infallible"
                    )]
                    let _ = write!(&mut text, "{byte:02x}");
                }
                text
            })
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |error| error.kind())
    }

    #[test]
    fn encodes_representative_lm32_forms() {
        assert_eq!(enc("nop", ""), "34000000");
        assert_eq!(enc("add", "r1,r2,r3"), "b4430800");
        assert_eq!(enc("addi", "r0,ba,-32768"), "37e08000");
        assert_eq!(enc("lw", "r1,(r2+3)"), "28410003");
        assert_eq!(enc("sw", "(r1+2),r3"), "58230002");
        assert_eq!(enc("bi", "."), "e0000000");
        assert_eq!(enc("be", "r1,r2,."), "44220000");
        assert_eq!(enc("rcsr", "ba,IE"), "9000f800");
        assert_eq!(enc("wcsr", "IM,r30"), "d03e0000");
        assert_eq!(enc("user", "r1,r2,r3,17"), "cc430811");
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/lm32/insn/core.txt");
        let mut count = 0usize;
        for (expected, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = match insn.split_once(char::is_whitespace) {
                Some((mnemonic, operands)) => (mnemonic, operands.trim()),
                None => (insn, ""),
            };
            assert_eq!(enc(mnemonic, operands), expected, "{insn}");
            count += 1;
        }
        assert_eq!(count, 78);
    }

    #[test]
    fn supports_gas_numeric_helpers_and_aliases() {
        assert_eq!(enc("orhi", "r0,r0,hi(0xffff0000)"), "7800ffff");
        assert_eq!(enc("ori", "r0,r0,lo(0x0000ffff)"), "3800ffff");
        assert_eq!(enc("call", "ba"), "dbe00000");
        assert_eq!(enc("lw", "r1,(gp+3)"), "2b410003");
    }

    #[test]
    fn rejects_bad_operands() {
        assert_eq!(err("add", "r1,r2,99"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "r1,,r2,r3"), ErrorKind::InvalidOperand);
    }

    #[test]
    fn parser_and_error_contract_are_complete() {
        assert_eq!(split_operands("r1,(r2+3), ,r4"), ["r1", "(r2+3)", "", "r4"]);
        for (name, expected) in [("BA", 31), ("gp", 26), ("r0", 0), ("R31", 31)] {
            assert_eq!(register_index(name), Some(expected), "{name}");
        }
        for name in ["", "r32", "rno", "x1"] {
            assert_eq!(register_index(name), None, "{name}");
        }
        for (name, expected) in [
            ("IE", 0),
            ("im", 1),
            ("IP", 2),
            ("ICC", 3),
            ("DCC", 4),
            ("CC", 5),
            ("CFG", 6),
        ] {
            assert_eq!(csr_index(name), Some(expected), "{name}");
        }
        assert_eq!(csr_index("bad"), None);
        assert_eq!(split_base_displacement("r1"), Ok(("r1", "0")));
        assert_eq!(split_base_displacement("r1-4"), Ok(("r1", "-4")));
        assert_eq!(split_base_displacement("r1+"), Ok(("r1", "+")));
        for text in ["", "bad", "+4"] {
            assert!(split_base_displacement(text).is_err(), "{text}");
        }
        assert_eq!(err("lw", "r1,(+4)"), ErrorKind::InvalidOperand);
        assert_eq!(err("lw", "r1,(bad+4)"), ErrorKind::InvalidOperand);
        assert_eq!(err("lw", "r1,(r2+bad)"), ErrorKind::InvalidOperand);
        assert_eq!(parse_integer_or_modifier("."), Ok(0));
        assert_eq!(parse_integer_or_modifier("hi(0x12345678)"), Ok(0x1234));
        assert_eq!(parse_integer_or_modifier("lo(0x12345678)"), Ok(0x5678));

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0B101010", Ok(42)),
            ("0o52", Ok(42)),
            ("0O52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }
        for text in ["", "+", "-", "0xgg", "0b2", "0o8", "09", "bad"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }

        assert_eq!(err("not_an_instruction", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("add", "r1,r2"), ErrorKind::OperandCount);

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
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
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("operand"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("form"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn covers_nested_comma_and_integer_edge_cases() {
        assert_eq!(split_operands("r1,(a,b),r2"), ["r1", "(a,b)", "r2"]);
        for text in ["++1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }
}

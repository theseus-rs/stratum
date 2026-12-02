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

/// A classification of a Moxie GAS adapter failure.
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

/// A Moxie GAS adapter failure.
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

/// Convenience result alias for fallible Moxie GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single Moxie instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, or the
/// requested operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::moxie());
    let mnemonic_text = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, &mnemonic_text, operands)?;
    let mnemonic = module.intern(&mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_moxie::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    split_operands(operands)
        .into_iter()
        .map(|operand| parse_operand(module, mnemonic, operand.trim()))
        .collect()
}

fn split_operands(operands: &str) -> Vec<&str> {
    operands.split(',').map(str::trim).collect()
}

fn parse_operand(module: &mut AsmModule, mnemonic: &str, operand: &str) -> Result<Operand> {
    if let Some(index) = register_index(operand) {
        return register_operand(module, operand, index).map(Operand::Register);
    }
    if let Some(memory) = parse_memory(module, operand)? {
        return Ok(memory);
    }
    let value = parse_integer(operand)?;
    if is_branch(mnemonic) {
        if (value - 2) % 2 != 0 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        return Ok(Operand::Immediate(Expr::Integer((value - 2) / 2)));
    }
    Ok(Operand::Immediate(Expr::Integer(value)))
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Option<Operand>> {
    let Some(inner) = operand.strip_suffix(')') else {
        return Ok(None);
    };
    let Some((displacement, register)) = inner.rsplit_once('(') else {
        return Ok(None);
    };
    let displacement = displacement.trim();
    let register = register.trim();
    let Some(index) = register_index(register) else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let mut memory = MemoryOperand::new();
    memory.base = Some(register_operand(module, register, index)?);
    if !displacement.is_empty() {
        memory.displacement = Some(Expr::Integer(parse_integer(displacement)?));
    }
    Ok(Some(Operand::Memory(memory)))
}

fn register_operand(module: &mut AsmModule, name: &str, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn register_index(operand: &str) -> Option<u8> {
    let name = operand.trim().strip_prefix('$')?;
    match name {
        "fp" => Some(0),
        "sp" => Some(1),
        _ => {
            let number = name.strip_prefix('r')?.parse::<u8>().ok()?;
            if number <= 13 { Some(number + 2) } else { None }
        }
    }
}

fn is_branch(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "beq" | "bne" | "blt" | "bgt" | "bltu" | "bgtu" | "bge" | "ble" | "bgeu" | "bleu"
    )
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
        Error, ErrorKind, encode, parse_integer, parse_memory, register_index, split_operands,
    };
    use alloc::{format, string::String};
    use core::error::Error as _;
    use core::fmt::Write as _;
    use stratum_asm::AsmModule;
    use stratum_oir::TargetSpec;

    fn enc(mnemonic: &str, operands: &str) -> String {
        encode(mnemonic, operands).ok().map_or_default(|bytes| {
            let mut text = String::with_capacity(bytes.len() * 2);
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
    fn core_forms_encode() {
        assert_eq!(enc("nop", ""), "0f00");
        assert_eq!(enc("mov", "$r0,$r1"), "0223");
        assert_eq!(enc("ldi.l", "$r0,0x11223344"), "012011223344");
        assert_eq!(enc("ld.l", "$r9,($r10)"), "0abc");
        assert_eq!(enc("ldo.l", "$r5,0x1122($r6)"), "0c781122");
        assert_eq!(enc("inc", "$r1,0x12"), "8312");
        assert_eq!(enc("beq", "4"), "c001");
    }

    #[test]
    fn invalid_operands_are_classified() {
        assert_eq!(err("mov", "$r14,$r0"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov", "$r0,,$r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("inc", "$r0,0x123"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("beq", "3"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    fn parser_and_error_contract_are_complete() {
        assert_eq!(split_operands("$r0, , $r1"), ["$r0", "", "$r1"]);
        assert_eq!(register_index("$fp"), Some(0));
        assert_eq!(register_index("$sp"), Some(1));
        assert_eq!(register_index("$r13"), Some(15));
        for invalid in ["r0", "$r14", "$x", "$r999"] {
            assert_eq!(register_index(invalid), None, "{invalid}");
        }
        assert_eq!(err("ld.l", "$r0,0(bad)"), ErrorKind::InvalidOperand);
        assert_eq!(err("ld.l", "$r0,0($r1"), ErrorKind::InvalidOperand);
        let mut module = AsmModule::from_target_spec(TargetSpec::moxie());
        assert!(parse_memory(&mut module, "bad)").is_ok_and(|value| value.is_none()));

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
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0x80000000000000000000000000000000",
            "0xgg",
            "0b2",
            "0o8",
            "09",
            "bad",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }

        assert_eq!(err("not_an_instruction", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("mov", "$r0"), ErrorKind::OperandCount);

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
}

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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// Classification of errors produced while parsing or encoding MMIX GAS instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The instruction mnemonic is unknown or not supported by this adapter.
    UnknownMnemonic,
    /// An operand has invalid syntax for the MMIX GAS dialect.
    InvalidOperand,
    /// The instruction received the wrong number of operands.
    OperandCount,
    /// An immediate operand exceeds the encodable range for this instruction.
    ImmediateOutOfRange,
    /// The mnemonic and operand combination is not a supported instruction form.
    UnsupportedForm,
    /// The underlying `stratum_asm_mmix` backend rejected the instruction.
    Backend,
}

impl ErrorKind {
    /// Returns a static diagnostic message describing this error kind.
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

/// Error returned when parsing or encoding an MMIX GAS instruction fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}
impl Error {
    /// Creates a new error with the given [`ErrorKind`].
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }
    /// Returns the [`ErrorKind`] classifying this failure.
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

/// Convenience result alias for `stratum_gas_mmix` operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes one MMIX GNU-syntax instruction.
///
/// # Errors
///
/// Returns an error when the mnemonic is unsupported, operands do not match the
/// GNU-syntax forms modeled by this adapter, an immediate is out of range, or
/// backend encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
    let mnemonic_text = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let mnemonic = module.intern(&mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_mmix::backend().encode_instruction(&module, &instruction)?)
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
    operands.split(',').map(str::trim).collect()
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand == "." {
        return Ok(Operand::Immediate(Expr::Integer(0)));
    }
    if let Some(index) = register_index(operand) {
        return Ok(Operand::Register(Register {
            name: module.intern(operand)?,
            class: Some(module.intern("gpr")?),
            index: Some(u16::from(index)),
        }));
    }
    if let Some(index) = special_register(operand) {
        let kind = module.intern("special_register")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: vec![Operand::Immediate(Expr::Integer(i128::from(index)))],
        });
    }
    if let Some(index) = rounding_mode(operand) {
        let kind = module.intern("rounding_mode")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: vec![Operand::Immediate(Expr::Integer(i128::from(index)))],
        });
    }
    Ok(Operand::Immediate(Expr::Integer(parse_integer(operand)?)))
}

fn register_index(operand: &str) -> Option<u8> {
    operand.trim().strip_prefix('$')?.parse::<u8>().ok()
}
fn special_register(name: &str) -> Option<u8> {
    Some(match name.strip_prefix(':').unwrap_or(name) {
        "rB" => 0,
        "rD" => 1,
        "rE" => 2,
        "rH" => 3,
        "rJ" => 4,
        "rM" => 5,
        "rR" => 6,
        "rBB" => 7,
        "rC" => 8,
        "rN" => 9,
        "rO" => 10,
        "rS" => 11,
        "rI" => 12,
        "rT" => 13,
        "rTT" => 14,
        "rK" => 15,
        "rQ" => 16,
        "rU" => 17,
        "rV" => 18,
        "rG" => 19,
        "rL" => 20,
        "rA" => 21,
        "rF" => 22,
        "rP" => 23,
        "rW" => 24,
        "rX" => 25,
        "rY" => 26,
        "rZ" => 27,
        "rWW" => 28,
        "rXX" => 29,
        "rYY" => 30,
        "rZZ" => 31,
        _ => return None,
    })
}
fn rounding_mode(name: &str) -> Option<u8> {
    Some(match name {
        "ROUND_CURRENT" => 0,
        "ROUND_OFF" => 1,
        "ROUND_UP" => 2,
        "ROUND_DOWN" => 3,
        "ROUND_NEAR" => 4,
        _ => return None,
    })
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
    let (radix, digits) = if let Some(hex) = raw
        .strip_prefix('#')
        .or_else(|| raw.strip_prefix("0x"))
        .or_else(|| raw.strip_prefix("0X"))
    {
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
        Error, ErrorKind, encode, parse_integer, rounding_mode, special_register, split_operands,
    };
    use alloc::format;
    use core::error::Error as _;
    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
            }
        };
    }
    #[test]
    fn encodes_representative_mmix_forms() {
        assert_eq!(must!(encode("add", "$1,$2,$3")), [0x20, 0x01, 0x02, 0x03]);
        assert_eq!(must!(encode("add", "$1,$2,3")), [0x21, 0x01, 0x02, 0x03]);
        assert_eq!(must!(encode("set", "$4,0x1234")), [0xe3, 0x04, 0x12, 0x34]);
        assert_eq!(must!(encode("set", "$4,#1234")), [0xe3, 0x04, 0x12, 0x34]);
        assert_eq!(must!(encode("get", "$8,rJ")), [0xfe, 0x08, 0x00, 0x04]);
        assert_eq!(must!(encode("put", "rA,9")), [0xf7, 0x15, 0x00, 0x09]);
        assert_eq!(must!(encode("swym", "1,2,3")), [0xfd, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        use alloc::string::String;
        use core::fmt::Write as _;

        let fixture = include_str!("../../../../fixtures/gas/mmix/insn/core.txt");
        let mut count = 0usize;
        for (expected, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            let bytes = encode(mnemonic, operands).unwrap_or_default();
            let mut actual = String::new();
            for byte in bytes {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(&mut actual, "{byte:02x}");
            }
            assert_eq!(actual, expected, "{insn}");
            count += 1;
        }
        assert_eq!(count, 150);
    }
    #[test]
    fn rejects_out_of_range_values() {
        assert!(encode("setl", "$1,0x10000").is_err());
        assert!(encode("sync", "0x1000000").is_err());
        assert!(encode("unknown", "").is_err());
    }

    #[test]
    fn parsing_names_and_error_contract_are_complete() {
        assert_eq!(must!(encode("sync", ".")), [0xfc, 0, 0, 0]);
        assert!(encode("flot", "$1,ROUND_UP,$2").is_ok());
        assert_eq!(split_operands(" 1, , 2 "), ["1", "", "2"]);
        assert_eq!(
            encode("add", "$1,,$2,$3").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        let names = [
            "rB", "rD", "rE", "rH", "rJ", "rM", "rR", "rBB", "rC", "rN", "rO", "rS", "rI", "rT",
            "rTT", "rK", "rQ", "rU", "rV", "rG", "rL", "rA", "rF", "rP", "rW", "rX", "rY", "rZ",
            "rWW", "rXX", "rYY", "rZZ",
        ];
        for (index, name) in names.into_iter().enumerate() {
            assert_eq!(special_register(name), u8::try_from(index).ok());
            assert_eq!(
                special_register(&format!(":{name}")),
                u8::try_from(index).ok()
            );
        }
        assert_eq!(special_register("unknown"), None);
        for (name, index) in [
            ("ROUND_CURRENT", 0),
            ("ROUND_OFF", 1),
            ("ROUND_UP", 2),
            ("ROUND_DOWN", 3),
            ("ROUND_NEAR", 4),
        ] {
            assert_eq!(rounding_mode(name), Some(index));
        }
        assert_eq!(rounding_mode("unknown"), None);

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("#2a", Ok(42)),
            ("-#2a", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0b101010", Ok(42)),
            ("0o52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected);
        }
        for text in ["", "+", "-", "#", "#gg", "0xgg", "0b2", "0o8", "09", "bad"] {
            assert!(parse_integer(text).is_err());
        }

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
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("mode"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownItem, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn rejects_malformed_and_overflowing_integers() {
        for text in ["++1", "0x+1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }
}

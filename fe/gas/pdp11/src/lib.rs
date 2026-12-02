#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod expr;
mod parse;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Classification of errors produced by the PDP-11 GAS frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Unrecognized or empty instruction mnemonic.
    InvalidMnemonic,
    /// Invalid register, addressing mode, or operand count/kind.
    InvalidOperand,
    /// Malformed expression or operand syntax.
    Syntax,
    /// Numeric immediate, branch offset, or displacement out of range.
    OutOfRange,
    /// Construct recognized syntactically but not supported without linking/symbols.
    Unsupported,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMnemonic => f.write_str("invalid mnemonic"),
            Self::InvalidOperand => f.write_str("invalid operand"),
            Self::Syntax => f.write_str("syntax error"),
            Self::OutOfRange => f.write_str("value out of range"),
            Self::Unsupported => f.write_str("unsupported construct"),
        }
    }
}

/// Error returned while parsing or encoding a PDP-11 GAS instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new PDP-11 GAS frontend error with `kind` and `message`.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the error classification.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl core::error::Error for Error {}

impl From<stratum_asm::Error> for Error {
    fn from(err: stratum_asm::Error) -> Self {
        let kind = match err {
            stratum_asm::Error::ValueOutOfRange(_) => ErrorKind::OutOfRange,
            stratum_asm::Error::Unsupported(_) => ErrorKind::Unsupported,
            stratum_asm::Error::Malformed(_) => ErrorKind::InvalidOperand,
            _ => ErrorKind::Syntax,
        };
        Self::new(kind, format!("{err}"))
    }
}

/// Result alias for PDP-11 GAS frontend operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single PDP-11 GAS instruction or `.word`/`.byte` directive assuming `pc = 0`.
///
/// # Errors
/// Returns [`Error`] if `mnemonic` is unknown or `operands` are syntactically invalid or out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode_at(mnemonic, operands, 0)
}

/// Encodes a single PDP-11 GAS instruction or `.word`/`.byte` directive at byte address `pc`.
///
/// # Errors
/// Returns [`Error`] if `mnemonic` is unknown or `operands` are syntactically invalid or out of range.
pub fn encode_at(mnemonic: &str, operands: &str, pc: u16) -> Result<Vec<u8>> {
    parse::encode_at_impl(mnemonic, operands, pc)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use crate::{Error, ErrorKind, encode, encode_at};

    #[test]
    fn unit_smoke_exercises_all_functions_and_closures() {
        // Error helpers, Display, and From<stratum_asm::Error>
        let err_str = Error::new(ErrorKind::Syntax, "bad");
        assert_eq!(err_str.kind(), ErrorKind::Syntax);
        assert_eq!(err_str.message(), "bad");
        assert_eq!(format!("{err_str}"), "syntax error: bad");
        let err_owned = Error::new(ErrorKind::InvalidMnemonic, String::from("nope"));
        assert_eq!(format!("{err_owned}"), "invalid mnemonic: nope");
        assert_eq!(
            Error::from(stratum_asm::Error::Malformed("m")).kind(),
            ErrorKind::InvalidOperand
        );

        // Encoding paths covering all helpers and closures in expr.rs and parse.rs
        assert_eq!(encode("mov", "r0, r1"), Ok(vec![0x01, 0x10]));
        assert_eq!(encode("mov", "(r0), (r1)+"), Ok(vec![0x11, 0x12]));
        assert_eq!(encode("mov", "-(r2), *r3"), Ok(vec![0x8b, 0x18]));
        assert_eq!(
            encode("mov", "4(r4), @r5"),
            Ok(vec![0x0d, 0x1d, 0x04, 0x00])
        );
        assert_eq!(encode("mov", "$'A', sp"), Ok(vec![0xc6, 0x15, 0x41, 0x00]));
        assert_eq!(
            encode("mov", "@$0X10, pc"),
            Ok(vec![0xc7, 0x17, 0x10, 0x00])
        );
        assert_eq!(encode("rts", "r0"), Ok(vec![0x80, 0x00]));
        assert_eq!(encode_at("br", ".+4", 0), Ok(vec![0x01, 0x01]));
        assert_eq!(encode_at("sob", "r0, .-4", 0x10), Ok(vec![0x03, 0x7e]));
        assert_eq!(encode("addf", "fr0, ac1"), Ok(vec![0x40, 0xf4]));
        assert_eq!(encode("spl", "5"), Ok(vec![0x9d, 0x00]));
        assert_eq!(
            encode(".word", "0B101 | 2 ^ 1 & 3, (1 << 2) + (8 >> 1), 2 * 3, -1"),
            Ok(vec![0x07, 0x00, 0x08, 0x00, 0x06, 0x00, 0xff, 0xff])
        );
        assert_eq!(encode(".byte", "1, -1"), Ok(vec![0x01, 0xff]));

        // Error closures in expr.rs and parse.rs
        assert_eq!(
            encode(".word", "09").err().as_ref().map(Error::kind),
            Some(ErrorKind::Syntax)
        );
        assert_eq!(
            encode(".word", "1 << -1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OutOfRange)
        );
        assert_eq!(
            encode(".word", "1 >> -1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OutOfRange)
        );
        assert_eq!(
            encode("mov", "(pc)+, r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Syntax)
        );
        assert_eq!(
            encode("spl", "-1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OutOfRange)
        );
    }
}

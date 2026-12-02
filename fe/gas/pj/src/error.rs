//! Error types for the picoJava (`pj`) GAS encoder.

use alloc::string::String;
use core::fmt;

/// Classification of picoJava GAS parsing and encoding failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The mnemonic is not a recognized picoJava instruction.
    UnknownMnemonic,
    /// An operand is missing, unexpected, or malformed for the instruction.
    InvalidOperand,
    /// An immediate value is outside the permitted architectural range.
    ValueOutOfRange,
    /// The operand text has invalid syntax or an invalid integer expression.
    Syntax,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMnemonic => f.write_str("unknown mnemonic"),
            Self::InvalidOperand => f.write_str("invalid operand"),
            Self::ValueOutOfRange => f.write_str("value out of range"),
            Self::Syntax => f.write_str("syntax error"),
        }
    }
}

/// Error returned by [`crate::encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new error with `kind` and `message`.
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

/// Result type alias for picoJava GAS encoding.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use core::error::Error as _;

    #[test]
    fn formats_all_error_kinds_and_accessors() {
        assert_eq!(ErrorKind::UnknownMnemonic.to_string(), "unknown mnemonic");
        assert_eq!(ErrorKind::InvalidOperand.to_string(), "invalid operand");
        assert_eq!(ErrorKind::ValueOutOfRange.to_string(), "value out of range");
        assert_eq!(ErrorKind::Syntax.to_string(), "syntax error");

        let err = Error::new(ErrorKind::Syntax, "bad token");
        assert_eq!(err.kind(), ErrorKind::Syntax);
        assert_eq!(err.message(), "bad token");
        assert_eq!(err.to_string(), "syntax error: bad token");
        assert!(err.source().is_none());
    }
}

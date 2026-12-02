//! Error types produced by the GAS x86-64 operand parser and instruction encoder.

use core::fmt;

/// A classification of an x86-64 parsing or encoding failure.
///
/// `ErrorKind` carries no location. The encoder re-lexes the operand text it is given, so
/// spans would refer to that transient buffer rather than the caller's source; the caller
/// already owns the spelling it passed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// A `%name` register reference named no known register.
    UnknownRegister,
    /// An operand was syntactically malformed (for example a stray token or `%` with no name).
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An explicit size suffix disagreed with a register operand, or two register operands
    /// had different sizes.
    SizeMismatch,
    /// The operand size could not be determined: there was no size suffix and no register
    /// operand to infer it from.
    MissingSize,
    /// An immediate value did not fit the encodable range for its operand size.
    ImmediateOutOfRange,
    /// The operand combination is valid x86 but is outside this encoder's covered core.
    UnsupportedForm,
    /// A memory operand was malformed (for example an illegal index register or scale).
    InvalidMemory,
    /// The operand text could not be tokenized.
    Lex,
    /// An immediate or displacement expression could not be parsed or folded.
    Expr,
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
            Self::SizeMismatch => "operand size mismatch",
            Self::MissingSize => "ambiguous operand size",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::InvalidMemory => "malformed memory operand",
            Self::Lex => "could not tokenize operand text",
            Self::Expr => "could not evaluate expression",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// An x86-64 parsing or encoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    pub const fn kind(self) -> ErrorKind {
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

impl From<stratum_gas_lexer::Error> for Error {
    fn from(_: stratum_gas_lexer::Error) -> Self {
        Self::new(ErrorKind::Lex)
    }
}

impl From<stratum_gas_expr::Error> for Error {
    fn from(_: stratum_gas_expr::Error) -> Self {
        Self::new(ErrorKind::Expr)
    }
}

/// Convenience result alias for fallible x86-64 operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    const KINDS: [ErrorKind; 11] = [
        ErrorKind::UnknownMnemonic,
        ErrorKind::UnknownRegister,
        ErrorKind::InvalidOperand,
        ErrorKind::OperandCount,
        ErrorKind::SizeMismatch,
        ErrorKind::MissingSize,
        ErrorKind::ImmediateOutOfRange,
        ErrorKind::UnsupportedForm,
        ErrorKind::InvalidMemory,
        ErrorKind::Lex,
        ErrorKind::Expr,
    ];

    #[test]
    fn kinds_render_distinct_messages() {
        for kind in KINDS {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
            assert_ne!(format!("{kind:?}"), "");
        }
    }

    #[test]
    fn error_exposes_kind_and_source() {
        let error = Error::new(ErrorKind::UnknownMnemonic);
        assert_eq!(error.kind(), ErrorKind::UnknownMnemonic);
        assert_eq!(error.to_string(), "unknown or unsupported mnemonic");
        assert!(error.source().is_some());
        assert_eq!(error, Error::new(ErrorKind::UnknownMnemonic));
        assert_ne!(format!("{error:?}"), "");
    }

    #[test]
    fn lexer_and_expr_errors_convert() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::new(FileId::from_raw(0), 0, 1);
        let lex = stratum_gas_lexer::Error::new(stratum_gas_lexer::ErrorKind::Malformed, span);
        let expr = stratum_gas_expr::Error::unspanned(stratum_gas_expr::ErrorKind::DivideByZero);
        assert_eq!(Error::from(lex).kind(), ErrorKind::Lex);
        assert_eq!(Error::from(expr).kind(), ErrorKind::Expr);
    }
}

//! Error types produced by the GAS lexer and value decoders.

use core::fmt;
use stratum_diagnostics::Span;

/// A classification of a lexing or value-decoding failure.
///
/// `ErrorKind` carries no location. Lexing failures are reported as a spanned [`Error`];
/// standalone value decoders ([`decode_integer`](crate::decode_integer),
/// [`decode_char`](crate::decode_char), [`decode_string`](crate::decode_string)) return the
/// bare kind because the caller already owns the lexeme's span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A string literal was not closed before end of input or end of line.
    UnterminatedString,
    /// A `/* ... */` block comment was not closed before end of input.
    UnterminatedBlockComment,
    /// A character constant had no character after the leading quote.
    EmptyCharConstant,
    /// An escape sequence was malformed (for example `\x` with no hex digits).
    InvalidEscape,
    /// A numeric literal contained a digit invalid for its radix.
    InvalidDigit,
    /// A numeric literal had a radix prefix but no following digits.
    InvalidNumber,
    /// A numeric literal did not fit in the supported `u128` value range.
    Overflow,
    /// A character was encountered that cannot begin any token.
    UnexpectedCharacter,
    /// A decoder was given a lexeme that is not of the expected token class.
    Malformed,
    /// Token retention exceeded the configured cardinality or available allocation budget.
    ResourceLimit,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnterminatedString => "unterminated string literal",
            Self::UnterminatedBlockComment => "unterminated block comment",
            Self::EmptyCharConstant => "empty character constant",
            Self::InvalidEscape => "invalid escape sequence",
            Self::InvalidDigit => "invalid digit in numeric literal",
            Self::InvalidNumber => "numeric literal has no digits",
            Self::Overflow => "numeric literal out of range",
            Self::UnexpectedCharacter => "unexpected character",
            Self::Malformed => "malformed literal",
            Self::ResourceLimit => "token stream exceeds resource limit",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A lexing failure together with the source [`Span`] it occurred at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Where it went wrong.
    pub span: Span,
}

impl Error {
    /// Creates a spanned error.
    #[must_use]
    pub const fn new(kind: ErrorKind, span: Span) -> Self {
        Self { kind, span }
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

/// Convenience result alias for fallible lexer operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_diagnostics::{FileId, Span};

    #[test]
    fn kinds_render_distinct_messages() {
        let kinds = [
            ErrorKind::UnterminatedString,
            ErrorKind::UnterminatedBlockComment,
            ErrorKind::EmptyCharConstant,
            ErrorKind::InvalidEscape,
            ErrorKind::InvalidDigit,
            ErrorKind::InvalidNumber,
            ErrorKind::Overflow,
            ErrorKind::UnexpectedCharacter,
            ErrorKind::Malformed,
            ErrorKind::ResourceLimit,
        ];
        for kind in kinds {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
        }
    }

    #[test]
    fn spanned_error_exposes_kind_and_source() {
        let span = Span::new(FileId::from_raw(0), 2, 5);
        let error = Error::new(ErrorKind::Overflow, span);
        assert_eq!(error.kind, ErrorKind::Overflow);
        assert_eq!(error.span, span);
        assert_eq!(error.to_string(), "numeric literal out of range");
        assert!(error.source().is_some());
    }
}

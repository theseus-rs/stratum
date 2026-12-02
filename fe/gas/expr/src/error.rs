//! Error types produced by the GAS expression parser and evaluator.

use core::fmt;
use stratum_diagnostics::Span;
use stratum_gas_lexer::ErrorKind as LexErrorKind;

/// A classification of an expression parsing or non-recoverable evaluation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A primary expression was expected but the input held something else (or nothing).
    ExpectedExpression,
    /// A `(` sub-expression was not closed by a matching `)`.
    UnclosedParen,
    /// A `@` relocation operator was not followed by a modifier name.
    MissingRelocName,
    /// Parsing exceeded the expression nesting or work limit.
    ExpressionTooComplex,
    /// A numeric literal had a radix prefix but no following digits.
    InvalidNumber,
    /// A numeric literal contained a digit invalid for its radix.
    InvalidDigit,
    /// A literal did not fit in the supported value range.
    Overflow,
    /// A character constant contained a malformed escape sequence.
    InvalidEscape,
    /// A character constant had no character after the leading quote.
    EmptyCharConstant,
    /// A character constant was malformed.
    MalformedChar,
    /// A caller promoted a recoverable division-by-zero warning to an error.
    DivideByZero,
    /// A caller promoted a recoverable remainder-by-zero warning to an error.
    RemainderByZero,
    /// An operation attempted to combine section-relative values from different sections.
    DifferentSections,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::ExpectedExpression => "expected an expression",
            Self::UnclosedParen => "unclosed parenthesis in expression",
            Self::MissingRelocName => "missing relocation name after '@'",
            Self::ExpressionTooComplex => "expression exceeds parser complexity limit",
            Self::InvalidNumber => "numeric literal has no digits",
            Self::InvalidDigit => "invalid digit in numeric literal",
            Self::Overflow => "numeric literal out of range",
            Self::InvalidEscape => "invalid escape sequence",
            Self::EmptyCharConstant => "empty character constant",
            Self::MalformedChar => "malformed character constant",
            Self::DivideByZero => "division by zero",
            Self::RemainderByZero => "remainder by zero",
            Self::DifferentSections => "operation combines symbols in different segments",
        }
    }

    /// Maps a lexer value-decoding error kind onto the matching expression error kind.
    pub(crate) const fn from_lexer(kind: LexErrorKind) -> Self {
        match kind {
            LexErrorKind::InvalidNumber => Self::InvalidNumber,
            LexErrorKind::InvalidDigit => Self::InvalidDigit,
            LexErrorKind::Overflow => Self::Overflow,
            LexErrorKind::InvalidEscape => Self::InvalidEscape,
            LexErrorKind::EmptyCharConstant => Self::EmptyCharConstant,
            _ => Self::MalformedChar,
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// An expression failure together with the source [`Span`] it occurred at, when known.
///
/// Parsing failures always carry a span. A caller-promoted evaluation warning may have no span
/// because the expression tree does not record one for arithmetic nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Where it went wrong, if a location is available.
    pub span: Option<Span>,
}

impl Error {
    /// Creates a spanned error.
    #[must_use]
    pub const fn new(kind: ErrorKind, span: Span) -> Self {
        Self {
            kind,
            span: Some(span),
        }
    }

    /// Creates an error with no associated location.
    #[must_use]
    pub const fn unspanned(kind: ErrorKind) -> Self {
        Self { kind, span: None }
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

/// Convenience result alias for fallible expression operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_lexer::ErrorKind as LexErrorKind;

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 1, 4)
    }

    #[test]
    fn kinds_render_distinct_messages() {
        let kinds = [
            ErrorKind::ExpectedExpression,
            ErrorKind::UnclosedParen,
            ErrorKind::MissingRelocName,
            ErrorKind::ExpressionTooComplex,
            ErrorKind::InvalidNumber,
            ErrorKind::InvalidDigit,
            ErrorKind::Overflow,
            ErrorKind::InvalidEscape,
            ErrorKind::EmptyCharConstant,
            ErrorKind::MalformedChar,
            ErrorKind::DivideByZero,
            ErrorKind::RemainderByZero,
            ErrorKind::DifferentSections,
        ];
        for kind in kinds {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
        }
    }

    #[test]
    fn from_lexer_maps_every_decoder_kind() {
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::InvalidNumber),
            ErrorKind::InvalidNumber
        );
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::InvalidDigit),
            ErrorKind::InvalidDigit
        );
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::Overflow),
            ErrorKind::Overflow
        );
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::InvalidEscape),
            ErrorKind::InvalidEscape
        );
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::EmptyCharConstant),
            ErrorKind::EmptyCharConstant
        );
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::Malformed),
            ErrorKind::MalformedChar
        );
        // The wildcard arm maps any other lexer kind to a malformed character constant.
        assert_eq!(
            ErrorKind::from_lexer(LexErrorKind::UnterminatedString),
            ErrorKind::MalformedChar
        );
    }

    #[test]
    fn spanned_error_exposes_kind_and_source() {
        let error = Error::new(ErrorKind::UnclosedParen, span());
        assert_eq!(error.kind, ErrorKind::UnclosedParen);
        assert_eq!(error.span, Some(span()));
        assert_eq!(error.to_string(), "unclosed parenthesis in expression");
        assert!(error.source().is_some());
    }

    #[test]
    fn unspanned_error_has_no_location() {
        let error = Error::unspanned(ErrorKind::DivideByZero);
        assert_eq!(error.span, None);
        assert_eq!(error.to_string(), "division by zero");
        assert!(error.source().is_some());
    }
}

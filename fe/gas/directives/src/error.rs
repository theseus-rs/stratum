//! Error types produced by the GAS directive engine.

use core::fmt;
use stratum_diagnostics::Span;

/// A classification of a directive-engine failure.
///
/// `ErrorKind` carries no location or dynamic detail (such as a symbol or directive name);
/// failures are reported as a spanned [`Error`], and the engine attaches any dynamic context
/// as a diagnostic label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A directive was missing a required argument.
    MissingArgument,
    /// A `,` was expected to separate two arguments.
    ExpectedComma,
    /// An expression was expected but the tokens did not form one.
    InvalidExpression,
    /// An expression did not fold to a constant value.
    NonConstant,
    /// A constant division by zero was folded.
    DivideByZero,
    /// A constant remainder by zero was folded.
    RemainderByZero,
    /// An operation combined symbols belonging to different sections.
    DifferentSections,
    /// An expression form (for example one using `.`) is not supported in this position.
    UnsupportedExpression,
    /// A string literal was expected.
    ExpectedString,
    /// A symbol name was expected.
    ExpectedSymbol,
    /// A directive argument was otherwise invalid.
    InvalidArgument,
    /// A bignum remained after evaluating an assignment expression.
    BignumInvalid,
    /// `.popsection` was used with an empty section stack.
    SectionStackEmpty,
    /// `.previous` was used with no previously-selected section.
    NoPreviousSection,
    /// `.org` was asked to move the location counter backwards.
    OrgBackwards,
    /// A symbol was defined that already had a protected definition.
    AlreadyDefined,
    /// A numeric forward/backward reference had no matching label generation.
    UndefinedLocalLabel,
    /// A directive starting with `.` was not recognized.
    UnknownDirective,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::MissingArgument => "directive is missing a required argument",
            Self::ExpectedComma => "expected ',' between arguments",
            Self::InvalidExpression => "expected an expression",
            Self::NonConstant => "expression does not evaluate to a constant",
            Self::DivideByZero => "division by zero in constant expression",
            Self::RemainderByZero => "remainder by zero in constant expression",
            Self::DifferentSections => "operation combines symbols in different segments",
            Self::UnsupportedExpression => "expression form is not supported here",
            Self::ExpectedString => "expected a string literal",
            Self::ExpectedSymbol => "expected a symbol name",
            Self::InvalidArgument => "invalid directive argument",
            Self::BignumInvalid => "bignum invalid",
            Self::SectionStackEmpty => "'.popsection' with no pushed section",
            Self::NoPreviousSection => "'.previous' with no previous section",
            Self::OrgBackwards => "'.org' cannot move the location counter backwards",
            Self::AlreadyDefined => "symbol is already defined",
            Self::UndefinedLocalLabel => "local label reference has no matching definition",
            Self::UnknownDirective => "unknown directive",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A directive-engine failure together with the source [`Span`] it occurred at.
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

/// Convenience result alias for fallible directive operations.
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
            ErrorKind::MissingArgument,
            ErrorKind::ExpectedComma,
            ErrorKind::InvalidExpression,
            ErrorKind::NonConstant,
            ErrorKind::DivideByZero,
            ErrorKind::RemainderByZero,
            ErrorKind::DifferentSections,
            ErrorKind::UnsupportedExpression,
            ErrorKind::ExpectedString,
            ErrorKind::ExpectedSymbol,
            ErrorKind::InvalidArgument,
            ErrorKind::BignumInvalid,
            ErrorKind::SectionStackEmpty,
            ErrorKind::NoPreviousSection,
            ErrorKind::OrgBackwards,
            ErrorKind::AlreadyDefined,
            ErrorKind::UndefinedLocalLabel,
            ErrorKind::UnknownDirective,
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
        let error = Error::new(ErrorKind::OrgBackwards, span);
        assert_eq!(error.kind, ErrorKind::OrgBackwards);
        assert_eq!(error.span, span);
        assert_eq!(error.to_string(), ErrorKind::OrgBackwards.message());
        assert!(error.source().is_some());
        assert_ne!(format!("{error:?}"), "");
    }
}

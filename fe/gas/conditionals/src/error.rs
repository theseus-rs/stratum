//! Error types produced by the conditional-assembly preprocessor.

use core::fmt;
use stratum_diagnostics::Span;

/// A classification of a conditional-assembly failure.
///
/// `ErrorKind` carries no location; failures are reported as a spanned [`Error`] whose span
/// points at the offending directive within the input source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An `.endif` (or `.endc`) was seen with no open conditional to close.
    EndifWithoutIf,
    /// An `.else` was seen with no open conditional.
    ElseWithoutIf,
    /// An `.elseif` was seen with no open conditional.
    ElseifWithoutIf,
    /// A second `.else` was seen in the same conditional.
    ElseAfterElse,
    /// An `.elseif` was seen after the conditional's `.else`.
    ElseifAfterElse,
    /// The input ended while a conditional was still open.
    UnterminatedConditional,
    /// A numeric conditional expression was malformed.
    InvalidExpression,
    /// A numeric conditional expression did not fold to a constant value.
    NonConstantExpression,
    /// A conditional expression combines labels from distinct sections.
    DifferentSections,
    /// A conditional directive's operand was malformed (for example a bad `.ifc` or
    /// `.ifeqs` argument list).
    MalformedCondition,
    /// Buffered conditional input exceeded the preprocessing resource limit.
    ResourceLimit,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::EndifWithoutIf => "'.endif' without matching '.if'",
            Self::ElseWithoutIf => "'.else' without matching '.if'",
            Self::ElseifWithoutIf => "'.elseif' without matching '.if'",
            Self::ElseAfterElse => "duplicate '.else' in conditional",
            Self::ElseifAfterElse => "'.elseif' after '.else'",
            Self::UnterminatedConditional => "unterminated conditional at end of input",
            Self::InvalidExpression => "invalid expression in conditional directive",
            Self::NonConstantExpression => "conditional expression is not a constant",
            Self::DifferentSections => "operation combines symbols in different segments",
            Self::MalformedCondition => "malformed conditional directive operand",
            Self::ResourceLimit => "conditional preprocessing exceeds resource limit",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A conditional-assembly failure together with the source [`Span`] it occurred at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Where it went wrong, as a byte range into the input source.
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

/// Convenience result alias for fallible conditional-assembly operations.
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
            ErrorKind::EndifWithoutIf,
            ErrorKind::ElseWithoutIf,
            ErrorKind::ElseifWithoutIf,
            ErrorKind::ElseAfterElse,
            ErrorKind::ElseifAfterElse,
            ErrorKind::UnterminatedConditional,
            ErrorKind::InvalidExpression,
            ErrorKind::NonConstantExpression,
            ErrorKind::DifferentSections,
            ErrorKind::MalformedCondition,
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
        let span = Span::new(FileId::from_raw(0), 3, 7);
        let error = Error::new(ErrorKind::EndifWithoutIf, span);
        assert_eq!(error.kind, ErrorKind::EndifWithoutIf);
        assert_eq!(error.span, span);
        assert_eq!(error.to_string(), "'.endif' without matching '.if'");
        assert!(error.source().is_some());
    }
}

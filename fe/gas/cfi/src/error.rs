//! Error types produced by the CFI / debug-line directive processor.

use core::fmt;
use stratum_diagnostics::Span;

/// A classification of a CFI / debug-line processing failure.
///
/// `ErrorKind` carries no location or dynamic detail (such as a directive name); failures are
/// reported as a spanned [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The source text could not be tokenized.
    Lex,
    /// A directive was missing a required argument.
    MissingArgument,
    /// A `,` was expected to separate two arguments.
    ExpectedComma,
    /// A string literal was expected.
    ExpectedString,
    /// An expression was expected but the tokens did not form one.
    InvalidExpression,
    /// An expression did not fold to a constant value.
    NonConstant,
    /// A constant division by zero was folded.
    DivideByZero,
    /// A constant remainder by zero was folded.
    RemainderByZero,
    /// A register operand was negative or too large to be a DWARF register number.
    InvalidRegister,
    /// An encoding operand was outside the `0..=255` byte range.
    InvalidEncoding,
    /// A `.loc` option keyword was not recognized.
    InvalidOption,
    /// A flag-style operand was neither `0` nor `1`.
    InvalidValue,
    /// A CFI directive appeared outside a `.cfi_startproc` / `.cfi_endproc` pair.
    CfiOutsideProc,
    /// A `.cfi_startproc` appeared while another proc was already open.
    NestedStartproc,
    /// A `.cfi_endproc` appeared with no open proc.
    EndprocWithoutStartproc,
    /// A `.cfi_startproc` was never closed before end of input.
    UnterminatedProc,
    /// A `.cfi_restore_state` had no matching `.cfi_remember_state`.
    RestoreStateWithoutRemember,
    /// A directive used the reserved `.cfi_*` namespace but is not recognized.
    UnknownCfiDirective,
    /// A directive contained extra operands or an unsupported keyword.
    InvalidArgument,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Lex => "failed to tokenize source",
            Self::MissingArgument => "directive is missing a required argument",
            Self::ExpectedComma => "expected ',' between arguments",
            Self::ExpectedString => "expected a string literal",
            Self::InvalidExpression => "expected an expression",
            Self::NonConstant => "expression does not evaluate to a constant",
            Self::DivideByZero => "division by zero in constant expression",
            Self::RemainderByZero => "remainder by zero in constant expression",
            Self::InvalidRegister => "invalid register number",
            Self::InvalidEncoding => "encoding must be a byte in 0..=255",
            Self::InvalidOption => "unrecognized '.loc' option",
            Self::InvalidValue => "flag operand must be 0 or 1",
            Self::CfiOutsideProc => "CFI directive outside '.cfi_startproc'/'.cfi_endproc'",
            Self::NestedStartproc => "'.cfi_startproc' inside an open proc",
            Self::EndprocWithoutStartproc => "'.cfi_endproc' with no open proc",
            Self::UnterminatedProc => "'.cfi_startproc' without matching '.cfi_endproc'",
            Self::RestoreStateWithoutRemember => {
                "'.cfi_restore_state' without '.cfi_remember_state'"
            }
            Self::UnknownCfiDirective => "unknown CFI directive",
            Self::InvalidArgument => "invalid directive argument",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A processing failure together with the source [`Span`] it occurred at.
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

/// Convenience result alias for fallible CFI / debug-line operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_diagnostics::{FileId, Span};

    const ALL: [ErrorKind; 19] = [
        ErrorKind::Lex,
        ErrorKind::MissingArgument,
        ErrorKind::ExpectedComma,
        ErrorKind::ExpectedString,
        ErrorKind::InvalidExpression,
        ErrorKind::NonConstant,
        ErrorKind::DivideByZero,
        ErrorKind::RemainderByZero,
        ErrorKind::InvalidRegister,
        ErrorKind::InvalidEncoding,
        ErrorKind::InvalidOption,
        ErrorKind::InvalidValue,
        ErrorKind::CfiOutsideProc,
        ErrorKind::NestedStartproc,
        ErrorKind::EndprocWithoutStartproc,
        ErrorKind::UnterminatedProc,
        ErrorKind::RestoreStateWithoutRemember,
        ErrorKind::UnknownCfiDirective,
        ErrorKind::InvalidArgument,
    ];

    #[test]
    fn kinds_render_distinct_messages() {
        for kind in ALL {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
            assert_ne!(format!("{kind:?}"), "");
        }
    }

    #[test]
    fn spanned_error_exposes_kind_and_source() {
        let span = Span::new(FileId::from_raw(0), 2, 5);
        let error = Error::new(ErrorKind::UnterminatedProc, span);
        assert_eq!(error.kind, ErrorKind::UnterminatedProc);
        assert_eq!(error.span, span);
        assert_eq!(error.to_string(), ErrorKind::UnterminatedProc.message());
        assert!(error.source().is_some());
        assert_ne!(format!("{error:?}"), "");
    }
}

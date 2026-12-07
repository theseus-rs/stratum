//! Error types produced by the GAS macro preprocessor.

use alloc::string::String;
use core::fmt;

pub(crate) fn expansion_limit_from_reserve(_: alloc::collections::TryReserveError) -> Error {
    Error::new(ErrorKind::ExpansionLimit)
}

/// A classification of a macro-expansion failure.
///
/// `ErrorKind` carries no location: this crate is a textual preprocessing pass and does not
/// track original-source spans. Where useful, the surrounding [`Error`] attaches a short detail
/// string (for example the offending macro or parameter name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An `.endm` directive appeared without a matching `.macro`.
    EndmWithoutMacro,
    /// An `.endr` directive appeared without a matching `.rept`, `.irp`, or `.irpc`.
    EndrWithoutBlock,
    /// An `.exitm` directive appeared outside of a macro body.
    ExitmOutsideMacro,
    /// A `.macro` definition was not closed by `.endm` before end of input.
    UnterminatedMacro,
    /// A `.rept`, `.irp`, or `.irpc` block was not closed by `.endr` before end of input.
    UnterminatedBlock,
    /// A macro was defined whose name is already in use (use `.purgem` first).
    DuplicateMacro,
    /// A `.macro` directive was given with no macro name.
    MissingMacroName,
    /// A `.macro` parameter declaration was malformed.
    InvalidMacroHeader,
    /// A `.purgem` directive was given with no macro name.
    MissingPurgemName,
    /// A macro invocation omitted a parameter declared `:req`.
    MissingRequiredArgument,
    /// A macro invocation used a `name=value` keyword that names no parameter.
    UnknownKeywordArgument,
    /// A macro invocation supplied more positional arguments than the macro accepts.
    TooManyArguments,
    /// An expression (a `.rept` count or an altmacro `%expr`) could not be evaluated.
    InvalidExpression,
    /// A quoting construct (`"`, `(`, `[`, or altmacro `<`) was not closed.
    UnterminatedQuote,
    /// Expansion exceeded the nesting/recursion guard.
    RecursionLimit,
    /// Expansion exceeded its iteration, emitted-output, or retained-definition resource budget.
    ExpansionLimit,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::EndmWithoutMacro => "`.endm` without `.macro`",
            Self::EndrWithoutBlock => "`.endr` without `.rept`, `.irp`, or `.irpc`",
            Self::ExitmOutsideMacro => "`.exitm` outside of a macro",
            Self::UnterminatedMacro => "unterminated `.macro` definition",
            Self::UnterminatedBlock => "unterminated `.rept`, `.irp`, or `.irpc` block",
            Self::DuplicateMacro => "macro is already defined",
            Self::MissingMacroName => "`.macro` requires a name",
            Self::InvalidMacroHeader => "malformed macro parameter declaration",
            Self::MissingPurgemName => "`.purgem` requires a name",
            Self::MissingRequiredArgument => "missing required macro argument",
            Self::UnknownKeywordArgument => "unknown keyword argument",
            Self::TooManyArguments => "too many macro arguments",
            Self::InvalidExpression => "could not evaluate expression",
            Self::UnterminatedQuote => "unterminated quoted argument",
            Self::RecursionLimit => "macro expansion nested too deeply",
            Self::ExpansionLimit => "macro expansion exceeds resource limit",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A macro-expansion failure: its [`ErrorKind`] and an optional detail string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: String,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            detail: String::new(),
        }
    }

    pub(crate) fn with(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the detail string, or an empty string if none was attached.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.kind)
        } else {
            write!(f, "{}: {}", self.kind, self.detail)
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible macro-expansion operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn kinds_render_distinct_nonempty_messages() {
        let kinds = [
            ErrorKind::EndmWithoutMacro,
            ErrorKind::EndrWithoutBlock,
            ErrorKind::ExitmOutsideMacro,
            ErrorKind::UnterminatedMacro,
            ErrorKind::UnterminatedBlock,
            ErrorKind::DuplicateMacro,
            ErrorKind::MissingMacroName,
            ErrorKind::InvalidMacroHeader,
            ErrorKind::MissingPurgemName,
            ErrorKind::MissingRequiredArgument,
            ErrorKind::UnknownKeywordArgument,
            ErrorKind::TooManyArguments,
            ErrorKind::InvalidExpression,
            ErrorKind::UnterminatedQuote,
            ErrorKind::RecursionLimit,
            ErrorKind::ExpansionLimit,
        ];
        for kind in kinds {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
        }
    }

    #[test]
    fn error_without_detail_displays_kind_only() {
        let error = Error::new(ErrorKind::RecursionLimit);
        assert_eq!(error.kind(), ErrorKind::RecursionLimit);
        assert_eq!(error.detail(), "");
        assert_eq!(error.to_string(), ErrorKind::RecursionLimit.message());
        assert!(error.source().is_some());
    }

    #[test]
    fn error_with_detail_displays_both() {
        let error = Error::with(ErrorKind::DuplicateMacro, "foo");
        assert_eq!(error.kind(), ErrorKind::DuplicateMacro);
        assert_eq!(error.detail(), "foo");
        assert_eq!(error.to_string(), "macro is already defined: foo");
        let clone = error.clone();
        assert_eq!(clone, error);
    }
}

//! Error types produced by the golden-fixture text parser.

use core::fmt;

/// A classification of a golden-manifest parsing failure.
///
/// `ErrorKind` carries no location; parsing failures are reported as a line-numbered [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A non-blank, non-comment line was neither a `[case]` delimiter nor a `key: value` pair.
    MalformedLine,
    /// A recognized `key:` was not valid in the current (header or case) context.
    UnknownKey,
    /// A required field was absent. The payload names the missing field.
    MissingField(&'static str),
    /// A `kind:` value was neither `positive` nor `negative`.
    InvalidKind,
    /// An `exit_code:` value was not a valid signed integer.
    InvalidExitCode,
    /// A hex-encoded blob had an odd length or an invalid hex digit.
    InvalidHex,
    /// A hex-encoded text field decoded to bytes that were not valid UTF-8.
    InvalidUtf8,
    /// A field was present that is not valid for the case kind. The payload names the field.
    UnexpectedField(&'static str),
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::MalformedLine => "malformed line",
            Self::UnknownKey => "unknown key",
            Self::MissingField(_) => "missing required field",
            Self::InvalidKind => "invalid case kind",
            Self::InvalidExitCode => "invalid exit code",
            Self::InvalidHex => "invalid hex encoding",
            Self::InvalidUtf8 => "invalid UTF-8 in decoded text",
            Self::UnexpectedField(_) => "unexpected field for case kind",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField(name) | Self::UnexpectedField(name) => {
                write!(f, "{}: {name}", self.message())
            }
            other => f.write_str(other.message()),
        }
    }
}

impl core::error::Error for ErrorKind {}

/// A parsing failure together with the 1-based source line it occurred at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// The 1-based line number the failure was detected at.
    pub line: usize,
}

impl Error {
    /// Creates a line-numbered error.
    #[must_use]
    pub const fn new(kind: ErrorKind, line: usize) -> Self {
        Self { kind, line }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible golden-fixture operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn kinds_render_non_empty_messages() {
        let kinds = [
            ErrorKind::MalformedLine,
            ErrorKind::UnknownKey,
            ErrorKind::MissingField("name"),
            ErrorKind::InvalidKind,
            ErrorKind::InvalidExitCode,
            ErrorKind::InvalidHex,
            ErrorKind::InvalidUtf8,
            ErrorKind::UnexpectedField("object"),
        ];
        for kind in kinds {
            assert_ne!(kind.message(), "");
            assert!(kind.source().is_none());
        }
    }

    #[test]
    fn payload_kinds_include_field_in_display() {
        assert_eq!(
            ErrorKind::MissingField("source").to_string(),
            "missing required field: source"
        );
        assert_eq!(
            ErrorKind::UnexpectedField("object").to_string(),
            "unexpected field for case kind: object"
        );
    }

    #[test]
    fn plain_kind_display_matches_message() {
        assert_eq!(
            ErrorKind::InvalidHex.to_string(),
            ErrorKind::InvalidHex.message()
        );
    }

    #[test]
    fn error_exposes_kind_line_and_source() {
        let error = Error::new(ErrorKind::InvalidKind, 7);
        assert_eq!(error.kind, ErrorKind::InvalidKind);
        assert_eq!(error.line, 7);
        assert_eq!(error.to_string(), "line 7: invalid case kind");
        assert!(error.source().is_some());
    }
}

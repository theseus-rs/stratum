//! Error types for the GAS-faithful ELF object writer.

use core::fmt;

/// A classification of an emission failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A value did not fit in the ELF field that must hold it.
    FieldOverflow,
    /// The requested file-backed object exceeds the writer's in-memory output limit.
    OutputTooLarge,
    /// The module references a section, item, or symbol that does not exist.
    DanglingReference,
    /// The module uses a feature this writer does not yet emit.
    Unsupported,
    /// The string or symbol interner rejected a lookup.
    Interner,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::FieldOverflow => "value does not fit in its ELF field",
            Self::OutputTooLarge => "object exceeds the in-memory emission limit",
            Self::DanglingReference => "module references a missing entity",
            Self::Unsupported => "module uses an unsupported emission feature",
            Self::Interner => "symbol interner rejected a lookup",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// An emission failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
}

impl Error {
    /// Creates an error from its kind.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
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

/// Convenience result alias for fallible emission operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn kinds_render_distinct_messages() {
        let kinds = [
            ErrorKind::FieldOverflow,
            ErrorKind::OutputTooLarge,
            ErrorKind::DanglingReference,
            ErrorKind::Unsupported,
            ErrorKind::Interner,
        ];
        for kind in kinds {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
            assert!(kind.source().is_none());
        }
    }

    #[test]
    fn error_exposes_kind_and_source() {
        let error = Error::new(ErrorKind::FieldOverflow);
        assert_eq!(error.kind, ErrorKind::FieldOverflow);
        assert_eq!(error.to_string(), "value does not fit in its ELF field");
        assert!(error.source().is_some());
    }
}

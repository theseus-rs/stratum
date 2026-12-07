//! Error types produced by the GAS symbol table.

use crate::alloc_prelude::*;
use core::fmt;

/// A classification of a symbol-table operation failure.
///
/// `ErrorKind` carries no symbol name; failures are reported as a named [`Error`] so the
/// caller can see which symbol triggered the conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A directive tried to (re)define a symbol that is already defined and is protected
    /// from redefinition. This covers defining a label twice, `.equiv`/`.eqv` on an
    /// already-defined symbol, and `.comm`/`.lcomm` on a symbol that already has a real
    /// definition.
    AlreadyDefined,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::AlreadyDefined => "symbol is already defined",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A symbol-table failure together with the name of the offending symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// The name of the symbol the operation was applied to.
    pub name: String,
}

impl Error {
    /// Creates a named error.
    #[must_use]
    pub fn new(kind: ErrorKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            name: name.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: `{}`", self.kind, self.name)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible symbol-table operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn kind_renders_message() {
        let kind = ErrorKind::AlreadyDefined;
        assert_ne!(kind.message(), "");
        assert_eq!(kind.to_string(), kind.message());
        assert!(kind.source().is_none());
    }

    #[test]
    fn named_error_exposes_kind_and_source() {
        let error = Error::new(ErrorKind::AlreadyDefined, "foo");
        assert_eq!(error.kind, ErrorKind::AlreadyDefined);
        assert_eq!(error.name, "foo");
        assert_eq!(error.to_string(), "symbol is already defined: `foo`");
        assert!(error.source().is_some());
    }

    #[test]
    fn error_is_cloneable_and_comparable() {
        let a = Error::new(ErrorKind::AlreadyDefined, "foo");
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, Error::new(ErrorKind::AlreadyDefined, "bar"));
    }
}

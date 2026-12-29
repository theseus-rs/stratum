//! Error types for [`crate`] storage, verification, parsing, bridging, and interpretation.

use crate::alloc_prelude::*;
use core::fmt;

/// Errors returned by `stratum_mir` operations.
#[derive(Debug)]
pub enum Error {
    /// An underlying arena or interner capacity/resolution error.
    Arena(stratum_arena::Error),
    /// A `stratum_hir` error encountered while bridging.
    Hir(String),
    /// A structural, type, or SSA dominance violation detected by the verifier.
    Verify(String),
    /// A textual MIR syntax or resolution error.
    Parse(String),
    /// An invalid or unsupported lowering/raising construct.
    Bridge(String),
    /// A construct that has no lossless representation in the target IR.
    Unsupported(String),
    /// An invalid optimization pass name or configuration.
    Opt(String),
    /// A runtime trap or fault in the reference MIR interpreter.
    Interp(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(err) => write!(f, "{err}"),
            Self::Hir(msg) => write!(f, "HIR error: {msg}"),
            Self::Verify(msg) => write!(f, "MIR verification error: {msg}"),
            Self::Parse(msg) => write!(f, "MIR parse error: {msg}"),
            Self::Bridge(msg) => write!(f, "MIR bridge error: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported MIR construct: {msg}"),
            Self::Opt(msg) => write!(f, "MIR optimization error: {msg}"),
            Self::Interp(msg) => write!(f, "MIR interpreter trap: {msg}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena(err) => Some(err),
            Self::Hir(_)
            | Self::Verify(_)
            | Self::Parse(_)
            | Self::Bridge(_)
            | Self::Unsupported(_)
            | Self::Opt(_)
            | Self::Interp(_) => None,
        }
    }
}

impl From<stratum_arena::Error> for Error {
    fn from(err: stratum_arena::Error) -> Self {
        Self::Arena(err)
    }
}

impl From<stratum_hir::Error> for Error {
    fn from(err: stratum_hir::Error) -> Self {
        Self::Hir(err.to_string())
    }
}

/// Convenience result alias for `stratum_mir` operations.
pub type Result<T> = core::result::Result<T, Error>;

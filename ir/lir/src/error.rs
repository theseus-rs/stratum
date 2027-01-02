//! Error types for Stratum LIR construction, verification, lowering, allocation, and codegen.

use crate::alloc_prelude::*;
use core::fmt;

/// Result alias for `stratum_lir` operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by LIR operations.
#[derive(Debug)]
pub enum Error {
    /// Underlying arena or string-interner failure.
    Arena(stratum_arena::Error),
    /// Upstream MIR error encountered while lowering or raising.
    Mir(stratum_mir::Error),
    /// Downstream ASM lowering or encoding error.
    Asm(stratum_asm::Error),
    /// Downstream OIR or binary-codec error.
    Oir(stratum_oir::Error),
    /// LIR structural or stage verification failure.
    Verify(String),
    /// Textual LIR parser failure.
    Parse {
        /// One-based source line number.
        line: usize,
        /// Human-readable parse error description.
        message: String,
    },
    /// `MIR <-> LIR` lowering or raising failure.
    Bridge(String),
    /// Register allocation or stack-frame layout failure.
    RegAlloc(String),
    /// Instruction selection or target emission failure.
    Codegen(String),
    /// Reference interpreter runtime trap or error.
    Interp(String),
    /// Construct intentionally not supported by LIR or the selected target.
    Unsupported(&'static str),
}

impl From<stratum_arena::Error> for Error {
    fn from(err: stratum_arena::Error) -> Self {
        Self::Arena(err)
    }
}

impl From<stratum_mir::Error> for Error {
    fn from(err: stratum_mir::Error) -> Self {
        Self::Mir(err)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(err: stratum_asm::Error) -> Self {
        Self::Asm(err)
    }
}

impl From<stratum_oir::Error> for Error {
    fn from(err: stratum_oir::Error) -> Self {
        Self::Oir(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(e) => write!(f, "arena error: {e}"),
            Self::Mir(e) => write!(f, "mir error: {e}"),
            Self::Asm(e) => write!(f, "asm error: {e}"),
            Self::Oir(e) => write!(f, "oir error: {e}"),
            Self::Verify(msg) => write!(f, "lir verification error: {msg}"),
            Self::Parse { line, message } => write!(f, "lir parse error at line {line}: {message}"),
            Self::Bridge(msg) => write!(f, "lir bridge error: {msg}"),
            Self::RegAlloc(msg) => write!(f, "lir register allocation error: {msg}"),
            Self::Codegen(msg) => write!(f, "lir codegen error: {msg}"),
            Self::Interp(msg) => write!(f, "lir interpreter error: {msg}"),
            Self::Unsupported(what) => write!(f, "unsupported lir construct: {what}"),
        }
    }
}

impl core::error::Error for Error {}

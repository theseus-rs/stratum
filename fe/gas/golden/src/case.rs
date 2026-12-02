//! The golden-case data model: a single fixture and its recorded oracle expectations.

use alloc::string::String;
use alloc::vec::Vec;

/// Whether a fixture asserts a successful assembly (with expected object bytes) or a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseKind {
    /// The assembler is expected to succeed and emit a specific object file.
    Positive,
    /// The assembler is expected to fail with a diagnostic.
    Negative,
}

/// The recorded oracle outcome for a [`GoldenCase`].
///
/// The variant mirrors the case's [`CaseKind`]: a [`Positive`](Expectation::Positive) case
/// records the exact emitted object bytes, while a [`Negative`](Expectation::Negative) case
/// records substrings the assembler's `stderr` must contain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expectation {
    /// A successful assembly: the process exit code and the byte-exact object file.
    Positive {
        /// The expected process exit code (normally `0`).
        exit_code: i32,
        /// The byte-exact object file the assembler is expected to emit.
        object: Vec<u8>,
    },
    /// A rejected assembly: the process exit code and required `stderr` substrings.
    Negative {
        /// The expected (non-zero) process exit code.
        exit_code: i32,
        /// Substrings the assembler's `stderr` is required to contain.
        stderr_contains: Vec<String>,
    },
}

/// A single golden fixture: a source input plus the oracle outcome it must reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoldenCase {
    /// A unique, human-readable case name.
    pub name: String,
    /// The target triple the case is assembled for (e.g. `x86_64-linux-gnu`).
    pub target: String,
    /// Flags passed to the assembler (e.g. `--64`).
    pub assembler_flags: Vec<String>,
    /// The `.s` source text fed to the assembler.
    pub source: String,
    /// Whether this is a positive or negative case.
    pub kind: CaseKind,
    /// The recorded oracle expectation.
    pub expected: Expectation,
}

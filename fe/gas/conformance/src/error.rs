//! Line-numbered errors for the `insn-bytes` conformance fixture format.

use crate::alloc_prelude::*;
use core::fmt;

/// A parsing failure in an `insn-bytes` conformance fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConformanceError {
    /// A non-comment row did not contain the required tab separator.
    MissingTab {
        /// 1-based line number in the fixture.
        line: usize,
    },
    /// The row's hex byte field contained an odd number of digits.
    OddHexLength {
        /// 1-based line number in the fixture.
        line: usize,
    },
    /// The row's hex byte field contained a non-hexadecimal digit.
    InvalidHexDigit {
        /// 1-based line number in the fixture.
        line: usize,
        /// The offending non-hex character.
        digit: char,
    },
    /// The row's assembly field was empty or whitespace-only.
    EmptyAssembly {
        /// 1-based line number in the fixture.
        line: usize,
    },
}

impl ConformanceError {
    /// Returns the 1-based source line where the parse error occurred.
    #[must_use]
    pub const fn line(&self) -> usize {
        match self {
            Self::MissingTab { line }
            | Self::OddHexLength { line }
            | Self::InvalidHexDigit { line, .. }
            | Self::EmptyAssembly { line } => *line,
        }
    }

    /// Returns a human-readable description of this parse error.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::MissingTab { line } => {
                format!("line {line}: missing tab separator between hex bytes and assembly")
            }
            Self::OddHexLength { line } => {
                format!("line {line}: hex byte field has an odd number of digits")
            }
            Self::InvalidHexDigit { line, digit } => {
                format!("line {line}: invalid hex digit '{digit}'")
            }
            Self::EmptyAssembly { line } => format!("line {line}: assembly field is empty"),
        }
    }
}

impl fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl core::error::Error for ConformanceError {}

/// Convenience result alias for conformance fixture operations.
pub type Result<T> = core::result::Result<T, ConformanceError>;

#[cfg(test)]
mod tests {
    use super::ConformanceError;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn every_error_reports_line_and_message() {
        let cases = [
            (
                ConformanceError::MissingTab { line: 1 },
                1,
                "line 1: missing tab separator between hex bytes and assembly",
            ),
            (
                ConformanceError::OddHexLength { line: 2 },
                2,
                "line 2: hex byte field has an odd number of digits",
            ),
            (
                ConformanceError::InvalidHexDigit {
                    line: 3,
                    digit: 'g',
                },
                3,
                "line 3: invalid hex digit 'g'",
            ),
            (
                ConformanceError::EmptyAssembly { line: 4 },
                4,
                "line 4: assembly field is empty",
            ),
        ];
        for (error, line, message) in cases {
            assert_eq!(error.line(), line);
            assert_eq!(error.message(), message);
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_none());
        }
    }
}

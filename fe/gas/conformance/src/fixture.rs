//! Parser and renderer for line-oriented `insn-bytes` conformance fixtures.

use crate::alloc_prelude::*;
use crate::error::{ConformanceError, Result};
use crate::hex::{decode_hex, encode_hex};
use core::fmt::Write as _;

/// One instruction-byte oracle row: source assembly and expected machine bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceRow {
    /// Assembly text passed to the later per-family encoder closure.
    pub assembly: String,
    /// Reference bytes captured from the offline oracle.
    pub expected: Vec<u8>,
}

/// A parsed `insn-bytes` fixture in source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceFixture {
    /// Parsed rows, excluding blank lines and comments.
    pub rows: Vec<ConformanceRow>,
}

/// Parses `HEXBYTES<TAB>assembly` fixture text.
///
/// Blank lines and lines whose trimmed text starts with `#` are ignored. Hex may be uppercase or
/// lowercase; rendered output is always lowercase.
///
/// # Errors
///
/// Returns [`ConformanceError`] with a 1-based line number when a row is missing its tab
/// separator, has an odd-length hex field, contains a non-hex digit, or has an empty assembly
/// field.
pub fn parse_insn_bytes(text: &str) -> Result<ConformanceFixture> {
    let mut rows = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (hex, assembly) = raw
            .split_once('\t')
            .ok_or(ConformanceError::MissingTab { line })?;
        if assembly.trim().is_empty() {
            return Err(ConformanceError::EmptyAssembly { line });
        }
        rows.push(ConformanceRow {
            assembly: String::from(assembly),
            expected: decode_hex(hex, line)?,
        });
    }
    Ok(ConformanceFixture { rows })
}

/// Renders a fixture as lowercase `HEXBYTES<TAB>assembly` rows.
#[must_use]
pub fn render_insn_bytes(fixture: &ConformanceFixture) -> String {
    let mut out = String::new();
    for row in &fixture.rows {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = writeln!(out, "{}\t{}", encode_hex(&row.expected), row.assembly);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ConformanceFixture, ConformanceRow, parse_insn_bytes, render_insn_bytes};
    use crate::ConformanceError;
    use crate::alloc_prelude::*;

    #[test]
    fn parse_tolerates_blank_lines_and_comments() {
        let parsed =
            parse_insn_bytes("\n# heading\n90\tnop\n  # indented\n4889D8\tmov %rbx, %rax\n")
                .unwrap();
        assert_eq!(
            parsed,
            ConformanceFixture {
                rows: vec![
                    ConformanceRow {
                        assembly: String::from("nop"),
                        expected: vec![0x90],
                    },
                    ConformanceRow {
                        assembly: String::from("mov %rbx, %rax"),
                        expected: vec![0x48, 0x89, 0xd8],
                    },
                ],
            }
        );
    }

    #[test]
    fn render_round_trips_parsed_rows_with_lowercase_hex() {
        let parsed = parse_insn_bytes("90\tnop\nAA\t.byte 0xaa\n").unwrap();
        let rendered = render_insn_bytes(&parsed);
        assert_eq!(rendered, "90\tnop\naa\t.byte 0xaa\n");
        assert_eq!(parse_insn_bytes(&rendered).unwrap(), parsed);
    }

    #[test]
    fn parse_rejects_missing_tab() {
        assert_eq!(
            parse_insn_bytes("90 nop"),
            Err(ConformanceError::MissingTab { line: 1 })
        );
    }

    #[test]
    fn parse_rejects_odd_hex_length() {
        assert_eq!(
            parse_insn_bytes("9\tnop"),
            Err(ConformanceError::OddHexLength { line: 1 })
        );
    }

    #[test]
    fn parse_rejects_invalid_hex_digit() {
        assert_eq!(
            parse_insn_bytes("9z\tnop"),
            Err(ConformanceError::InvalidHexDigit {
                line: 1,
                digit: 'z',
            })
        );
    }

    #[test]
    fn parse_rejects_empty_assembly() {
        assert_eq!(
            parse_insn_bytes("90\t   "),
            Err(ConformanceError::EmptyAssembly { line: 1 })
        );
    }

    #[test]
    fn render_empty_fixture_is_empty_text() {
        assert_eq!(
            render_insn_bytes(&ConformanceFixture { rows: Vec::new() }),
            ""
        );
    }
}

//! Backend-agnostic differential replay over parsed conformance fixtures.
//!
//! Call [`check_row`] to evaluate a single [`ConformanceRow`] into a [`RowOutcome`], or
//! [`run_fixture`] to replay an entire [`ConformanceFixture`] into a [`ConformanceReport`].

use crate::alloc_prelude::*;
use crate::{ConformanceFixture, ConformanceRow};
use stratum_gas_golden::{ByteMismatch, compare_bytes, diff_report, render_mismatch};

/// Result of checking one fixture row against an encoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowOutcome {
    /// Encoded bytes matched the offline oracle bytes exactly.
    Match,
    /// Encoded bytes differed from the offline oracle bytes.
    Mismatch(ByteMismatch),
    /// The encoder rejected or failed to encode the assembly row.
    EncodeError(String),
}

/// Summary of replaying an entire conformance fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    /// Number of rows whose bytes matched exactly.
    pub matched: usize,
    /// Number of rows whose bytes were encoded but differed.
    pub mismatched: usize,
    /// Number of rows where the encoder returned an error.
    pub errored: usize,
    /// Human-readable mismatch and encode-error details in fixture order.
    pub failures: Vec<String>,
}

/// Checks one fixture row with an encoder closure.
#[must_use]
pub fn check_row(
    row: &ConformanceRow,
    encode: impl Fn(&str) -> Result<Vec<u8>, String>,
) -> RowOutcome {
    match encode(&row.assembly) {
        Ok(actual) => match compare_bytes(&row.expected, &actual) {
            Some(mismatch) => RowOutcome::Mismatch(mismatch),
            None => RowOutcome::Match,
        },
        Err(error) => RowOutcome::EncodeError(error),
    }
}

impl ConformanceReport {
    /// Returns `true` when every fixture row matched and no encoder errors occurred.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.mismatched == 0 && self.errored == 0
    }

    /// Renders a human-readable report with summary counts and failure details.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "matched: {}\nmismatched: {}\nerrored: {}",
            self.matched, self.mismatched, self.errored
        );
        if self.is_success() {
            out.push_str("\nresult: success");
        } else {
            out.push_str("\nresult: failure");
            for failure in &self.failures {
                out.push_str("\n\n");
                out.push_str(failure);
            }
        }
        out
    }
}

/// Replays every fixture row through an encoder closure and accumulates a report.
#[must_use]
pub fn run_fixture(
    fixture: &ConformanceFixture,
    encode: impl Fn(&str) -> Result<Vec<u8>, String>,
) -> ConformanceReport {
    let mut report = ConformanceReport {
        matched: 0,
        mismatched: 0,
        errored: 0,
        failures: Vec::new(),
    };

    for row in &fixture.rows {
        match encode(&row.assembly) {
            Ok(actual) => match compare_bytes(&row.expected, &actual) {
                Some(mismatch) => {
                    report.mismatched += 1;
                    report
                        .failures
                        .push(mismatch_failure(row, &actual, &mismatch));
                }
                None => report.matched += 1,
            },
            Err(error) => {
                report.errored += 1;
                report
                    .failures
                    .push(format!("assembly `{}` encode error: {error}", row.assembly));
            }
        }
    }

    report
}

fn mismatch_failure(row: &ConformanceRow, actual: &[u8], mismatch: &ByteMismatch) -> String {
    let mut failure = format!(
        "assembly `{}` mismatched: {}",
        row.assembly,
        render_mismatch(mismatch)
    );
    if let Some(context) = diff_report(&row.expected, actual, 4) {
        failure.push('\n');
        failure.push_str(&context);
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::{ConformanceReport, RowOutcome, check_row, run_fixture};
    use crate::alloc_prelude::*;
    use crate::{ConformanceFixture, ConformanceRow};
    use stratum_gas_golden::ByteMismatch;

    fn row(assembly: &str, expected: Vec<u8>) -> ConformanceRow {
        ConformanceRow {
            assembly: String::from(assembly),
            expected,
        }
    }

    fn fixture_encoder(assembly: &str) -> Result<Vec<u8>, String> {
        match assembly {
            "nop" => Ok(vec![0x90]),
            "int3" => Ok(vec![0xcd]),
            other => Err(format!("unsupported {other}")),
        }
    }

    #[test]
    fn check_row_reports_match_mismatch_and_encode_error() {
        let matching = row("nop", vec![0x90]);
        let encode: fn(&str) -> Result<Vec<u8>, String> = fixture_encoder;
        assert_eq!(check_row(&matching, encode), RowOutcome::Match);

        let mismatching = row("int3", vec![0xcc]);
        assert_eq!(
            check_row(&mismatching, encode),
            RowOutcome::Mismatch(ByteMismatch {
                offset: 0,
                expected_len: 1,
                actual_len: 1,
                expected_byte: Some(0xcc),
                actual_byte: Some(0xcd),
            })
        );

        let errored = row("bad", Vec::new());
        assert_eq!(
            check_row(&errored, encode),
            RowOutcome::EncodeError(String::from("unsupported bad"))
        );
    }

    #[test]
    fn run_fixture_accumulates_successes_and_failures() {
        let fixture = ConformanceFixture {
            rows: vec![
                row("nop", vec![0x90]),
                row("int3", vec![0xcc]),
                row("bad", vec![0x00]),
            ],
        };
        let encode: fn(&str) -> Result<Vec<u8>, String> = fixture_encoder;
        let report = run_fixture(&fixture, encode);

        assert_eq!(report.matched, 1);
        assert_eq!(report.mismatched, 1);
        assert_eq!(report.errored, 1);
        assert_eq!(report.failures.len(), 2);
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("assembly `int3` mismatched"))
        );
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("byte mismatch at offset 0"))
        );
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("expected @0x0000"))
        );
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("assembly `bad` encode error"))
        );
        assert!(!report.is_success());
        assert!(report.render().contains("result: failure"));
    }

    #[test]
    fn mismatch_failure_handles_absent_context() {
        let mismatch = ByteMismatch {
            offset: 0,
            expected_len: 1,
            actual_len: 1,
            expected_byte: Some(0x90),
            actual_byte: Some(0x91),
        };
        let rendered = super::mismatch_failure(&row("nop", vec![0x90]), &[0x90], &mismatch);
        assert_eq!(
            rendered,
            "assembly `nop` mismatched: byte mismatch at offset 0: expected 0x90 (len 1), actual 0x91 (len 1)"
        );
    }

    #[test]
    fn report_handles_error_only_and_empty_failure_details() {
        let report = ConformanceReport {
            matched: 0,
            mismatched: 0,
            errored: 1,
            failures: Vec::new(),
        };
        assert!(!report.is_success());
        assert_eq!(
            report.render(),
            "matched: 0\nmismatched: 0\nerrored: 1\nresult: failure"
        );
    }

    #[test]
    fn empty_fixture_is_successful() {
        let encode: fn(&str) -> Result<Vec<u8>, String> = fixture_encoder;
        let report = run_fixture(&ConformanceFixture { rows: Vec::new() }, encode);
        assert_eq!(
            report,
            ConformanceReport {
                matched: 0,
                mismatched: 0,
                errored: 0,
                failures: Vec::new(),
            }
        );
        assert!(report.is_success());
        assert_eq!(
            report.render(),
            "matched: 0\nmismatched: 0\nerrored: 0\nresult: success"
        );
    }
}

//! The harness report data model: per-case outcomes and the aggregate summary.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// The outcome of comparing a single golden case against its actual assembler output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseStatus {
    /// The actual output matched the recorded expectation.
    Pass,
    /// The actual output did not match the recorded expectation.
    Fail,
}

/// The result of running one golden case: its name, [`CaseStatus`], and a detail message.
///
/// `detail` is empty on [`CaseStatus::Pass`] and carries a precise, human-readable description
/// of the discrepancy on [`CaseStatus::Fail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseResult {
    /// The case name (copied from the [`GoldenCase`](stratum_gas_golden::GoldenCase)).
    pub name: String,
    /// Whether the case passed or failed.
    pub status: CaseStatus,
    /// An empty string on pass, or a precise mismatch description on fail.
    pub detail: String,
}

impl CaseResult {
    /// Creates a passing result for the named case.
    #[must_use]
    pub fn pass(name: String) -> Self {
        Self {
            name,
            status: CaseStatus::Pass,
            detail: String::new(),
        }
    }

    /// Creates a failing result for the named case, carrying a description of the discrepancy.
    #[must_use]
    pub fn fail(name: String, detail: String) -> Self {
        Self {
            name,
            status: CaseStatus::Fail,
            detail,
        }
    }

    /// Returns `true` if this case passed.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        matches!(self.status, CaseStatus::Pass)
    }
}

/// The aggregate outcome of running a whole [`Manifest`](stratum_gas_golden::Manifest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessReport {
    /// The per-case results, in manifest order.
    pub results: Vec<CaseResult>,
}

impl HarnessReport {
    /// Creates a report from the collected per-case results.
    #[must_use]
    pub fn new(results: Vec<CaseResult>) -> Self {
        Self { results }
    }

    /// Returns the number of passing cases.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.is_pass())
            .count()
    }

    /// Returns the number of failing cases.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| !result.is_pass())
            .count()
    }

    /// Returns `true` if every case passed (vacuously true for an empty report).
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.failed() == 0
    }

    /// Renders a multi-line, human-readable summary: one line per case plus a totals line.
    #[must_use]
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for result in &self.results {
            match result.status {
                CaseStatus::Pass => {
                    let _ = writeln!(out, "PASS {}", result.name);
                }
                CaseStatus::Fail => {
                    let _ = writeln!(out, "FAIL {}: {}", result.name, result.detail);
                }
            }
        }
        let _ = writeln!(
            out,
            "{} passed, {} failed, {} total",
            self.passed(),
            self.failed(),
            self.results.len()
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{CaseResult, CaseStatus, HarnessReport};
    use crate::alloc_prelude::*;

    #[test]
    fn pass_result_has_empty_detail() {
        let result = CaseResult::pass(String::from("nop"));
        assert_eq!(result.status, CaseStatus::Pass);
        assert_eq!(result.detail, "");
        assert!(result.is_pass());
    }

    #[test]
    fn fail_result_carries_detail() {
        let result = CaseResult::fail(String::from("bad"), String::from("boom"));
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(result.detail, "boom");
        assert!(!result.is_pass());
    }

    #[test]
    fn empty_report_is_vacuously_successful() {
        let report = HarnessReport::new(Vec::new());
        assert_eq!(report.passed(), 0);
        assert_eq!(report.failed(), 0);
        assert!(report.is_success());
        assert_eq!(report.render(), "0 passed, 0 failed, 0 total\n");
    }

    #[test]
    fn mixed_report_counts_and_renders() {
        let report = HarnessReport::new(vec![
            CaseResult::pass(String::from("ok")),
            CaseResult::fail(String::from("bad"), String::from("mismatch")),
        ]);
        assert_eq!(report.passed(), 1);
        assert_eq!(report.failed(), 1);
        assert!(!report.is_success());
        assert_eq!(
            report.render(),
            "PASS ok\nFAIL bad: mismatch\n1 passed, 1 failed, 2 total\n"
        );
    }
}

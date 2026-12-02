//! The pluggable run-and-compare driver over [`stratum_gas_golden`] fixtures.
//!
//! Compare a single case with [`run_case`] or replay an entire [`Manifest`] with
//! [`run_manifest`], supplying an [`AssembleOutput`] for each [`GoldenCase`].

use crate::report::{CaseResult, HarnessReport};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use stratum_gas_golden::{Expectation, GoldenCase, Manifest, compare_bytes, render_mismatch};

/// The result of running an assembler on a single golden case.
///
/// This is the input the harness compares against a case's recorded [`Expectation`]. I/O-bearing
/// integration tests construct it by invoking the assembler; this library stays pure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssembleOutput {
    /// The assembler succeeded, emitting `object` bytes and exiting with `exit_code`.
    Ok {
        /// The object bytes the assembler emitted.
        object: Vec<u8>,
        /// The process exit code the assembler returned.
        exit_code: i32,
    },
    /// The assembler failed, exiting with `exit_code` and writing `stderr`.
    Err {
        /// The process exit code the assembler returned.
        exit_code: i32,
        /// The text the assembler wrote to standard error.
        stderr: String,
    },
}

/// Compares one golden case against an actual [`AssembleOutput`], returning a [`CaseResult`].
///
/// A positive case requires a successful assembly whose object bytes equal the recorded
/// `object` (the first [`ByteMismatch`](stratum_gas_golden::ByteMismatch) is rendered on
/// failure) and whose exit code matches; an unexpected failure fails the case. A negative case
/// requires a failed assembly whose exit code matches and whose `stderr` contains every
/// recorded substring; an unexpected success fails the case.
#[must_use]
pub fn run_case(case: &GoldenCase, output: &AssembleOutput) -> CaseResult {
    match &case.expected {
        Expectation::Positive { exit_code, object } => {
            run_positive(case, *exit_code, object, output)
        }
        Expectation::Negative {
            exit_code,
            stderr_contains,
        } => run_negative(case, *exit_code, stderr_contains, output),
    }
}

fn run_positive(
    case: &GoldenCase,
    expected_code: i32,
    expected_object: &[u8],
    output: &AssembleOutput,
) -> CaseResult {
    match output {
        AssembleOutput::Ok { object, exit_code } => {
            if let Some(mismatch) = compare_bytes(expected_object, object) {
                return CaseResult::fail(case.name.clone(), render_mismatch(&mismatch));
            }
            if *exit_code != expected_code {
                return CaseResult::fail(
                    case.name.clone(),
                    format!("exit code mismatch: expected {expected_code}, actual {exit_code}"),
                );
            }
            CaseResult::pass(case.name.clone())
        }
        AssembleOutput::Err { exit_code, stderr } => CaseResult::fail(
            case.name.clone(),
            format!("expected success but assembler failed with exit code {exit_code}: {stderr}"),
        ),
    }
}

fn run_negative(
    case: &GoldenCase,
    expected_code: i32,
    stderr_contains: &[String],
    output: &AssembleOutput,
) -> CaseResult {
    match output {
        AssembleOutput::Err { exit_code, stderr } => {
            if *exit_code != expected_code {
                return CaseResult::fail(
                    case.name.clone(),
                    format!("exit code mismatch: expected {expected_code}, actual {exit_code}"),
                );
            }
            if let Some(missing) = stderr_contains
                .iter()
                .find(|needle| !stderr.contains(needle.as_str()))
            {
                return CaseResult::fail(
                    case.name.clone(),
                    format!("stderr missing required substring: {missing:?}"),
                );
            }
            CaseResult::pass(case.name.clone())
        }
        AssembleOutput::Ok { exit_code, .. } => CaseResult::fail(
            case.name.clone(),
            format!("expected failure but assembler succeeded with exit code {exit_code}"),
        ),
    }
}

/// Runs every case of a manifest in order through `assemble`, collecting a [`HarnessReport`].
///
/// `assemble` is the caller-supplied bridge to the assembler under test: for each case it
/// returns the [`AssembleOutput`] the harness compares against the case's recorded expectation.
#[must_use]
pub fn run_manifest(
    manifest: &Manifest,
    assemble: &dyn Fn(&GoldenCase) -> AssembleOutput,
) -> HarnessReport {
    let results = manifest
        .cases
        .iter()
        .map(|case| run_case(case, &assemble(case)))
        .collect();
    HarnessReport::new(results)
}

#[cfg(test)]
mod tests {
    use super::{AssembleOutput, run_case, run_manifest};
    use crate::alloc_prelude::*;
    use crate::report::CaseStatus;
    use stratum_gas_golden::{CaseKind, Expectation, GoldenCase, Manifest};

    fn positive_case() -> GoldenCase {
        GoldenCase {
            name: String::from("nop"),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: vec![String::from("--64")],
            source: String::from(".text\n\tnop\n"),
            kind: CaseKind::Positive,
            expected: Expectation::Positive {
                exit_code: 0,
                object: vec![0x7F, 0x45, 0x4C, 0x46],
            },
        }
    }

    fn negative_case() -> GoldenCase {
        GoldenCase {
            name: String::from("bad-directive"),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: Vec::new(),
            source: String::from(".bogus\n"),
            kind: CaseKind::Negative,
            expected: Expectation::Negative {
                exit_code: 1,
                stderr_contains: vec![String::from("Error:"), String::from("unknown pseudo-op")],
            },
        }
    }

    #[test]
    fn positive_pass() {
        let case = positive_case();
        let output = AssembleOutput::Ok {
            object: vec![0x7F, 0x45, 0x4C, 0x46],
            exit_code: 0,
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Pass);
        assert_eq!(result.detail, "");
    }

    #[test]
    fn positive_byte_mismatch_fails() {
        let case = positive_case();
        let output = AssembleOutput::Ok {
            object: vec![0x7F, 0x45, 0x00, 0x46],
            exit_code: 0,
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert!(result.detail.contains("byte mismatch at offset 2"));
    }

    #[test]
    fn positive_exit_code_mismatch_fails() {
        let case = positive_case();
        let output = AssembleOutput::Ok {
            object: vec![0x7F, 0x45, 0x4C, 0x46],
            exit_code: 2,
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(result.detail, "exit code mismatch: expected 0, actual 2");
    }

    #[test]
    fn positive_but_assemble_errored_fails() {
        let case = positive_case();
        let output = AssembleOutput::Err {
            exit_code: 1,
            stderr: String::from("kaboom"),
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(
            result.detail,
            "expected success but assembler failed with exit code 1: kaboom"
        );
    }

    #[test]
    fn negative_pass() {
        let case = negative_case();
        let output = AssembleOutput::Err {
            exit_code: 1,
            stderr: String::from("Error: unknown pseudo-op `.bogus'"),
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Pass);
        assert_eq!(result.detail, "");
    }

    #[test]
    fn negative_wrong_exit_code_fails() {
        let case = negative_case();
        let output = AssembleOutput::Err {
            exit_code: 3,
            stderr: String::from("Error: unknown pseudo-op"),
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(result.detail, "exit code mismatch: expected 1, actual 3");
    }

    #[test]
    fn negative_missing_stderr_substring_fails() {
        let case = negative_case();
        let output = AssembleOutput::Err {
            exit_code: 1,
            stderr: String::from("Error: something else"),
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(
            result.detail,
            "stderr missing required substring: \"unknown pseudo-op\""
        );
    }

    #[test]
    fn negative_but_assemble_succeeded_fails() {
        let case = negative_case();
        let output = AssembleOutput::Ok {
            object: vec![0x00],
            exit_code: 0,
        };
        let result = run_case(&case, &output);
        assert_eq!(result.status, CaseStatus::Fail);
        assert_eq!(
            result.detail,
            "expected failure but assembler succeeded with exit code 0"
        );
    }

    #[test]
    fn run_manifest_collects_mixed_results_in_order() {
        let manifest = Manifest {
            binutils_version: String::from("v"),
            generated_by: String::from("g"),
            cases: vec![positive_case(), negative_case()],
        };
        let assemble = |case: &GoldenCase| -> AssembleOutput {
            if case.name == "nop" {
                AssembleOutput::Ok {
                    object: vec![0x7F, 0x45, 0x4C, 0x46],
                    exit_code: 0,
                }
            } else {
                AssembleOutput::Err {
                    exit_code: 9,
                    stderr: String::from("nope"),
                }
            }
        };
        let report = run_manifest(&manifest, &assemble);
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.passed(), 1);
        assert_eq!(report.failed(), 1);
        assert!(!report.is_success());
        let first = report.results.first().unwrap();
        let second = report.results.get(1).unwrap();
        assert_eq!(first.name, "nop");
        assert_eq!(first.status, CaseStatus::Pass);
        assert_eq!(second.name, "bad-directive");
        assert_eq!(second.status, CaseStatus::Fail);
        assert_eq!(
            report.render(),
            "PASS nop\nFAIL bad-directive: exit code mismatch: expected 1, actual 9\n\
             1 passed, 1 failed, 2 total\n"
        );
    }
}

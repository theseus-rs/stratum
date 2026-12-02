# `stratum_gas_harness`

A pure run-and-compare driver for Stratum's **GNU Assembler (GAS) compatible frontend**.

Stratum targets *byte-identical* GAS compatibility, verified against golden fixtures generated
offline by a real `as` and checked into the repository (modeled by `stratum_gas_golden`). This
crate orchestrates the comparison: given an already-parsed `Manifest` and a callback that
assembles each case, it checks every case's actual output against its recorded expectation and
produces a pass/fail report.

The crate is deliberately **pure**: it performs no file or process I/O. Fixture discovery and
invoking the assembler live in I/O-bearing integration tests, which supply the parsed manifest
and assemble callback.

## What it provides

- **`AssembleOutput`**: the result of running an assembler on one case — either
  `Ok { object, exit_code }` or `Err { exit_code, stderr }`.
- **`run_case`**: compares a single `GoldenCase` against an `AssembleOutput`, returning a
  `CaseResult` (`CaseStatus` plus a precise failure `detail`). Positive cases require a
  successful assembly whose object bytes (checked via `stratum_gas_golden::compare_bytes`) and
  exit code match; negative cases require a failed assembly whose exit code matches and whose
  `stderr` contains every recorded substring.
- **`run_manifest`**: runs every case of a `Manifest` in order through an assemble callback,
  collecting a `HarnessReport`.
- **`HarnessReport`**: the aggregate outcome, with `passed()`, `failed()`, `is_success()`, and
  `render()` for a one-line-per-case summary.

## Example

```rust
use stratum_gas_golden::{CaseKind, Expectation, GoldenCase, Manifest};
use stratum_gas_harness::{AssembleOutput, run_manifest};

let manifest = Manifest {
    binutils_version: String::from("GNU assembler 2.47"),
    generated_by: String::from("gen-golden.sh"),
    cases: vec![GoldenCase {
        name: String::from("basic"),
        target: String::from("x86_64-linux-gnu"),
        assembler_flags: Vec::new(),
        source: String::from(".text\nnop\n"),
        kind: CaseKind::Positive,
        expected: Expectation::Positive {
            exit_code: 0,
            object: vec![0x7f, b'E', b'L', b'F'],
        },
    }],
};

let report = run_manifest(&manifest, &|_case| AssembleOutput::Ok {
    object: vec![0x7f, b'E', b'L', b'F'],
    exit_code: 0,
});
assert!(report.is_success());
assert_eq!(report.passed(), 1);
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no file
or process I/O, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

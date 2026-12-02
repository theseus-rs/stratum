# `stratum_gas_golden`

Golden-fixture model, text (de)serializer, coverage registries, and byte-diff utilities for
the Stratum **GNU Assembler (GAS) compatible frontend**.

Stratum targets *byte-identical* GAS compatibility. To prove that without depending on a live
assembler in CI, golden fixtures are generated **offline** by a real cross `as` and checked
into the repository; CI then compares Stratum's emitted object bytes against the checked-in
fixtures. This crate owns the fixture format, byte comparison, and ISA/compatibility tracking
registries, performing **no file or process I/O**. Offline generation lives in
[scripts/gen-golden.sh](https://github.com/theseus-rs/stratum/blob/main/scripts/gen-golden.sh)
and execution lives in `stratum_gas_harness`.

## What it provides

- **Fixture model**: `Manifest`, `GoldenCase`, `CaseKind`, and `Expectation`. A manifest
  records `binutils_version`, `generated_by`, and a list of cases. `Positive` cases record the
  expected `exit_code` and byte-exact `object` output; `Negative` cases record `exit_code` and
  required `stderr_contains` substrings.
- **Text (de)serializer**: `render_manifest` and `parse_manifest` implement a dependency-free,
  line-oriented format (`key: value` headers and `[case]` blocks) with hex-encoded values so
  arbitrary bytes — including newlines in `source` — round-trip losslessly.
- **Byte comparison**: `compare_bytes` locates the first `ByteMismatch`; `render_mismatch`,
  `render_mismatch_context`, and `diff_report` format concise single-line or hexdump-context
  diff reports.
- **ISA and compatibility registries**: `GAS_ISA_FAMILIES`, `GasIsaFamily`, `Coverage`,
  `Rubric`, `AxisState`, `GAS_COMPAT_FEATURES`, `CompatSurface`, and query helpers track
  per-family rollout (`SeededCore`, `OracleCaptured`, `Pending`) and compatibility-surface
  status.

## Example

```rust
use stratum_gas_golden::{
    CaseKind, Expectation, GoldenCase, Manifest, compare_bytes, parse_manifest, render_manifest,
};

let manifest = Manifest {
    binutils_version: String::from("GNU assembler 2.47"),
    generated_by: String::from("gen-golden.sh"),
    cases: vec![GoldenCase {
        name: String::from("nop"),
        target: String::from("x86_64-linux-gnu"),
        assembler_flags: vec![String::from("--64")],
        source: String::from(".text\nnop\n"),
        kind: CaseKind::Positive,
        expected: Expectation::Positive {
            exit_code: 0,
            object: vec![0x7f, b'E', b'L', b'F'],
        },
    }],
};

let text = render_manifest(&manifest);
let parsed = parse_manifest(&text)?;
assert_eq!(parsed, manifest);
assert_eq!(compare_bytes(&[0x7f, b'E'], &[0x7f, b'E']), None);
# Ok::<(), stratum_gas_golden::Error>(())
```

## Offline fixture generation

[scripts/gen-golden.sh](https://github.com/theseus-rs/stratum/blob/main/scripts/gen-golden.sh)
is a standalone offline script (never invoked in CI) that runs a local cross `as` over a
directory of `.s` files (with optional `.flags`, `.negative`, and `.stderr` sidecars) and
emits a manifest parsed by `parse_manifest`:

```sh
scripts/gen-golden.sh \
    x86_64-linux-gnu \
    x86_64-linux-gnu-as \
    <corpus-dir> \
    <output-manifest>
```

## Features

This crate has no Cargo features and no third-party dependencies. It is `#![no_std]`
(requiring `alloc`) and performs no indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

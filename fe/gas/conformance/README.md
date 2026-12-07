# `stratum_gas_conformance`

Backend-agnostic differential conformance support for Stratum's **GNU Assembler (GAS)
compatible frontend**.

This crate is the reusable foundation for instruction-byte replay. A real binutils `as` is an
**offline oracle** only: maintainers assemble generated instruction corpora locally, capture
the reference bytes, and commit those fixtures. CI never invokes `as`; it replays the
checked-in bytes through a per-family Stratum `encode` closure and reports exact byte
mismatches.

See also
[docs/gas-isa-rollout.md](https://github.com/theseus-rs/stratum/blob/main/docs/gas-isa-rollout.md)
and
[docs/gas-compatibility.md](https://github.com/theseus-rs/stratum/blob/main/docs/gas-compatibility.md)
for the broader fixture and ISA rollout plans.

## What it provides

- **`insn-bytes` fixture codec**: `parse_insn_bytes` and `render_insn_bytes` parse and render
  line-oriented `HEXBYTES<TAB>assembly` fixtures (`ConformanceFixture`, `ConformanceRow`),
  ignoring blank lines and `#` comments while reporting precise 1-based line numbers via
  `ConformanceError`.
- **Operand enumeration (`OperandMatrix`)**: expands a mnemonic and per-position operand
  alternatives into their cartesian product of canonical assembly lines in declaration order.
- **Differential replay (`check_row`, `run_fixture`)**: checks each fixture row against a
  caller-supplied `encode(&str) -> Result<Vec<u8>, String>` closure using `stratum_gas_golden`
  byte-diff helpers, returning `RowOutcome` or an aggregate `ConformanceReport` with match,
  mismatch, error counts, `is_success()`, and `render()`.

## Example

```rust
use stratum_gas_conformance::{OperandMatrix, parse_insn_bytes, run_fixture};

let fixture = parse_insn_bytes(concat!(
    "# x86-64 core rows\n",
    "90\tnop\n",
    "c3\tret\n",
))?;

let report = run_fixture(&fixture, |asm| match asm {
    "nop" => Ok(vec![0x90]),
    "ret" => Ok(vec![0xc3]),
    other => Err(format!("unsupported: {other}")),
});
assert!(report.is_success());
assert_eq!(report.matched, 2);

let lines = OperandMatrix::with_operands(
    "mov",
    vec![
        vec![String::from("%rax"), String::from("%rbx")],
        vec![String::from("%rcx")],
    ],
)
.assembly_lines();
assert_eq!(lines, vec!["mov %rax, %rcx", "mov %rbx, %rcx"]);
# Ok::<(), stratum_gas_conformance::ConformanceError>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no file
or process I/O, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

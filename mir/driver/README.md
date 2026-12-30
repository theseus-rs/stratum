# `stratum_mir_driver` (`stratum-mir`)

Command-line driver for the Stratum MIR mid-level intermediate representation (`stratum_mir`).

## Subcommands

- `stratum-mir parse [--compact] <file.mir>` — parse, verify, and canonically re-emit textual MIR.
- `stratum-mir verify <file.mir>` — parse and strictly verify SSA, types, dominance, and invariants.
- `stratum-mir opt [--opt 0|1|2 | -O0|-O1|-O2] [--passes <p1,p2,...>] [--layout <name>] [--compact] <file.mir> [-o <out.mir>]` — run MIR optimization pipelines and verify the result.
- `stratum-mir run [--entry <fn>] [--layout <name>] [--fuel <steps>] <file.mir>` — execute a MIR module using the `#![no_std]` reference interpreter.
- `stratum-mir raise <file.mir>` — raise MIR back to structured Stratum HIR and print the HIR dump.
- `stratum-mir --version | --license | --third-party-notices | --help`

## License

Dual-licensed under `Apache-2.0 OR MIT`.

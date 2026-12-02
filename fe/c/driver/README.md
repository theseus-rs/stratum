# `stratum_c_driver`

The Stratum C frontend driver: orchestrates the pipeline
`source -> pp-tokens -> tokens -> AST -> HIR` and renders the requested stage.

This crate wires the C frontend crates (`stratum_c_lexer`, `stratum_c_preprocessor`,
`stratum_c_ast`, `stratum_c_parser`, `stratum_c_sema`, and `stratum_c_bridge`) together behind
a library API and a small `std`-enabled command-line binary (`stratum-c`). It is deliberately
thin: every stage lives in its own crate, and the driver only sequences them and formats
output.

## What it provides

- **`compile_source` / `compile_source_with_dialect`** *(requires `std`)*: run the full
  pipeline on an in-memory source string with filesystem `#include` directories.
- **`compile_source_with_resolver` / `compile_source_with_resolver_and_dialect`**: `#![no_std]`
  entry points taking any `IncludeResolver` (such as `MapIncludeResolver`).
- **`Emit` / `CompileOutput`**: stage selector (`PpTokens`, `Tokens`, `Ast`, `Hir`) and
  rendered output plus diagnostics.
- **`Options` / `parse_args` / `usage` / `run`** *(requires `std`)*: CLI argument parsing and
  execution backing the `stratum-c` binary.
- **`Error` / `Result`**: unified pipeline error type.

## CLI Usage

```sh
# Lower a C file all the way to HIR (the default).
cargo run -p stratum_c_driver -- path/to/file.c

# Stop after, and print, an earlier stage.
cargo run -p stratum_c_driver -- --emit pptokens path/to/file.c
cargo run -p stratum_c_driver -- --emit tokens   path/to/file.c
cargo run -p stratum_c_driver -- --emit ast      path/to/file.c
cargo run -p stratum_c_driver -- --emit hir      path/to/file.c

# Add #include search directories.
cargo run -p stratum_c_driver -- -I include -I /usr/include path/to/file.c

# Select an ISO C dialect (default: c23).
cargo run -p stratum_c_driver -- --std c99 path/to/file.c

# Or invoke the installed `stratum-c` binary directly.
stratum-c --std=c17 --emit=ast -Iinclude path/to/file.c
```

Flags:

- `--emit <stage>` / `--emit=<stage>`: selects which stage to print:
  - `pptokens`: the preprocessing-token stream after macro expansion and `#include`;
  - `tokens`: the finalized token stream;
  - `ast`: the C AST as an S-expression;
  - `hir`: the lowered HIR (the default).
- `--std <dialect>` / `--std=<dialect>`: selects an ISO C dialect (`c89` / `c90`, `c99`,
  `c11`, `c17` / `c18`, or `c23` / `c2x`; default: `c23`).
- `-I <dir>` / `-I<dir>`: adds an `#include` search directory (repeatable).
- `-h` / `--help`: prints usage information.

## Example

```rust
use stratum_c_driver::{Emit, compile_source};

let result = compile_source(
    "example.c",
    "int main(void) { return 0; }\n",
    Emit::Hir,
    &[],
)
.unwrap();

assert!(!result.had_errors);
assert!(result.output.contains("function main"));
```

## Features

This crate is `#![no_std]` with `alloc`; disabling default features keeps the in-memory
`compile_source_with_resolver` and `compile_source_with_resolver_and_dialect` APIs available.

- **`std`** *(enabled by default)*: enables `stratum_c_preprocessor/std`, filesystem-backed
  `compile_source` / `compile_source_with_dialect`, CLI helpers (`Options`, `parse_args`,
  `usage`, `run`), and the `stratum-c` binary.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

See [THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/THIRD_PARTY_NOTICES.md)
for upstream dependency notices bundled with binary distributions.

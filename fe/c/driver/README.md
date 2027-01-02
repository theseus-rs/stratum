# `stratum_c_driver`

The Stratum C frontend driver: orchestrates the pipeline
`source -> pp-tokens -> tokens -> AST -> HIR -> MIR -> LIR -> ASM -> Object (ELF / Mach-O / PE / Wasm)` and renders the requested stage.

This crate wires the C frontend crates (`stratum_c_lexer`, `stratum_c_preprocessor`,
`stratum_c_ast`, `stratum_c_parser`, `stratum_c_sema`, and `stratum_c_bridge`) together with
`stratum_hir`, `stratum_mir`, and `stratum_lir` behind a library API and a small `std`-enabled command-line
binary (`stratum-c`). It is deliberately thin: every stage lives in its own crate, and the
driver only sequences them and formats output.

## What it provides

- **`compile_source` / `compile_source_with_dialect` / `compile_source_with_mir_options`**
  *(requires `std`)*: run the full pipeline on an in-memory source string with filesystem
  `#include` directories.
- **`compile_source_with_resolver` / `compile_source_with_resolver_and_dialect` /
  `compile_source_with_resolver_and_mir_options`**: `#![no_std]` entry points taking any
  `IncludeResolver` (such as `MapIncludeResolver`).
- **`Emit` / `MirOptions` / `LirTarget` / `CompileOutput`**: stage selector (`PpTokens`, `Tokens`, `Ast`,
  `Hir`, `Mir`, `Lir`, `Asm`, `Obj`), MIR/LIR target and optimization options, and rendered output plus diagnostics.
- **`Action` / `Options` / `parse_action` / `parse_args` / `run_action` / `run` / `usage`**
  *(requires `std`)*: CLI argument parsing and execution backing the `stratum-c` binary.
- **`Error` / `Result`**: unified pipeline error type.

## CLI Usage

```sh
# Lower a C file all the way to HIR (the default).
cargo run -p stratum_c_driver -- path/to/file.c

# Stop after, and print, a selected stage (including MIR).
cargo run -p stratum_c_driver -- --emit pptokens path/to/file.c
cargo run -p stratum_c_driver -- --emit tokens   path/to/file.c
cargo run -p stratum_c_driver -- --emit ast      path/to/file.c
cargo run -p stratum_c_driver -- --emit hir      path/to/file.c
cargo run -p stratum_c_driver -- --emit mir -O2 --layout lp64 path/to/file.c
cargo run -p stratum_c_driver -- --emit lir --target x86_64-linux-gnu -O2 path/to/file.c
cargo run -p stratum_c_driver -- --emit asm --target aarch64-apple-darwin -O2 path/to/file.c
cargo run -p stratum_c_driver -- --emit obj --target x86_64-linux-gnu -O2 -o /tmp/file.o path/to/file.c

# Add #include search directories.
cargo run -p stratum_c_driver -- -I include -I /usr/include path/to/file.c

# Select an ISO C dialect (default: c23).
cargo run -p stratum_c_driver -- --std c99 path/to/file.c

# Or invoke the installed `stratum-c` binary directly.
stratum-c --std=c17 --emit=mir -O1 --layout=ilp32 -Iinclude path/to/file.c
```

Flags:

- `--emit <stage>` / `--emit=<stage>`: selects which stage to print:
  - `pptokens`: the preprocessing-token stream after macro expansion and `#include`;
  - `tokens`: the finalized token stream;
  - `ast`: the C AST as an S-expression;
  - `hir`: the lowered HIR (the default);
  - `mir`: the lowered, verified, and optionally optimized MIR;
  - `lir`: the target-committed, register-allocated, and framed LIR;
  - `asm`: the lowered structured target assembly (`stratum_asm` dump);
  - `obj`: native binary object bytes (ELF, Mach-O, PE, or WebAssembly according to `--target`; requires `-o <path>`).
- `--target <triple>` / `--target=<triple>`: selects any of Stratum's 103 LIR/ASM/object target
  profiles across all 83 ISA families (e.g., `x86_64-linux-gnu`, `x86_64-windows-msvc`,
  `aarch64-apple-darwin`, `riscv64-linux-gnu`, `wasm32`, `avr`, `mips64`, `z80`;
  default: `x86_64-linux-gnu`).
- `-o <path>` / `--output <path>` / `--output=<path>`: writes stage output (or object bytes)
  to `<path>`.
- `--std <dialect>` / `--std=<dialect>`: selects an ISO C dialect (`c89` / `c90`, `c99`,
  `c11`, `c17` / `c18`, or `c23` / `c2x`; default: `c23`).
- `-O0` / `-O1` / `-O2` / `--opt <0|1|2>` / `--opt=<0|1|2>`: selects the MIR optimization tier
  when emitting MIR (default: `O0`).
- `--layout <name>` / `--layout=<name>`: selects the target MIR data layout and matching C data
  model (`lp64`, `lp64-be`, `llp64`, `ilp32`, `ilp32-x86`, `ilp32-be`, or `avr16`).
- `-I <dir>` / `-I<dir>`: adds an `#include` search directory (repeatable).
- `-h` / `--help`: prints usage information.
- `-V` / `--version`: prints version and license summary.
- `--license` / `--third-party-notices`: prints full license and third-party notices.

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

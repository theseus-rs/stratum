# `stratum_gas_as`

A drop-in [GNU Assembler (`as`)](https://sourceware.org/binutils/docs/as/) compatible
command-line frontend and library driver for Stratum.

It reads GAS source, runs the `stratum_gas` frontend pipeline, and writes multi-architecture,
multi-container relocatable objects via `stratum_gas_emit` (`ELF`, `Mach-O`, `COFF`/`PE`,
`a.out`, and WebAssembly).

## What it provides

- **`stratum-gas-as` binary**: a GNU `as`-compatible command-line assembler supporting
  response files (`@file`), multiple concatenated inputs, standard input (`-`), include paths
  (`-I`), `--defsym`, target triples (`--target`), endianness/ABI overrides, assembly
  listings (`-a`), and keep-going partial emission (`-Z`).
- **In-memory assembly helpers** (`#![no_std]` + `alloc`): `assemble_source` (x86-64 ELF) and
  `assemble_source_for_target` (any `stratum_oir::TargetSpec` default container).
- **CLI driver API** (`std` feature): `expand_response_files`, `parse_args`, `usage`,
  `version`, `license_notice`, `run`, and `run_args`, along with typed option models (`Options`,
  `Command`, `AssembleOptions`, `Input`, `OutputSize`, `DebugFormat`, `ListingOptions`, and
  policy enums).

## CLI Usage

Run directly via Cargo or invoke the built `stratum-gas-as` binary:

```sh
cargo run -p stratum_gas_as -- --target x86_64-linux-gnu -o hello.o hello.s
stratum-gas-as [options] [file...]
```

Supported options (GNU `as` compatible):

| Option | Meaning |
| --- | --- |
| `-o <file>` | Output object file (default `a.out`). |
| `-I <dir>` | Add `dir` to the `.include` and `.incbin` file search path. |
| `--target <triple>` | Select target architecture and container format (defaults to `x86_64`). |
| `-EL` / `-EB` | Override target byte order to little-endian or big-endian. |
| `--32` / `--64` / `--x32` | Select 32-bit, 64-bit, or x32 ABI output. |
| `--defsym SYM=VAL` | Define `SYM` with integer `VAL` before assembly. |
| `-g`, `--gdwarf-2..5`, `--gdwarf-sections`, `--gstabs`, `--gstabs+` | Select debug information dialect. |
| `--compress-debug-sections[=mode]`, `--nocompress-debug-sections` | Select debug section compression policy (`none`, `zlib`, `zlib-gnu`, `zlib-gabi`, `zstd`). |
| `-march=<val>`, `-mcpu=<val>`, `-mtune=<val>` | Set the initial ARM, MIPS or RISC-V architecture or ARM CPU where supported; record other tuning requests. |
| `-mabi=<val>` | Select a RISC-V ILP32 or LP64 ABI with optional `f` or `d` suffix. |
| `-mthumb` | Start ARM assembly in Thumb mode. |
| `-mmcu=avr2`, `-mmcu=avr3`, `-mmcu=avr5` | Select an AVR instruction and ELF profile. |
| `-mcpu=ck800`, `-mcpu=ck860f` | Select a C-SKY CPU. `-mhard-float` requires CK860F. |
| `-a[cdghlms]*[=<file>]` | Emit an assembly listing to stdout or `<file>`. |
| `--listing-lhs-width=<N>`, `--listing-rhs-width=<N>`, `--listing-cont-lines=<N>` | Configure assembly listing geometry. |
| `-R` | Fold `.data` sections into `.text`. |
| `--alternate` | Start assembly in alternate macro syntax (`.altmacro`). |
| `-n`, `-f`, `-K`, `--no-pad-sections`, `--reduce-memory-overheads`, `--sectname-subst` | Record GNU assembler mode toggles. |
| `--multibyte-handling=allow\|warn\|warn_sym_only` | Configure multibyte character handling. |
| `--size-check=error\|warning` | Configure ELF `.size` checking policy. |
| `--elf-stt-common=yes\|no` | Select ELF common symbol type. |
| `-W`, `--no-warn` | Suppress warnings. |
| `--warn` | Emit warnings (default). |
| `--fatal-warnings` | Treat warnings as errors. |
| `-Z` | Generate a bounded partial object after recoverable errors and exit non-zero. |
| `--help`, `-h` | Print usage and exit `0`. |
| `-v`, `-V` | Print version information and continue assembly. |
| `--version`, `-version` | Print version and license summary and exit `0`. |
| `--license`, `--third-party-notices` | Print bundled Apache-2.0, MIT, and third-party notices and exit `0`. |
| `@file` | Read additional arguments from `file` (whitespace separated, recursive). |
| `-` | Read assembly from standard input. |

Multiple input files are concatenated in source order (mirroring GNU `as`); with no input
files, source is read from standard input. The exit code is `0` on success and non-zero on
error, with `--fatal-warnings` turning any warning into a failing exit.

Active `.include` and `.incbin` directives are loaded in source order after macro expansion
and conditional selection. Nested includes retain their own file names and line numbers in
diagnostics. Cycles, nesting deeper than 64 active includes, and more than 64 MiB of
cumulative included source or binary data are diagnosed instead of recursing or allocating
without a bound.

## Example

```rust
use stratum_gas_as::assemble_source;

let source = "\
    .text\n\
    .globl answer\n\
answer:\n\
    mov $VAL, %eax\n\
    ret\n";

let object = assemble_source(source, &[(String::from("VAL"), 42)])
    .expect("assembly succeeds");
assert_eq!(&object[..4], b"\x7fELF");
```

## Features

- **`std`** *(enabled by default)*: enables command-line argument parsing (`parse_args`,
  `expand_response_files`), filesystem/stdin I/O (`run`, `run_args`), and the
  `stratum-gas-as` binary.

With `default-features = false`, the crate builds as `#![no_std]` (requiring `alloc`) and
exposes the in-memory `assemble_source` and `assemble_source_for_target` entry points.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option (`Apache-2.0 OR MIT`).

See [THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/THIRD_PARTY_NOTICES.md)
for upstream dependency and specification notices bundled with binary distributions (also printed by `stratum-gas-as --license` and `stratum-gas-as --third-party-notices`).

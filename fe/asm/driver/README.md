# `stratum_asm_driver`

The Stratum assembly frontend driver: parses canonical Stratum assembly, runs semantic
validation, assembles to canonical ELF objects, and disassembles ELF objects whose metadata
fits Stratum's lossless canonical OIR subset.

Platform ABI sections and other ELF metadata without an OIR projection are diagnosed instead of
being silently discarded. Supported ELF note sections retain their exact `SHT_NOTE` identity and
payload across disassembly and reassembly. GNU `.ident` comments preserve `SHF_MERGE`,
`SHF_STRINGS`, and `sh_entsize`; ordinary ELF section groups retain their signature, members,
and COMDAT selection.

## What it provides

- **`check_source`**: parses and semantically checks canonical assembly source for a
  `TargetSpec`, returning the module dump.
- **`assemble_source`**: parses, validates, lowers via `stratum_asm_targets`, and serializes
  ELF object bytes.
- **`disassemble_bytes`**: reads ELF object bytes, raises them back to an `AsmModule`, and
  prints canonical Stratum assembly.
- **`Options` / `Command` / `parse_args` / `usage` / `version_info` / `license_notice` / `run`** *(requires `std`)*: CLI argument
  parsing, notice helpers, and command execution backing the `stratum-asm` binary.

## CLI Usage

```sh
# Parse and semantically validate canonical assembly, printing the module dump.
cargo run -p stratum_asm_driver -- parse path/to/file.s
cargo run -p stratum_asm_driver -- parse path/to/file.s --arch aarch64

# Assemble canonical assembly into an ELF object file.
cargo run -p stratum_asm_driver -- assemble path/to/file.s -o path/to/file.o
cargo run -p stratum_asm_driver -- assemble path/to/file.s -o path/to/file.o --arch aarch64

# Disassemble an ELF object back into canonical Stratum assembly.
cargo run -p stratum_asm_driver -- disassemble path/to/file.o

# Or invoke the installed `stratum-asm` binary directly.
stratum-asm assemble path/to/file.s -o path/to/file.o --arch=x86_64
```

Behavior and flags:

- Subcommands:
  - `parse <file.s> [--arch <arch>]`: parses and validates assembly, printing the module dump.
  - `assemble <file.s> -o <out> [--arch <arch>]`: assembles source to an ELF object (refuses an
    output path that aliases its input, including symlinks and Unix hard links).
  - `disassemble <obj>`: disassembles an ELF object back to canonical assembly.
- `--arch <arch>` / `--arch=<arch>`: selects the target architecture or triple. Canonical
  output for a non-default target starts with a `.target` assertion; with no `--arch`, `parse`
  and `assemble` inherit that target, while an explicit conflicting architecture or duplicate
  target header is rejected. Every architecture modeled by OIR is accepted in canonical
  `.target` headers, including lossless `other(0x...)` identities. Nonzero processor-specific
  ELF `e_flags` values are carried by `.elf_flags`.
- `-o <out>` / `-o<out>`: output object file path (required for `assemble`).
- `-h` / `--help`: succeeds with exit code `0` and writes usage to standard output.
- `-V` / `--version`: succeeds with exit code `0` and prints the version and license summary to standard output.
- `--license` / `--third-party-notices`: succeeds with exit code `0` and prints the bundled Apache-2.0, MIT, and third-party notices to standard output.

## Example

```rust
use stratum_asm_driver::{assemble_source, check_source, disassemble_bytes};
use stratum_oir::TargetSpec;

let source = ".text\n_start:\nnop\n";
let dump = check_source(source, TargetSpec::x86_64()).unwrap();
assert!(dump.contains("nop"));

let object = assemble_source(source, TargetSpec::x86_64()).unwrap();
let canonical = disassemble_bytes(&object).unwrap();
assert!(canonical.contains("nop"));
```

## Features

This crate is `#![no_std]` with `alloc`; disabling default features keeps the in-memory
`check_source`, `assemble_source`, and `disassemble_bytes` APIs available.

- **`std`** *(enabled by default)*: enables CLI parsing and execution (`Options`, `Command`,
  `parse_args`, `usage`, `run`) and the `stratum-asm` binary.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option (`Apache-2.0 OR MIT`).

See [THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/THIRD_PARTY_NOTICES.md)
for upstream dependency and specification notices bundled with binary distributions (also printed by `stratum-asm --license` and `stratum-asm --third-party-notices`).

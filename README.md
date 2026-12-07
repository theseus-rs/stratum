# stratum

[![ci](https://github.com/theseus-rs/stratum/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/theseus-rs/stratum/actions/workflows/ci.yml)
[![Documentation](https://docs.rs/stratum_hir/badge.svg)](https://docs.rs/stratum_hir)
[![Code Coverage](https://codecov.io/gh/theseus-rs/stratum/branch/main/graph/badge.svg)](https://codecov.io/gh/theseus-rs/stratum)
[![Latest version](https://img.shields.io/crates/v/stratum_hir.svg)](https://crates.io/crates/stratum_hir)
[![License](https://img.shields.io/crates/l/stratum_hir)](https://github.com/theseus-rs/stratum#license)
[![Semantic Versioning](https://img.shields.io/badge/%E2%9A%99%EF%B8%8F_SemVer-2.0.0-blue)](https://semver.org/spec/v2.0.0.html)

Experimental, multi-language compiler tools built around unified intermediate
representations. Stratum is designed so that multiple source languages converge on a
single, language-neutral **High-level Intermediate Representation (HIR)**, while
assembly, object containers, and debug formats converge on neutral **ASM** and **OIR**
models at the binary end.

## Pipeline

The long-term target is the full bidirectional lowering chain:

```text
Source ↔ HIR ↔ MIR (SSA + CFG) ↔ LIR (roles + layout) ↔ ASM ↔ OIR ↔ Binary
```

This repository currently implements the **frontend convergence point (`C → HIR`)**, the
**assembly layer (`ASM ↔ OIR`)** across 83 ISA families, and the **binary layer
(`OIR ↔ Binary`)** for ELF, Mach-O, PE/COFF, WebAssembly, DWARF, CodeView, and PDB/MSF,
along with shared arena, diagnostics, and emulation crates.

### C Frontend (`C → HIR`)

The dialect-aware C frontend (`fe/c/`, CLI binary `stratum-c` in `stratum_c_driver`)
accepts C89/C90, C99, C11, C17/C18, and C23 modes and lowers into the language-neutral
HIR (`stratum_hir` in `ir/hir/`). The C89/C99 surface has the most complete
structure-preserving HIR coverage, while selected C11/C23 constructs are parsed and
carried through the current representation.

```text
   C source (stratum-c / stratum_c_driver)
        |
        v
+-----------------+  pp-tokens  +------------------------+  pp-tokens
| stratum_c_lexer | ----------> | stratum_c_preprocessor | ----------+
+-----------------+             +------------------------+           |
                                                                     v
                                                           +--------------------+
                                                           |  stratum_c_parser  |
                                                           | (finalize + parse) |
                                                           +---------+----------+
                                                                     |
                                  +---------------+       C AST      |
                                  | stratum_c_ast | <----------------+
                                  +-------+-------+
                                          |
                          +---------------+---------------+
                          |                               |
                          v                               v
                 +----------------+              +------------------+
                 | stratum_c_sema |              | stratum_c_bridge |
                 |  (diagnostics) |              +--------+---------+
                 +----------------+                       | HirBridge
                                                          v
                                                   +-------------+
                                                   | stratum_hir | (language-neutral)
                                                   +-------------+
```

### Assembly Layer (`ASM ↔ OIR`)

Between code generation and object serialization sits the neutral assembly model
(`stratum_asm` in `ir/asm/`). Two assembly frontends converge on `AsmModule`:

- **Canonical Stratum assembly** (`fe/asm/`, CLI binary `stratum-asm` in
  `stratum_asm_driver`): `stratum_asm_parser` parses and prints canonical assembly, and
  `stratum_asm_sema` validates structure and expressions before lowering.
- **GNU Assembler (GAS) compatible frontend** (`fe/gas/`, umbrella crate `stratum_gas`,
  CLI binary `stratum-gas-as` in `stratum_gas_as`): targets **byte-for-byte identical**
  output versus GNU `as`. GNU `as` is used only as an offline black-box oracle captured
  into checked-in golden fixtures (`fixtures/gas/`), never by reading assembler source or
  GPL testsuites. Instruction backends are derived from pinned official architecture
  specifications for uncopyrightable bare hardware encoding facts (28 families) or Stratum's
  audited two-team clean-room black-box policy (55 families accompanied by `AUDIT.md` and `THIRD_PARTY_NOTICES.md`); all 83 ISA
  families and all 214 workspace crates are publishable (see
  [`docs/provenance/README.md`](docs/provenance/README.md)). (`stratum_gas_emit` also
  provides direct ELF64 emission for GAS-specific metadata.)

The bidirectional `AsmBridge` trait (`lower_to_oir` and `raise_from_oir`), implemented
generically by `ObjectLowering<B>`, pairs with a per-ISA `TargetBackend` from
`stratum_asm_targets` (the aggregate facade over 83 per-family crates under `be/asm/`).
Lowering encodes instructions, materializes data and alignment, resolves local
expressions, and converts remaining fixups into OIR `Relocation`s inside an
`ObjectModule`. Raising decodes executable sections back into instructions and
reconstructs an `AsmModule`, which `stratum_asm_parser` can print back to canonical
assembly.

```text
  Canonical Stratum ASM                             GNU Assembler (GAS) source
  (stratum-asm / stratum_asm_driver)                     (stratum-gas-as)
           |                  ^                                 |
     parse |                  | print (stratum_asm_parser)      |
           v                  |                                 v
+--------------------+        |                     +-----------------------+
| stratum_asm_parser |        |                     |      stratum_gas      |
+----------+---------+        |                     | macros, conditionals, |
           |                  |                     | directives, layout    |
           v                  |                     +-----------+-----------+
+--------------------+        |                                 |
|  stratum_asm_sema  |        |                                 |
| (structural/expr)  |        |                                 |
+----------+---------+        |                                 |
           |                  |                                 |
           +------------+     |     +---------------------------+
                        v     |     v
                  +---------------------------+
                  |        stratum_asm        |  target-aware,
                  | AsmModule (sections,      |  format-neutral
                  | items, symbols, fixups)   |  + AsmBridge trait
                  +-------------+-------------+
                                ^
                                | lower_to_oir / raise_from_oir
                                v
                  +---------------------------+  encode/decode  +---------------------+
                  |     ObjectLowering<B>     | <-------------> | stratum_asm_targets |
                  |     (AsmBridge impl)      |                 | (be/asm/*, 83 ISAs) |
                  +-------------+-------------+                 +---------------------+
                                ^
                                | ObjectModule (sections, symbols,
                                | relocations, segments, facts)
                                v
                  +---------------------------+
                  |        stratum_oir        |  format-neutral object model
                  +---------------------------+
```

### Object & Debug Layer (`OIR ↔ Binary`)

At the binary end, source/HIR provenance and assembled code converge on the
format-neutral **Object Intermediate Representation (OIR)** (`stratum_oir` in `ir/oir/`).
Object containers (`be/object/`) are symmetric codecs behind a single `OirBridge` trait
(`read` parses bytes into an `ObjectModule`, `write` serializes an `ObjectModule` back to
bytes), and `stratum_object_driver` (`be/object/driver/`) sniffs magic bytes to dispatch
to the matching codec. Debug codecs (`be/debug/`) adapt the `DebugInfo` embedded in OIR.

```text
    HIR / Source provenance              ASM / emitted code + target facts
   (FunctionRecord, LineRecord)       (sections, symbols, relocations,
               |                        segments, imports/exports, entry)
               |                                       |
               +------------------+   +----------------+
                                  v   v
                        +-----------------------+
                        |      stratum_oir      |  format-neutral model
                        | ObjectModule + arenas |  + OirBridge trait
                        +-----------+-----------+
                                    ^
                                    |  OirBridge (read / write)
        +----------------+----------+----------+---------------+
        ^                ^                     ^               ^
        v                v                     v               v
 +-------------+ +---------------+       +------------+ +--------------+
 | stratum_elf | | stratum_macho |       | stratum_pe | | stratum_wasm |
 +------+------+ +-------+-------+       +-----+------+ +------+-------+
        |                |                     |               |
    ELF32/64         32/64-bit             PE32/PE32+     standard +
    LE/BE            load cmds             data dirs      custom name
    e_machine        ad-hoc sign           imports/exp    wasm32-wasi
        |                |                     |               |
        +----------------+----------+----------+---------------+
                                    ^
                                    v
                        +-----------------------+
                        | stratum_object_driver |  magic-byte sniff + dispatch
                        +-----------------------+

  DebugInfo adapters on stratum_oir:
    stratum_dwarf    (.debug_* DIEs + line program)
    stratum_codeview (C13 line + symbol subsections)
    stratum_pdb      (MSF7 streams + RSDS id)
```

## Execution Verification & Emulation

Every ISA family tracked in [`targets/isa-support.toml`](targets/isa-support.toml) is
assigned an explicit execution verification tier under `emu/`: `stratum_emu` (`emu/core/`)
defines the core emulator trait and memory model, 16 compact architectures have native
clean-room emulators (`emu/<isa>/`), and `stratum_emu_external` (`emu/external/`) wraps
external black-box execution oracles (`qemu-user`, `qemu-system`, `wasmtime`, `simh`, and
GNU GDB `sim`). See [`docs/emulator-policy.md`](docs/emulator-policy.md) for the
verification tiers and rationale.

## Quick Start

Requires Rust **1.100.1** or newer (edition 2024; see [`rust-toolchain.toml`](rust-toolchain.toml)).

```sh
# Check, test, and build rustdoc across the workspace
cargo check --workspace --all-targets --all-features
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --all-features

# Lower C source to language-neutral HIR (stratum-c CLI)
cargo run -p stratum_c_driver -- --std c99 path/to/file.c

# Parse, assemble, or disassemble canonical Stratum assembly (stratum-asm CLI)
cargo run -p stratum_asm_driver -- assemble path/to/file.s -o path/to/file.o
cargo run -p stratum_asm_driver -- disassemble path/to/file.o

# Assemble GNU Assembler (GAS) syntax into an ELF object (stratum-gas-as CLI)
cargo run -p stratum_gas_as -- -o path/to/file.o path/to/file.s
```

## Workspace Layout

The workspace contains **214 crates** organized by compiler layer:

| Path | Crates | Role |
| --- | ---: | --- |
| `arena/`, `diagnostics/`, `utils/` | 3 | Shared index arenas (`stratum_arena`), spans/diagnostics (`stratum_diagnostics`), and utilities (`stratum_utils`) |
| `ir/hir/`, `ir/asm/`, `ir/oir/` | 3 | Neutral intermediate representations (`stratum_hir`, `stratum_asm`, `stratum_oir`) |
| `fe/c/` | 7 | Dialect-aware C frontend (`stratum_c_*`) and `stratum-c` CLI (`stratum_c_driver`) |
| `fe/asm/` | 3 | Canonical Stratum assembly parser (`stratum_asm_parser`), sema (`stratum_asm_sema`), and `stratum-asm` CLI (`stratum_asm_driver`) |
| `fe/gas/` | 88 | GNU `as`-compatible frontend (`stratum_gas`, core passes, 74 per-ISA adapters, golden/harness/conformance suites, `stratum-gas-as` CLI) |
| `be/asm/` | 84 | 83 per-ISA assembly backends (`stratum_asm_<isa>`) and `stratum_asm_targets` aggregate registry facade |
| `be/object/` | 5 | Symmetric object codecs (`stratum_elf`, `stratum_macho`, `stratum_pe`, `stratum_wasm`) and `stratum_object_driver` |
| `be/debug/` | 3 | Debug format adapters (`stratum_dwarf`, `stratum_codeview`, `stratum_pdb`) |
| `emu/` | 18 | Core emulator traits (`stratum_emu`), 16 native `#![no_std]` ISA emulators (`stratum_emu_<isa>`), and external runners (`stratum_emu_external`) |
| `targets/`, `fixtures/`, `oracle/` | — | 83-family ISA support registry (`targets/isa-support.toml`), checked-in golden fixtures, and offline oracle tooling |

All library crates in the workspace are `#![no_std]` (using `alloc`, with optional `std` features
for filesystem I/O and CLI binaries).

## Core & Workspace Crates

All **214 of 214** workspace crates are publishable under `Apache-2.0 OR MIT` and tracked in
[`release-plz.toml`](release-plz.toml) (`28` Tier 1 public-specification ISA families recording
only uncopyrightable bare hardware encoding facts from copyrighted official specifications + `55`
Tier 2 audited two-team clean-room black-box ISA families, plus all shared IR, frontend, object,
debug, emulator, aggregate, and CLI driver crates).

| Crate | Path | Publishable | Summary |
| --- | --- | --- | --- |
| `stratum_arena` | [`arena/`](arena/README.md) | Yes | Typed index arenas (`Id<T>`, `Arena<T>`) and string interner (`Symbol`, `Interner`) |
| `stratum_diagnostics` | [`diagnostics/`](diagnostics/README.md) | Yes | Source map with include/macro provenance, spans, and diagnostic rendering |
| `stratum_utils` | [`utils/`](utils/README.md) | Yes | Shared `no_std` collections and hashing utilities |
| `stratum_hir` | [`ir/hir/`](ir/hir/README.md) | Yes | Language-neutral High-level IR (`HirContext`, `HirNode`, `HirType`, `HirBridge`) |
| `stratum_asm` | [`ir/asm/`](ir/asm/README.md) | Yes | Target-aware, format-neutral assembly IR (`AsmModule`, `AsmBridge`, `TargetBackend`, `ObjectLowering`) |
| `stratum_oir` | [`ir/oir/`](ir/oir/README.md) | Yes | Format-neutral Object IR (`ObjectModule`, `OirBridge`, `TargetSpec`, `DebugInfo`) |
| `stratum_c_*` | [`fe/c/`](fe/c/driver/README.md) | Yes (7) | C89–C23 lexer, preprocessor, AST, parser, sema, HIR bridge, and `stratum-c` driver |
| `stratum_asm_parser` / `stratum_asm_sema` / `stratum_asm_driver` | [`fe/asm/`](fe/asm/driver/README.md) | Yes (3) | Canonical Stratum assembly parser, printer, semantic checker, and `stratum-asm` driver |
| `stratum_gas_*` | [`fe/gas/pipeline/`](fe/gas/pipeline/README.md) | Yes (88) | GNU `as`-compatible pipeline, core passes (`fe/gas/*`), 74 per-ISA adapters, and `stratum-gas-as` driver |
| `stratum_asm_*` | [`be/asm/targets/`](be/asm/targets/README.md) | Yes (84) | 83 per-ISA assembly backends (`be/asm/*`) and `stratum_asm_targets` aggregate facade |
| `stratum_elf` / `stratum_macho` / `stratum_pe` / `stratum_wasm` | [`be/object/`](be/object/driver/README.md) | Yes (5) | Symmetric `OirBridge` binary codecs and magic-byte `stratum_object_driver` |
| `stratum_dwarf` / `stratum_codeview` / `stratum_pdb` | [`be/debug/`](be/debug/dwarf/README.md) | Yes (3) | DWARF v5, CodeView C13, and PDB/MSF7 debug metadata codecs |
| `stratum_emu` / `stratum_emu_external` / `stratum_emu_*` | [`emu/core/`](emu/core/README.md) | Yes (18) | Core `#![no_std]` emulator interface, 16 native emulators, and external oracle runners |

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — frontend, assembly, and binary-end design principles
- [`docs/gas-compatibility.md`](docs/gas-compatibility.md) — current GNU `as` compatibility status and crate map
- [`docs/gas-isa-rollout.md`](docs/gas-isa-rollout.md) — per-ISA rollout process and licensing policy
- [`docs/emulator-policy.md`](docs/emulator-policy.md) — execution verification tiers and native emulator freeze policy
- [`be/asm/README.md`](be/asm/README.md) — 83-family assembly backend layout and design
- [`docs/provenance/README.md`](docs/provenance/README.md) — specification provenance and clean-room tracking
- [`oracle/README.md`](oracle/README.md) and [`oracle/emulator/README.md`](oracle/emulator/README.md) — offline GNU `as` and multi-arch emulator verification containers

## License

Licensed universally across the entire repository under either of
[Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option
(`Apache-2.0 OR MIT`, with zero license exceptions).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream copyright notices,
dependency attributions, and architecture-specification provenance boundaries.

All third-party product and architecture names referenced in this repository (including GNU,
Arm, Intel, AMD, RISC-V, IBM, MIPS, PowerPC, SPARC, W3C WebAssembly, and all other vendor
architecture names) are trademarks of their respective owners and are used solely for
descriptive and interoperability purposes.

# Stratum

[![ci](https://github.com/theseus-rs/stratum/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/theseus-rs/stratum/actions/workflows/ci.yml)
[![Documentation](https://docs.rs/stratum_hir/badge.svg)](https://docs.rs/stratum_hir)
[![Code Coverage](https://codecov.io/gh/theseus-rs/stratum/branch/main/graph/badge.svg)](https://codecov.io/gh/theseus-rs/stratum)
[![Latest version](https://img.shields.io/crates/v/stratum_hir.svg)](https://crates.io/crates/stratum_hir)
[![License](https://img.shields.io/crates/l/stratum_hir)](https://github.com/theseus-rs/stratum#license)
[![Semantic Versioning](https://img.shields.io/badge/%E2%9A%99%EF%B8%8F_SemVer-2.0.0-blue)](https://semver.org/spec/v2.0.0.html)

Stratum is an experimental compiler toolkit written in Rust. You can compile C programs
through HIR, MIR, LIR, assembly, and object files, run them in an interpreter, or work
directly with assembly and object files. The command-line tools share the same
intermediate representations (IRs) as the Rust libraries.

| Tool | What you can do |
| --- | --- |
| [`stratum-c`](fe/c/driver/README.md) | Print C tokens, the syntax tree, HIR, MIR, LIR, or assembly, or emit native binary objects (`--emit obj`: ELF, Mach-O, PE, or Wasm). |
| [`stratum-mir`](mir/driver/README.md) | Parse, verify, optimize, or run textual MIR. Convert supported MIR back to HIR. |
| [`stratum-lir`](lir/driver/README.md) | Parse, verify, lower MIR to LIR, run register allocation/frame layout, interpret LIR, raise LIR back to MIR, or emit assembly and native object files. |
| [`stratum-asm`](fe/asm/driver/README.md) | Check canonical Stratum assembly, assemble it into ELF objects, or disassemble supported ELF objects. |
| [`stratum-gas-as`](fe/gas/as/README.md) | Assemble GNU Assembler (GAS) source into relocatable objects for a selected target. |

Native code generation from C through LIR covers all **83 ISA families** (103 target ABI
profiles across 8-, 16-, 32-, and 64-bit little- and big-endian targets, emitting ELF, Mach-O,
PE, WebAssembly, and bare-metal emulator flat images). The assembly tools also work
independently across all 83 ISA families.

## Quick start

Use Rust 1.101.0 or newer. With rustup, the repository selects the
[pinned toolchain](rust-toolchain.toml) automatically. Run the commands from the
repository root in a POSIX shell. Each example uses its own temporary directory.

### Optimize and run a C function

`stratum-c` prints HIR by default. Use `--emit mir` to save a module that `stratum-mir`
can verify, optimize, and interpret.

```sh
work=$(mktemp -d)
printf '%s\n' 'int main(void) { return 6 * 7; }' > "$work/answer.c"

cargo run -q --bin stratum-c -- --emit mir "$work/answer.c" > "$work/answer.mir"
cargo run -q --bin stratum-mir -- verify "$work/answer.mir"
cargo run -q --bin stratum-mir -- opt -O2 "$work/answer.mir" -o "$work/optimized.mir"
cargo run -q --bin stratum-mir -- run "$work/optimized.mir"
```

The interpreter calls `main` and prints `i32 42`. To see how the optimizer folded the
multiplication into a constant, compare the two modules. `--compact` hides source spans
and debug metadata.

```sh
cargo run -q --bin stratum-mir -- parse --compact "$work/answer.mir"
cargo run -q --bin stratum-mir -- parse --compact "$work/optimized.mir"
```

### Lower C through LIR to assembly and native object files

`stratum-c` can compile C all the way through LIR to canonical assembly (`--emit asm`) or a
native binary object (`--emit obj`: ELF, Mach-O, PE, or WebAssembly) for any of the 103 target
profiles across all 83 ISA families, and `stratum-lir` lets you inspect, allocate, interpret,
or lower textual LIR directly.

```sh
work=$(mktemp -d)
printf '%s\n' 'int main(void) { return 6 * 7; }' > "$work/answer.c"

cargo run -q --bin stratum-c -- --emit lir --target x86_64-linux-gnu -O2 "$work/answer.c" -o "$work/answer.lir"
cargo run -q --bin stratum-lir -- run "$work/answer.lir"
cargo run -q --bin stratum-c -- --emit asm --target aarch64-linux-gnu -O2 "$work/answer.c" > "$work/answer.asm"
cargo run -q --bin stratum-c -- --emit obj --target x86_64-linux-gnu -O2 "$work/answer.c" -o "$work/answer.o"
```

### Assemble and inspect an x86-64 ELF object

The example [`call_program.s`](fixtures/gas/x86_64-linux-gnu/emit/call_program.s)
defines `foo` and leaves `ext` for the linker to resolve. The repository includes the
matching object from GNU `as`, so you can compare the bytes without installing GNU Binutils.

```sh
work=$(mktemp -d)
fixture=fixtures/gas/x86_64-linux-gnu/emit/call_program
cargo run -q --bin stratum-gas-as -- --target x86_64-linux-gnu -o "$work/call.o" "$fixture.s"
cmp "$fixture.o" "$work/call.o"
```

Now disassemble the object into canonical Stratum assembly and reassemble it. The
`.fixup` records in `call.asm` describe relocations for the two calls and the jump.

```sh
cargo run -q --bin stratum-asm -- disassemble "$work/call.o" > "$work/call.asm"
grep '^\.fixup ' "$work/call.asm"
cargo run -q --bin stratum-asm -- assemble "$work/call.asm" -o "$work/rebuilt.o"
cargo run -q --bin stratum-asm -- disassemble "$work/rebuilt.o" | cmp "$work/call.asm" -
```

Both `cmp` commands succeed silently. The first compares the GAS output byte for byte.
The second compares the canonical assembly because the rebuilt ELF file can have a
different layout.

## Pipeline

The optimizer works on target-neutral MIR, [`stratum_lir`](ir/lir/README.md) commits ABI
calling conventions, data layout, register roles, and stack frames, and the assembler lowers
canonical assembly IR (ASM) into object files. The [architecture guide](docs/architecture.md)
explains the design.

```mermaid
flowchart LR
    C["C source"] --> HIR
    HIR <--> MIR
    MIR <--> LIR
    LIR --> ASM
    ASM <--> OIR
    OIR <--> Binary["Binary"]
```

### C frontend, MIR, and LIR

```mermaid
flowchart LR
    C["C source"] -->|Preprocess| Tokens
    Tokens -->|Parse| AST["C syntax tree"]
    AST --> Sema["C diagnostics"]
    AST -->|Lower| HIR
    HIR <--> MIR
    MIR --> Opt["Optimizer"]
    MIR --> Run["MIR Interpreter"]
    MIR <--> LIR
    LIR --> Alloc["Peephole + Regalloc + Frame"]
    Alloc --> LirRun["LIR Interpreter"]
    Alloc --> Codegen["Instruction Selection → ASM / OIR"]
```

The C frontend defaults to C23. Use `--std` to select `c89`/`c90`, `c99`, `c11`,
`c17`/`c18`, or `c23`. The [C bridge](fe/c/bridge/README.md) preserves the structure
of the C89/C99 core. Some newer constructs parse successfully but lack a dedicated
HIR representation.

[`stratum_hir`](ir/hir/README.md) keeps named bindings, lexical scopes, and structured
control flow. `stratum_hir::resolve` records symbol and type information in `ResolvedHir`
without changing the original tree.

[`stratum_mir`](ir/mir/README.md) represents functions as control-flow graphs in static
single assignment (SSA) form, with parameters on basic blocks. `HirMirBridge` lowers HIR
to verified MIR. The `stratum-mir raise` command reconstructs HIR and rejects constructs
that HIR cannot express, such as SIMD vectors and unwinding.

To optimize while emitting MIR, pass `--emit mir -O2` to `stratum-c`. Add `--layout lp64`
to let the optimizer evaluate layout-dependent expressions such as `sizeof`. To choose
individual passes on an existing module, use `stratum-mir opt --passes mem2reg,simplify_cfg,dce`.

[`stratum_lir`](ir/lir/README.md) bridges target-neutral MIR to all **83 ISA families**
(103 concrete `LirTarget` ABI profiles, including x86-64/x86-32, AArch64/ARM32, RISC-V 64/32,
WebAssembly 32/64, major RISC/CISC ISAs, all 16 native Rust emulator ISAs, and the remaining
catalog ISAs). It models explicit `Virtual -> Allocated -> Framed` stages with peephole cleanup,
linear-scan register allocation with parallel-copy cycle resolution, stack frame finalization, a
`#![no_std]` reference interpreter, a lossless bidirectional `MirLirBridge` (`MIR <-> LIR`),
and native instruction selection emitting `AsmModule`, `ObjectModule` (ELF / Mach-O / PE /
Wasm), freestanding executables, and bare-metal emulator flat images.

### Assembly and instruction encoding

```mermaid
flowchart LR
    Canonical["Stratum assembly"] <--> ASM["AsmModule"]
    GAS["GAS source"] --> ASM
    ASM <--> Bridge["ObjectLowering"]
    Bridge <--> Backend["TargetBackend"]
    Bridge <--> OIR["ObjectModule"]
    ASM --> Emit["GAS object writer"]
```

Both frontends build an [`AsmModule`](ir/asm/README.md) containing sections, labels,
instructions, and fixups. The canonical assembler uses `ObjectLowering` and a
[per-architecture backend](be/asm/README.md) to encode instructions and turn unresolved
fixups into relocations. Disassembly reverses that process for supported ELF objects.

The [GAS pipeline](fe/gas/pipeline/README.md) expands macros, evaluates conditionals,
and computes section layout. Its [object writer](fe/gas/emit/README.md) uses the module
and layout to produce ELF, Mach-O, COFF, `a.out`, or WebAssembly objects, depending
on the target.

### Object files and debug information

```mermaid
flowchart TD
    OIR["ObjectModule"] <--> ELF["ELF"]
    OIR <--> MachO["Mach-O"]
    OIR <--> PE["PE/COFF"]
    OIR <--> Wasm["WebAssembly"]
    OIR --- Debug["DebugInfo"]
    Debug <--> DWARF["DWARF"]
    Debug <--> CV["CodeView"]
    Debug <--> PDB["PDB/MSF"]
```

The [object IR (OIR)](ir/oir/README.md) stores sections, symbols, relocations, and
format-specific metadata in an `ObjectModule`. The [object driver](be/object/driver/README.md)
selects an `OirBridge` codec using the file's magic bytes when reading and the module's
format when writing. A linker handles relocation resolution.

The [DWARF](be/debug/dwarf/README.md), [CodeView](be/debug/codeview/README.md), and
[PDB](be/debug/pdb/README.md) adapters work with the module's `DebugInfo`, which maps
code addresses back to functions and source locations.

## Target support

The [target registry](targets/isa-support.toml) lists 83 instruction set architecture
(ISA) families, their aliases, byte orders, object formats, and execution options.

- **Instruction coverage** varies by backend. Some preserve unrecognized instructions
  as raw bytes or words so they survive disassembly and reassembly.
- **GNU `as` compatibility** covers 74 families with varying instruction and relocation
  support. The [compatibility report](docs/gas-compatibility.md) lists the inputs
  checked for byte-identical output against [offline fixtures](fixtures/gas/README.md).
- **Execution checks** use [native Rust emulators](emu/core/README.md) for 16 families
  and [external runners](emu/external/README.md) for 37. The remaining 30 rely on
  encoding, disassembly, and fixture comparisons. See the [emulator policy](docs/emulator-policy.md).

## Workspace layout

All 218 crates are publishable and listed in [`release-plz.toml`](release-plz.toml).
The libraries use `#![no_std]` with `alloc`. The command-line tools enable the `std`
feature by default for filesystem access and terminal I/O.

| Path | Crates | Contents |
| --- | ---: | --- |
| [`arena/`](arena/README.md), [`diagnostics/`](diagnostics/README.md), [`utils/`](utils/README.md) | 3 | Typed arenas, string interning, source maps, diagnostics, and collections |
| [`ir/`](ir/) | 5 | [HIR](ir/hir/README.md), [MIR](ir/mir/README.md), [LIR](ir/lir/README.md), [ASM](ir/asm/README.md), and [OIR](ir/oir/README.md) |
| [`fe/c/`](fe/c/) | 7 | C lexer, preprocessor, syntax tree, parser, semantic checks, HIR bridge, and [`stratum_c_driver`](fe/c/driver/README.md) |
| [`mir/driver/`](mir/driver/) | 1 | [`stratum_mir_driver`](mir/driver/README.md) for textual MIR |
| [`lir/driver/`](lir/driver/) | 1 | [`stratum_lir_driver`](lir/driver/README.md) for textual LIR and codegen |
| [`fe/asm/`](fe/asm/) | 3 | [Parser and printer](fe/asm/parser/README.md), [semantic checks](fe/asm/sema/README.md), and [`stratum_asm_driver`](fe/asm/driver/README.md) |
| [`fe/gas/`](fe/gas/) | 88 | [GAS pipeline](fe/gas/pipeline/README.md), per-ISA adapters, conformance tests, and [`stratum_gas_as`](fe/gas/as/README.md) |
| [`be/asm/`](be/asm/README.md) | 84 | Instruction backends and the [target registry](be/asm/targets/README.md) |
| [`be/object/`](be/object/) | 5 | [ELF](be/object/elf/README.md), [Mach-O](be/object/macho/README.md), [PE/COFF](be/object/pe/README.md), [WebAssembly](be/object/wasm/README.md), and [format detection](be/object/driver/README.md) |
| [`be/debug/`](be/debug/) | 3 | DWARF, CodeView, and PDB/MSF adapters |
| [`emu/`](emu/) | 18 | Emulator interface, native emulators, and external runners |

## Development

Run these checks from the workspace root. The last command treats rustdoc warnings
as errors.

```sh
cargo check --workspace --all-targets --all-features
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --all-features
```

- [Architecture](docs/architecture.md) explains the IR boundaries, crate dependencies,
  and how to add a language frontend.
- [GAS ISA rollout](docs/gas-isa-rollout.md) describes how to add target support.
  [Provenance records](docs/provenance/README.md) document the 28 backends based on
  public specifications and the 55 developed through two-team clean-room testing.
- [Assembler fixtures](oracle/README.md) and [emulator tooling](oracle/emulator/README.md)
  describe how to compare Stratum with external tools offline.

## License

Stratum is available under the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT License](LICENSE-MIT), at your option (`Apache-2.0 OR MIT`).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for dependency attributions,
copyright notices, and architecture specification sources. Third-party product and
architecture names are trademarks of their respective owners and are used for
identification and interoperability.

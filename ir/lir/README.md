# `stratum_lir`

The **Low-level Intermediate Representation (LIR)**, register allocator, reference interpreter,
and native `LIR -> ASM -> OIR` code generator for Stratum.

LIR sits between target-neutral MIR and target assembly (ASM), committing concrete data layout,
stack frames, calling-convention roles, virtual-to-physical register allocation, and instruction
selection:

```mermaid
flowchart LR
    Source["Source"] <--> HIR["HIR"]
    HIR <--> MIR["MIR (SSA + CFG)"]
    MIR <--> LIR["LIR (roles + layout)"]
    LIR --> ASM["ASM"]
    ASM <--> OIR["OIR"]
    OIR <--> Binary["Binary"]
```

## What it provides

- **Target-committed roles & layout (`LirModule`, `LirTarget`, `StackFrame`, `VReg`, `PhysReg`)**:
  explicit calling conventions, register files, and data layouts across all **83 ISA families**
  in `targets/isa-support.toml` (**103 concrete `LirTarget` ABI profiles**, covering 8-, 16-,
  32-, and 64-bit little- and big-endian architectures including x86-64/x86-32, AArch64/ARM32,
  RISC-V 64/32, WebAssembly 32/64, MIPS/PowerPC/LoongArch/SPARC/s390x/Alpha/PA-RISC/m68k/SH,
  all 16 native Rust emulator ISAs, and the remaining 53 catalog ISAs); byte-flattened static
  globals with relocations; aligned stack frame slots; and explicit
  `Virtual -> Allocated -> Framed` compilation stages.
- **Strict verifier (`verify_module`)**: checks type consistency, stage invariants, physical
  register class compatibility, CFG termination, ABI role alignment, and frame layout bounds.
- **Lossless textual format (`dump` / `dump_compact` / `parse_module`)**: canonical round-trip
  textual LIR preserving spans, debug bindings, register roles, and physical allocations.
- **Bidirectional `MIR <-> LIR` bridge (`LirBridge` / `MirLirBridge`)**: lowers MIR aggregates,
  bit-fields, symbolic GEPs, `sizeof`/`alignof`, SSA block parameters, and calls into
  layout-committed LIR, and raises LIR back into verified MIR.
- **Peephole passes, register allocator & frame lowering (`peephole`, `allocate_registers`,
  `finalize_frames`)**: address folding, trivial move elimination, liveness analysis, linear-scan
  allocation with fixed ABI constraints and call-clobber spilling, cycle-safe parallel-copy
  resolution, and prologue/epilogue frame sizing.
- **Reference `#![no_std]` interpreter (`LirInterpreter`)**: executes `Virtual`, `Allocated`, or
  `Framed` LIR modules directly against flat memory and stack frames for differential testing
  against `MirInterpreter`.
- **Native code generation (`lower_to_asm`, `emit_object`, `emit_elf_bytes`,
  `emit_native_object_bytes`, `emit_executable_bytes`, `emit_flat_image`)**: per-ISA
  instruction-selection modules under `src/isel/` (matching all 83 `IsaFamily` variants) emit
  structured `stratum_asm::AsmModule` instructions, lower through `ObjectLowering` into
  `stratum_oir` / native container binaries (ELF, Mach-O, PE, and WebAssembly), link bare-metal
  `FlatImage` machine code for all 16 native Rust emulators, and emit freestanding executables
  for host and WebAssembly execution tests.

## Features

`stratum_lir` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

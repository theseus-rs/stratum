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
- **Bidirectional `MIR <-> LIR` bridge (`LirBridge` / `MirLirBridge`)**: lowers full MIR —
  aggregates, bit-fields (including relocations inside bit-field struct constants), symbolic GEPs,
  `sizeof`/`alignof`, SSA block parameters, `i128` and sub-128 wide integers, IEEE-754 `f128`,
  fixed-length SIMD vectors (`vec<N x T>` with OOB bounds traps), `frem`, libm rounding/FMA
  (`floor`/`ceil`/`trunc`/`round`/`fma`), 64-bit/128-bit `mul_with_overflow`, variadic `va_*`,
  and `Invoke`/`Throw`/`Resume` unwinding — into target-portable layout-committed LIR, and raises
  LIR back into verified MIR.
- **Peephole passes, register allocator & frame lowering (`peephole`, `allocate_registers`,
  `finalize_frames`)**: address folding, trivial move elimination, liveness analysis, linear-scan
  allocation with fixed ABI constraints and call-clobber spilling, cycle-safe parallel-copy
  resolution, and prologue/epilogue frame sizing.
- **Reference `#![no_std]` interpreter (`LirInterpreter`)**: executes `Virtual`, `Allocated`, or
  `Framed` LIR modules directly against flat memory and stack frames for differential testing
  against `MirInterpreter`.
- **Native code generation, TLS, unwind/stackmaps, and multi-object linker (`lower_to_asm`,
  `emit_object`, `emit_elf_bytes`, `emit_native_object_bytes`, `emit_executable_bytes`,
  `emit_flat_image`, `link_lir_modules`, `link_objects_to_executable`,
  `emit_linked_executable_bytes`)**: per-ISA instruction-selection modules under `src/isel/`
  (matching all 83 `IsaFamily` variants) emit structured `stratum_asm::AsmModule` instructions,
  full-stack TLS (`TData`/`TBss` across ELF `SHF_TLS`/`PT_TLS`, Mach-O
  `__thread_data`/`__thread_bss`, PE `.tls`/`.tlsdir`, and Wasm `$__tls_base`), DWARF `.eh_frame`
  unwind tables and LLVM Stack Map v3 (`.llvm_stackmaps`), relocatable objects (`ELF` `ET_REL`,
  `Mach-O` `MH_OBJECT`, `PE` COFF `.obj`), real WebAssembly Import Sections, bare-metal
  `FlatImage` linking for all 16 native Rust emulators, and multi-object static + external/runtime
  linking into runnable executables.

## Features

`stratum_lir` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

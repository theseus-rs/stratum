# `stratum_mir`

The shared **Mid-level Intermediate Representation (MIR)** for Stratum.

MIR sits between high-level structured HIR and layout-committed LIR:

```mermaid
flowchart LR
    Source["Source"] <--> HIR["HIR"]
    HIR <--> MIR["MIR (SSA + CFG)"]
    MIR <--> LIR["LIR (roles + layout)"]
    LIR <--> ASM["ASM"]
    ASM <--> OIR["OIR"]
    OIR <--> Binary["Binary"]
```

## What it provides

- **SSA + CFG model (`MirModule`, `MirFunction`, `BasicBlock`, `InstKind`, `Terminator`)**:
  block-parameter SSA with function-scoped `StackSlot`s, dynamic `Alloca`/`StackSave`/`StackRestore`,
  opaque pointers (`ptr`), arbitrary-width signless integers (`i1`–`i128`), exact-bit floats
  (`f32`, `f64`, `f128`), fixed-width SIMD vectors (`vec<N x T>`), symbolic aggregates, atomics,
  intrinsics (`memcpy`/`memmove`/`memset`, variadics, bit/overflow/math), tail calls (`ReturnCall`),
  and block-parameter unwinding (`Invoke`/`Resume`/`Throw`).
- **Target-neutrality with optional `DataLayout`**: symbolic aggregates and `SizeOf`/`AlignOf`
  ops stay target-neutral by default; an explicit `DataLayout` resolves ABI layout for constant
  folding and interpretation.
- **Strict verifier**: validates type well-formedness, CFG termination, SSA single-definition and
  dominance, block-parameter edge signatures, and instruction operand/result semantics.
- **Lossless textual format**: Cranelift/LLVM-inspired SSA dumper (`dump` / `dump_compact`) and
  parser (`parse_module`) with provenance round-tripping.
- **Bidirectional `HIR <-> MIR` bridge (`MirBridge`, `HirMirBridge`)**: lowers resolved HIR into
  MIR and raises MIR back to structured HIR (`if`/`else`, `while`, `switch`, with `goto` fallback
  for irreducible CFGs).
- **Analyses & optimization suite (`opt`)**: dominators, natural loops, escape/alias analysis,
  `sroa`, `mem2reg`, `simplify_cfg`, `sccp`, `inst_combine`, `gvn`, `licm`, `dse`, `dce`/`adce`,
  `inline`, `tco`, and `loop_unroll` under `O0`/`O1`/`O2` or custom pass pipelines.
- **Reference `#![no_std]` interpreter (`interp`)**: Miri-style provenance-tracked byte memory,
  step/depth fuel limits, true tail-call frame reuse, unwinding, and host `ExternCallHandler` hooks.

## Features

`stratum_mir` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

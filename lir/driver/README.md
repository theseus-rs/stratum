# `stratum_lir_driver` (`stratum-lir`)

Command-line driver for the Stratum LIR low-level intermediate representation (`stratum_lir`).

## Subcommands

- `stratum-lir parse [--compact] <file.lir>` — parse, verify, and canonically re-emit textual LIR.
- `stratum-lir verify <file.lir>` — parse and strictly verify LIR invariants.
- `stratum-lir lower [--target <name>] [--allocate] [--compact] <file.mir> [-o <out.lir>]` — lower textual MIR into layout-committed LIR (optionally running peephole optimization, register allocation, and frame finalization).
- `stratum-lir alloc [--compact] <file.lir> [-o <out.lir>]` — run peephole optimization, register allocation, and frame layout on a virtual LIR module.
- `stratum-lir run [--entry <fn>] [--fuel <steps>] <file.lir>` — execute an LIR module using the `#![no_std]` reference interpreter.
- `stratum-lir raise <file.lir>` — raise LIR back to Stratum MIR and print canonical MIR.
- `stratum-lir emit-asm <file.lir> [-o <out.asm>]` — lower LIR into canonical Stratum assembly (`AsmModule`) and print its dump.
- `stratum-lir emit-obj <file.lir> -o <out.o>` — compile LIR to a native object/binary file (ELF, Mach-O, PE, or WebAssembly) for any of Stratum's 103 target profiles across all 83 ISA families.
- `stratum-lir --help | --version | --license | --third-party-notices`

## License

Dual-licensed under `Apache-2.0 OR MIT`.

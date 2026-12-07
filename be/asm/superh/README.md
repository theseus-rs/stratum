# `stratum_asm_superh`

SuperH assembly target backend for Stratum.

The backend covers all 234 assignment rows in the Renesas SH-4 Software Manual
Revision 6.00, including integer, branch, system-control, cache, single- and
double-precision FPU, FPU-control, and graphics forms. The 235-form inventory
adds a lossless raw word. Reserved or extension-specific 16-bit words round-trip
through `insn`/`.word`/`.short`/`.inst`.

The precise source hash, exact assignment manifest, runtime-FPSCR ambiguity,
and exclusions are recorded in [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/superh/AUDIT.md). SH-2A 32-bit instructions,
SH-4A additions, and DSP/device-specific extensions are outside the declared
SH-4 scope.

Post-increment and pre-decrement addressing are represented with target operands:
`target(postinc, reg(r4,gpr,4))` and `target(predec, reg(r4,gpr,4))`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

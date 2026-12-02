# `stratum_asm_epiphany`

Adapteva Epiphany (eCore) clean-room structured instruction encoder and decoder backend for
Stratum.

Covers the variable-width 16-bit and 32-bit little-endian Epiphany instruction set: branches,
register jumps and return, displacement and indexed loads/stores (pre-modify and post-modify),
atomic `testset*`, immediate/conditional/special-register moves, integer ALU/shifts/bit-field
operations, FPU/IALU2 operations, system and control instructions, and lossless raw preservation
(`insn32` / `insn16` / `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

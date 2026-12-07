# `stratum_asm_mcore`

Motorola / Freescale M-CORE clean-room structured instruction encoder and decoder backend for
Stratum.

Covers the fixed 16-bit bi-endian M-CORE instruction set: zero-operand and trap instructions,
single-register, quad/multiple memory (`ldq`/`stq`/`ldm`/`stm`), two-register ALU/shift/multiply,
control register and PSR operations, 5-bit and 7-bit immediate operations (including `bmaski`/`bgeni`
`movi` lowering and mask aliases), PC-relative literal loads and indirect jumps, scaled-displacement
loads/stores, PC-relative branches, backward `loopt`, and lossless raw preservation (`insn16` /
`insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

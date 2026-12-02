# `stratum_asm_mt`

Morpho Technologies MT (MS1 / MS2) clean-room structured instruction encoder and decoder backend
for Stratum.

Covers the fixed 32-bit big-endian MT instruction set: core mRISC ALU, shift, load-upper, memory,
branch, jump, call, hardware loop, and system instructions, all MS1 and MS2 reconfigurable array
coprocessor instructions, and lossless raw preservation (`insn32` / `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

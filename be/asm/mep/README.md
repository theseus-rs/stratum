# `stratum_asm_mep`

Clean-room Toshiba `MeP` 32-bit bi-endian RISC assembly backend for Stratum.

Implements structured 16-bit and 32-bit encoding and decoding in both little-endian and big-endian
halfword order across ALU, immediate, shift, bit-memory, indirect/short-`$sp`/short-`$tp`/16-bit
displacement/24-bit absolute loads and stores, control registers, control bus, conditional and
unconditional branches, hardware loops, DSP/MAC, and coprocessor forms, plus `insn32`/`insn16`/`insn8`
raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

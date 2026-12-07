# `stratum_asm_ft32`

FT32 clean-room structured instruction encoder and decoder backend for Stratum.

Covers the 32-bit little-endian FT32 instruction set: primary ALU/shift/bit operations, compare
operations, extended ALU/multiply/divide/stream/string operations, indexed and absolute RAM and
program-memory loads/stores, 20-bit constant loads, direct and indirect control flow, stack/frame
operations, system instructions, and lossless raw preservation (`insn32` / `insn8`) for unallocated
bit patterns and trailing bytes.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

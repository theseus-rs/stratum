# `stratum_asm_xstormy16`

Sanyo Xstormy16 clean-room assembly backend for Stratum.

Implements structured little-endian 16/32-bit Sanyo Xstormy16 instruction encoding and decoding under Stratum's two-team clean-room black-box policy (`cleanroom-black-box`; see `AUDIT.md`), covering register/immediate ALU and moves, shifts, bit operations, register-indirect memory moves, stack operations, and relative branches, plus lossless raw preservation (`insn16`, `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

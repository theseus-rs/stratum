# `stratum_asm_visium`

Visium GR6 clean-room assembly backend for Stratum.

Implements structured big-endian 32-bit even-parity Visium GR6 instruction encoding and decoding under Stratum's two-team clean-room black-box policy (`cleanroom-black-box`; see `AUDIT.md`), covering three-register ALU, shifts, 16-bit immediate operations, multiply/divide, indexed memory reads/writes, and conditional branches, plus lossless raw preservation (`insn32`, `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

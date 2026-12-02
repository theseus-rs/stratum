# `stratum_asm_z8k`

Zilog Z8000 clean-room assembly backend for Stratum.

Implements structured big-endian 16/32-bit Zilog Z8000 instruction encoding and decoding under Stratum's two-team clean-room black-box policy (`cleanroom-black-box`; see `AUDIT.md`), covering word and byte register ALU operations, immediate/indirect/direct/indexed loads and stores, unary operations, short immediates, shifts, rotates, and stack operations, plus lossless raw preservation (`insn16`, `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

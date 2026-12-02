# `stratum_asm_xgate`

Freescale XGATE clean-room assembly backend for Stratum.

Implements structured big-endian 16-bit Freescale XGATE instruction encoding and decoding under Stratum's two-team clean-room black-box policy (`cleanroom-black-box`; see `AUDIT.md`), covering inherent operations, register ALU and bitfield forms, register/immediate shifts, 8-bit low/high immediates, indexed load/store, register transfers, semaphores, and PC-relative branches, plus lossless raw preservation (`insn16`, `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

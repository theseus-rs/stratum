# `stratum_asm_vax`

DEC VAX clean-room assembly backend for Stratum.

Implements structured little-endian variable-length DEC VAX instruction encoding and decoding under Stratum's two-team clean-room black-box policy (`cleanroom-black-box`; see `AUDIT.md`), including register, short-literal, immediate, register-deferred, and byte/word/long displacement addressing modes, plus lossless raw preservation (`insn8`, `insn16`, `insn32`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_mn10300`

MN10300 / AM30 / AM33 / `AM33_2` structured clean-room assembly backend for Stratum (maintained under Stratum's two-team clean-room black-box policy; `cleanroom-black-box`; see `AUDIT.md`).

Implements variable-length (1 to 7 byte) little-endian encoding and decoding across the base AM30
instruction set, AM30 user-defined DSP extensions, AM33 unified 4-bit register ALU/memory/MAC/DSP
and `0xF7` dual-issue parallel formats, `AM33_2` IEEE-754 single/double floating-point instructions,
and `insn8` raw-byte preservation fallback for unassigned or truncated byte sequences.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

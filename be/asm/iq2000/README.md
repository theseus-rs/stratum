# `stratum_asm_iq2000`

Vitesse / Sitera IQ2000 (PRISM) clean-room structured instruction encoder and decoder backend for
Stratum.

Covers the fixed 32-bit big-endian IQ2000 instruction set: R-type ALU, shifts, masked shifts, byte
merge, rotate-and-mask (`ram`), immediate ALU and load-upper, byte/halfword/word/doubleword loads
and stores, PC-relative and bit-test branches, direct and register jumps, CP0/CP1/CP2/CP3
coprocessor, lookup-engine, SRAM, and packet-buffer instructions, and lossless raw preservation
(`insn32` / `insn8`).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

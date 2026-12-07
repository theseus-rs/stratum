# `stratum_asm_d10v`

Clean-room Mitsubishi / Renesas D10V 32-bit big-endian VLIW assembly backend for Stratum.

Implements structured encoding and decoding for 32-bit D10V packets: short 15-bit sub-instructions
across Either, MU, and IU execution units (standalone container placement plus `pkt.par` / `pkt.lr`
/ `pkt.rl` dual-issue packets), all long 32-bit ALU, immediate, branch, repeat, memory, divide, and
accumulator forms, and `insn32`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_ip2k`

Clean-room Ubicom IP2K (IP2022) 16-bit big-endian assembly backend for Stratum.

Implements structured encoding and decoding for zero-operand, interrupt-return, program-page,
clock-speed, file-register (`(IP)`, direct `1..255`, `off(DP)`, `off(SP)`), 8-bit literal,
bit-manipulation/skip, and direct `call`/`jmp` instructions, with `insn16`/`insn8` raw preservation
fallbacks for unallocated bit patterns and trailing odd bytes.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

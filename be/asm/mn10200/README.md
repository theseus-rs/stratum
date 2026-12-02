# `stratum_asm_mn10200`

MN10200 structured clean-room assembly backend for Stratum (maintained under Stratum's two-team clean-room black-box policy; `cleanroom-black-box`; see `AUDIT.md`).

Implements a complete 1-to-5-byte little-endian MN10200 structured encoder and decoder covering
data/address/special registers (`d0`–`d3`, `a0`–`a3`, `mdr`, `psw`), register-indirect,
displacement, indexed, and absolute memory transfers (`mov`, `movb`, `movbu`, `movx`), arithmetic
and logic, shifts/rotates, sign/zero extensions, bit operations, 16-bit and 24-bit conditional
branches, jumps, calls, and control instructions, plus `insn8` raw-byte preservation fallback.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

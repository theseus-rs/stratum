# `stratum_asm_d30v`

Clean-room Mitsubishi / Renesas D30V 64-bit big-endian VLIW assembly backend for Stratum.

Implements structured encoding and decoding for 64-bit D30V packets (`||`, `->`, `<-`, and 64-bit
long `FM = 11` with split 32-bit immediates), execution condition predicates (`/al`, `/tx`, `/fx`,
`/xt`, `/xf`, `/tt`, `/tf`), integer/SIMD ALU, logic, shift, rotate, bit, flag, compare, memory,
modulo, branch/jump/repeat, system/control, and IU-only multiply/MAC/saturate/accumulator forms,
plus `insn64`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

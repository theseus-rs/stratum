# `stratum_asm_metag`

Clean-room Imagination `MetaG` 32-bit little-endian assembly backend for Stratum.

Implements structured 32-bit little-endian encoding and decoding across core data-unit (`D0`/`D1`)
and address-unit (`A0`/`A1`) ALU, shift, multiply, compare/test/min/max, quad-mask logic, branch,
cross-unit move/swap, `KICK`/`TTMOV`/`RTI`/`RTH`, lock, bit-extract, indexed/update/base-offset
load and store, multi-register transfer (`MSET*`/`MGET*`/`MMOV*`/`MDRD`), memory-to-memory
(`XFRD`/`XFRL`), cache (`DCACHE`/`CACHEWD`/`CACHEWL`/`CACHERL`/`ICACHE`), `SWITCH`, Floating-Point
Unit (`FX.*`/`ACF.0`), and DSP (`AC0`/`AC1`, RAM pointers, templates `T0`–`T7`/`TF`) forms, plus
`insn32`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

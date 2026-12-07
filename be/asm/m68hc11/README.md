# `stratum_asm_m68hc11`

Clean-room M68HC11 assembly backend for Stratum.

The backend implements all 316 forms recorded from the official NXP/Freescale
*M68HC11 Reference Manual*, Revision 6.1 (May 21, 2007; retrieved from the
official NXP locator with SHA-256
`37fa698066de1928c1eca5af7397516103eafe9ed0566530c8db021bffbb1218`). It
encodes and canonically decodes
typed immediate, direct, extended, X/Y-indexed, absolute-target, and resolved
PC-relative operands. The `test` instruction is available only when the
`test-mode` target feature is enabled.

This package covers the M68HC11 base instruction set only. It does not claim
M68HC12, HCS12, S12X, XGATE, source-syntax, pseudo-instruction, directive,
relaxation, or relocation-selection support. The neutral byte-token lowering
and canonical alias policy are documented in
[`cleanroom/LOWERING.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m68hc11/cleanroom/LOWERING.md).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

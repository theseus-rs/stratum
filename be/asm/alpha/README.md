# `stratum_asm_alpha`

Clean-room DEC Alpha assembly backend for Stratum.

The backend decodes and encodes all 503 common-architecture numeric assignments across
integer, floating-point, BWX, CIX, MVI, FIX, branch, memory, jump, miscellaneous, and
numeric `CALL_PAL` forms. The `nop` pseudo-operation and a lossless raw word make 505 public
forms. Unassigned or implementation-specific 32-bit words are preserved with raw
`insn`/`.word`/`.inst` operands.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/alpha/AUDIT.md) and
[`docs/provenance/cleanroom/alpha.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/alpha.toml)).
The Stratum implementation and neutral assignment table are first-party work licensed
`Apache-2.0 OR MIT`, with validation evidence maintained in
[`docs/provenance/backends/families.json`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/backends/families.json).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_m6800`

Clean-room Motorola 6800 assembly target backend for Stratum.

The backend covers all 197 structured MC6800 machine-code slots across inherent, accumulator,
immediate, direct, indexed, extended, and relative addressing forms. Sixteen-bit operands are
emitted in the MC6800 instruction-stream order, high byte first. The remaining 59 byte values
round-trip losslessly through raw `insn` / `.byte` / `.db` / `.inst` forms.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m6800/AUDIT.md) and
[`docs/provenance/cleanroom/m6800.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/m6800.toml)).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_m6809`

Clean-room Motorola 6809 assembly target backend for Stratum.

The backend covers all 268 structured MC6809/MC6809E primary, page-2 (`0x10`), and page-3
(`0x11`) opcode forms across inherent, immediate, direct, extended, short and long relative,
register-transfer (`EXG`/`TFR`), stack-mask, and 6809 indexed postbyte forms. Sixteen-bit
operands are emitted in instruction-stream order, high byte first. Undefined opcode,
indexed-postbyte, and transfer-register combinations decode losslessly through raw
`insn` / `.byte` / `.db` / `.inst` forms.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m6809/AUDIT.md) and
[`docs/provenance/cleanroom/m6809.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/m6809.toml)).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_mos6502`

Clean-room MOS 6502 assembly target backend for Stratum.

This crate supplies the checked-in MOS 6502 backend consumed by `stratum_asm_targets`.
It exposes family metadata, aliases, modes, features, instruction encoding/decoding,
and a `backend()` constructor for use through `stratum_asm::TargetBackend`.

The backend covers all 151 structured NMOS 6502 instruction forms across implied,
accumulator, immediate, zero-page, absolute, indexed, indirect, and relative branch
addressing modes. Undocumented or reserved opcode bytes (105 slots) round-trip
losslessly through raw `insn` operands for ASM/OIR inspection.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mos6502/AUDIT.md) and
[`docs/provenance/cleanroom/mos6502.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/mos6502.toml)).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

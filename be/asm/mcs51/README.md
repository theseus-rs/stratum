# `stratum_asm_mcs51`

Clean-room Intel MCS-51 / 8051 assembly target backend for Stratum.

This crate supplies the checked-in MCS-51 backend consumed by `stratum_asm_targets`.
It exposes family metadata, aliases, modes, features, instruction encoding/decoding,
and a `backend()` constructor for use through `stratum_asm::TargetBackend`.

The backend covers all 255 structured Intel 8051 core instruction forms across
accumulator, carry, register, indirect-register, direct, bit, relative,
11-bit absolute, 16-bit absolute, `MOVX`, and `MOVC` modes. The reserved `0xA5`
opcode byte round-trips losslessly through raw `insn` operands for ASM/OIR inspection.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mcs51/AUDIT.md) and
[`docs/provenance/cleanroom/mcs51.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/mcs51.toml)).
The Stratum implementation is first-party work licensed `Apache-2.0 OR MIT`, with
validation evidence maintained in
[`docs/provenance/backends/families.json`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/backends/families.json).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

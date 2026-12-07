# `stratum_asm_m6805`

Clean-room Motorola 6805 assembly target backend for Stratum.

The backend covers all 205 structured M6805 HMOS/M146805 CMOS family machine-code slots across
inherent, accumulator, immediate, direct, extended, relative, bit set/clear, bit test-and-branch,
and the three 6805 indexed forms (no offset, 8-bit offset, and 16-bit offset). Sixteen-bit
operands are emitted in instruction-stream order, high byte first. `STOP` and `WAIT` are gated on
the `cmos` feature or `m146805` mode. The remaining 51 byte values round-trip losslessly through
raw `insn` / `.byte` / `.db` / `.inst` forms.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m6805/AUDIT.md) and
[`docs/provenance/cleanroom/m6805.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/m6805.toml)).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

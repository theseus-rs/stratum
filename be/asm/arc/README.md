# `stratum_asm_arc`

Clean-room `ARCv2` machine-code backend for Stratum.

The declared structured scope contains 15 Baseline/Compact-profile control-core forms: both
NOP and BRK widths, RTIE, SYNC, both SLEEP operand encodings, register and unsigned-immediate
forms of J and JL, compact register forms of `J_S` and `JL_S`, and `J_S` `[BLINK]`.

Major primary opcodes `0x00..=0x07` consume two halfwords; `0x08..=0x1f` consume one. Undeclared
values round-trip through `insn32` or `insn16` in either little-endian halfword or big-endian byte
order, for 17 total public forms.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/arc/AUDIT.md) and
[`docs/provenance/cleanroom/arc.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/arc.toml)).
The checked neutral manifest, generator, Rust codec, and tests are first-party work licensed
`Apache-2.0 OR MIT`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

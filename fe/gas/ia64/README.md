# `stratum_gas_ia64`

`stratum_gas_ia64` maps a seeded subset of GNU `as` IA-64 instruction syntax onto the raw-bundle
`stratum_asm_ia64` backend and emits byte-identical 128-bit bundles for standalone instructions.

Bare 128-bit bundle widths, template codes, 41-bit slot layouts, and A1/A4/M1/M4/B4/imm21 slot
bit encodings come from the official Intel *Itanium Architecture Software Developer's Manual,
Volume 3* (`323207`, Rev. 2.3). Frontend-specific standalone single-instruction implicit bundle
template selection (`0x01`/`0x05`/`0x0d`/`0x11` with `nop` padding in unused slots) and aliases
are recorded in
[docs/provenance/cleanroom/ia64.toml](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/ia64.toml)
and verified against the compiled black-box oracle `ia64-linux-gnu-as` (2.47). Broader multi-slot
IA-64 bundling syntax remains outside this seeded subset; see `THIRD_PARTY_NOTICES.md` and
[be/asm/ia64 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/ia64/AUDIT.md).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

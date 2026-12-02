# `stratum_asm_cr16`

Clean-room CompactRISC CR16C individual-instruction codec for Stratum.

The backend implements all 270 structured CR16C assignment rows across 23 instruction layouts.
Twenty-five dual short/extended rows and the `-1` immediate mapping expand to 320 concrete
table codecs, `nop` makes 321 structured forms, and lossless raw 16-, 32-, and 48-bit forms
make 324 public forms. Instructions use CR16C little-endian halfword order.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/cr16/AUDIT.md) and
[`docs/provenance/cleanroom/cr16.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/cr16.toml)).
The Stratum implementation, generator, and neutral assignment table are first-party work licensed
`Apache-2.0 OR MIT`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

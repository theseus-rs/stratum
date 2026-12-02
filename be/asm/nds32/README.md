# `stratum_asm_nds32`

Andes NDS32 (`AndesStar` V3) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes the 32-bit `AndesStar` V3 core instruction set
(ALU1/ALU2 register and immediate forms, 20-bit immediate moves, scaled
displacement and post-increment loads/stores, zero-compare branches, jumps,
and system instructions) in both little-endian and big-endian byte orders,
with lossless raw preservation (`insn`, `insn32`, `insn16`, `insn8`, `.word`,
`.short`, `.byte`, `.inst`) for any remaining bit patterns.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

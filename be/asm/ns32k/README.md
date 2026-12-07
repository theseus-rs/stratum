# `stratum_asm_ns32k`

National Semiconductor Series 32000 (NS32K) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes little-endian variable-length Series 32000
instructions across Format 0 branches, Format 1 control operations, Format 2
quick-immediate forms, and Format 4 general two-operand byte/word/double
operations (register-direct, register-relative displacement, and immediate
source addressing), with lossless raw preservation (`insn`, `insn8`, `insn16`,
`insn32`, `.byte`, `.short`, `.word`, `.inst`) for all other byte sequences.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

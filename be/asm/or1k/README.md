# `stratum_asm_or1k`

`OpenRISC` 1000 (OR1K) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes big-endian 32-bit `OpenRISC` 1000 instructions
(three-register and immediate ALU, shifts, sign/zero extensions, bit search,
loads and stores, set-flag comparisons, branches and jumps, system traps, and
special-purpose register moves), with lossless raw preservation (`insn`,
`insn32`, `insn16`, `insn8`, `.word`, `.short`, `.byte`, `.inst`) for all
remaining bit patterns.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

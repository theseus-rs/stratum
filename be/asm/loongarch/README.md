# `stratum_asm_loongarch`

`LoongArch64` (`LA64`) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts (`docs/provenance/cleanroom/loongarch.toml`)
  are maintained under Stratum's two-team clean-room black-box specification
  policy (`cleanroom-black-box`; see `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum `#![no_std]` Rust implementation and checked-in neutral tables are
  first-party Team B work licensed `Apache-2.0 OR MIT`.

This backend encodes and decodes 451 fixed 32-bit little-endian `LoongArch64`
(`LA64`) instruction forms — integer `2R`/`3R`/shift/bitfield/ALU immediate and
PC-relative forms, branches and jumps, scaled/unscaled/indexed/bound-checked
loads and stores, atomic memory operations, system/trap/barrier/cache/CSR/TLB
instructions, single- and double-precision floating-point arithmetic,
conversions, cross-register moves, all 22 canonical `fcmp` conditions, and LSX
SIMD instructions, plus canonical `nop`/`ret`/`jr`/`move` aliases — with
exhaustive lossless raw preservation (`insn`, `insn32`, `insn8`; 454 total
instruction forms) across all 32-bit instruction words and trailing bytes.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, `INSTRUCTIONS`, and `Backend::supports_mnemonic`,
implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

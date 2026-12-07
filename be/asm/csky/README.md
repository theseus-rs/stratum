# `stratum_asm_csky`

C-SKY V2 (`CK800` / `CK860F`) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained in `docs/provenance/cleanroom/csky.toml`
  under Stratum's two-team clean-room black-box specification policy (`cleanroom-black-box`;
  see `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes 258 structured forms of the C-SKY V2 mixed 16-bit and 32-bit
instruction set (ALU, shifts, bit operations, immediate moves, scaled displacement loads/stores,
indexed `one-hot-shift` loads/stores, branches, jumps, system instructions, and CK860F
floating-point operations) in both little-endian and big-endian halfword-ordered layouts, with
lossless raw preservation (`insn`, `insn32`, `insn16`, `insn8`, `.word`, `.short`, `.byte`,
`.inst`) for any remaining bit patterns (`INSTRUCTION_FORMS = 266`).

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, `INSTRUCTIONS`, `DEFAULT_ELF_FLAGS`, `parse_gpr_name`,
and `parse_fpr_name`, implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

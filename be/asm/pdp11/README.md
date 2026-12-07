# `stratum_asm_pdp11`

DEC PDP-11 clean-room assembly target backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed under `Apache-2.0 OR MIT`.

This backend encodes and decodes the 16-bit little-endian PDP-11 instruction
set across all eight addressing modes (zero-operand control and condition-code
operations, 3-bit register forms, immediates, branches, `sob`, single-operand
and double-operand word/byte operations, EIS, FIS, CIS, and FP-11/FPP forms),
with lossless raw preservation (`insn`, `insn16`, `insn8`) for unassigned or
truncated encodings.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, and `INSTRUCTIONS` implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

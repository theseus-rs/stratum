# `stratum_asm_xtensa`

Xtensa (32-bit core and 16-bit Code Density) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained in
  `docs/provenance/cleanroom/xtensa.toml` under Stratum's two-team clean-room
  black-box specification policy (`cleanroom-black-box`; see `AUDIT.md` and
  `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed under `Apache-2.0 OR MIT`.

This backend encodes and decodes 200 Xtensa instruction forms — 197 structured
24-bit core and 16-bit Code Density instructions (ALU, shifts, bitfield extract,
multiply/divide, special/user register access, PC-relative literal loads,
immediate loads/stores, direct and indirect calls, jumps, branches,
zero-overhead loops, register windows, boolean, single-precision FPU,
synchronization, and system instructions) plus 3 lossless raw preservation forms
(`insn24`, `insn16`, `insn8`) for every remaining bit pattern and truncated
stream tail — in both little-endian and big-endian ELF configurations.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, and `INSTRUCTIONS` implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

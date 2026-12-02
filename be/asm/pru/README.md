# `stratum_asm_pru`

Texas Instruments PRU clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes little-endian 32-bit PRU instructions across
Format 1 ALU/shift/bit operations (`add`, `adc`, `sub`, `suc`, `lsl`, `lsr`,
`rsb`, `rsc`, `and`, `or`, `xor`, `not`, `min`, `max`, `clr`, `set`, `mov`,
`nop`), Format 2 control and immediate loads (`jmp`, `jal`, `ldi`, `halt`,
`slp`), and Format 6 block transfers (`lbbo`, `sbbo`, `lbco`, `sbco`), with
lossless raw preservation (`insn`, `insn32`, `insn16`, `insn8`, `.word`,
`.short`, `.byte`, `.inst`) for all other bit patterns.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_rl78`

Renesas RL78 clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes little-endian variable-length (1- to 3-byte)
RL78 instructions covering fixed control instructions, 8-bit and 16-bit moves
(`mov`, `movw`), accumulator ALU operations (`add`, `addc`, `sub`, `subc`,
`cmp`, `and`, `or`, `xor`), increments/decrements (`inc`, `dec`), byte set/clear
(`oneb`, `clrb`), shifts and rotates (`shl`, `shr`, `sar`, `rol`, `ror`), and
register-pair stack operations (`push`, `pop`), with lossless raw preservation
(`insn`, `insn8`, `insn16`, `insn32`, `.byte`, `.short`, `.word`, `.inst`) for
all remaining byte sequences.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

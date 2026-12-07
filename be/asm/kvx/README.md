# `stratum_asm_kvx`

Kalray KVX (KV3 V1 and KV3 V2) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained in `docs/provenance/cleanroom/kvx.toml` under
  Stratum's Tier 2 two-team clean-room black-box specification policy (`cleanroom-black-box`; see
  `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed under `Apache-2.0 OR MIT`.

This backend encodes and decodes 32-bit little-endian KVX KV3 V1 and KV3 V2 syllables (including
64-bit and 96-bit `IMMX` immediate extensions) across the `ALU`, `BCU`, `LSU`, `MAU`, `ALL`, and
`EXT` execution units (`406` structured forms plus `6` raw transport forms = `412` total forms),
maps target modes (`kv3-v1` and `kv3-v2`) to ELF header flags (`0x1308` and `0x2308`), and
provides lossless raw preservation (`insn`, `insn32`, `insn8`, `.word`, `.inst`, `.byte`).

Compatibility validation is maintained separately in `docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`, `METADATA`,
`INSTRUCTION_FORMS`, `INSTRUCTIONS`, `tables`, and `codec`, implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

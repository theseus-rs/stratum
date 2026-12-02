# `stratum_asm_hexagon`

Qualcomm Hexagon machine-code backend for Stratum.

The complete declared structured scope consists of four V68 standalone instruction assignments:
`nop`, `trap0(#u8)`, `jumpr Rs`, and the documented `dealloc_return` alias. Standalone words use
the manual's packet Parse value `0b11`; all 256 `trap0` immediates and all 32 general registers for
`jumpr` are parameterized. The checked
[neutral manifest](https://github.com/theseus-rs/stratum/blob/main/be/asm/hexagon/spec/hexagon-v68-standalone.tsv) pins the exact masks, values, operand fields,
and source pages.

Every other 32-bit word remains lossless through `insn`, `.inst`, or `.word`. This is intentionally
not a claim to implement all V68 instructions, other architecture revisions, packet construction,
duplex forms, compound forms, HVX, packet-relative parse variants, source syntax, or relocations.
See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/hexagon/AUDIT.md) for exact proof and exclusions.

Implementation provenance is separated:

- Neutral facts come from Qualcomm's public *Hexagon V68 Programmer's Reference Manual*, document
  80-N2040-46 Rev. B. Copyright and terms in the manual remain with Qualcomm; it is not
  redistributed in this crate.
- The checked manifest, Rust codec, adapter, documentation, and tests are first-party work licensed
  Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

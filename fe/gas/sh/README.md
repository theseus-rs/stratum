# `stratum_gas_sh`

GAS-facing `SuperH` instruction adapter for Stratum.

This crate parses a seeded core of GNU `as` `SuperH` operand syntax and delegates instruction
encoding to the existing `stratum_asm_superh` backend. The committed fixture in
`fixtures/gas/sh/insn/core.txt` is captured offline from `shle-elf-as --isa=sh4` as a black-box
byte oracle and checked by the shared GAS golden integration test.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

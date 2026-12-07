# `stratum_gas_z80`

GAS-facing Zilog Z80 instruction adapter for Stratum.

This crate parses a seeded core of GNU `as` Z80 operand syntax and delegates instruction encoding
to the existing `stratum_asm_z80` backend. The committed fixture in `fixtures/gas/z80/insn/core.txt`
is captured offline from `z80-unknown-elf-as` as a black-box byte oracle and checked by the shared
GAS golden integration test.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_msp430`

`stratum_gas_msp430` maps a seeded subset of GNU `as` MSP430 and MSP430X instruction syntax
onto the `stratum_asm_msp430` backend and emits byte-identical encodings for the committed
golden fixture.

The initial seed covers representative two-operand, one-operand, jump, emulated, addressing-mode,
raw-word, and MSP430X forms captured offline from the `msp430-elf` black-box assembler oracle.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_d10v`

Clean-room Mitsubishi / Renesas D10V GNU Assembler syntax adapter for Stratum.

Parses standalone D10V short and long instructions as well as dual-issue VLIW packets (`A || B`,
`A -> B`, `A <- B`), applying automatic short/long width selection (`.s`/`.l`), parallel unit-slot
swapping, register/control-register/accumulator/flag names, and indirect/auto-inc/auto-dec/pre-dec/
displaced/absolute addressing modes before delegating to `stratum_asm_d10v`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

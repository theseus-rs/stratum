# `stratum_gas_wasm`

`stratum_gas_wasm` maps the seeded GNU `as` `wasm32` instruction syntax onto the
`stratum_asm_wasm` backend and emits byte-identical encodings for the committed golden fixture.

The initial seed covers the WebAssembly instruction forms accepted by the
`wasm32-unknown-elf-as` black-box assembler oracle: control forms with block-type suffixes, local/global aliases,
memory operands spelled `a=<align> <offset>`, numeric constants, and core numeric opcodes.
GAS's legacy `br_table` form is not included because it omits the standard table count field
modeled by Stratum's WebAssembly backend.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

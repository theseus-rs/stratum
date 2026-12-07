# `stratum_gas_hppa`

`stratum_gas_hppa` maps a seeded subset of GNU `as` HPPA/PA-RISC instruction syntax onto the
`stratum_asm_parisc` backend and emits byte-identical encodings for the committed golden fixture.

The initial seed covers fixed, register, indexed-load, control-register, load-space-id, and raw
word forms captured offline from the `hppa-linux-gnu` black-box assembler oracle.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

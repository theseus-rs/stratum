# `stratum_gas_mep`

GNU `as`-compatible `MeP` adapter for Stratum.

Parses `MeP` assembly operands (general-purpose, control, and coprocessor registers; indirect,
post-increment, displacement, and absolute memory addressing; and `%hi`/`%uhi`/`%lo`/`%sdaoff`/`%tpoff`
relocation modifiers), delegates machine instructions to `stratum_asm_mep`, and encodes standard
raw-data directives.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

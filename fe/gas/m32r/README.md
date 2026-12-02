# `stratum_gas_m32r`

Clean-room M32R adapter for Stratum.

This crate lowers normalized mnemonic/operand text into the source-derived
M32R backend. Compatibility captures are isolated validation observations and
are not an implementation source. Instruction encodings are returned without
assembler-inserted alignment or parallel-NOP padding.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

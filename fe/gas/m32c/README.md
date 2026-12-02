# `stratum_gas_m32c`

Clean-room fixed-form M32C adapter for Stratum.

This crate delegates the ten machine-complete operand-free forms to the
source-derived M32C backend. The remaining variable forms stay unavailable
until their operand and length mappings are approved. Compatibility captures
are validation observations only, never implementation input.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

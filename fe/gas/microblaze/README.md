# `stratum_gas_microblaze`

GNU `as` syntax adapter for the Stratum MicroBlaze backend.

It preserves MicroBlaze GAS operand text as opaque syntax for the source-derived backend and parses
integer operands for target-endian raw data directives. The GNU compatibility capture is offline black-box validation evidence only; production replay
is active under `SeededCore` in `stratum_gas_golden`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

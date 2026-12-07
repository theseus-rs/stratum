# `stratum_gas_arm`

GNU Assembler (GAS) compatible ARM/A32 operand parser and byte-identical instruction encoder
for the Stratum GAS frontend.

This crate covers the first A32 integer core used by the GAS frontend pipeline:
`nop`, data-processing register/immediate forms, `movw`/`movt`, compares, shifts,
basic load/store offsets, `b`/`bl` branch relocations, `push`/`pop`, and `bx`.
The checked-in fixture corpus under `fixtures/gas/arm/insn/` records byte output
generated offline with GNU `as`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

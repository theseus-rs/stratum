# `stratum_gas_aarch64`

GNU Assembler (GAS) compatible AArch64/A64 operand parser and byte-identical instruction
encoder for the Stratum GAS frontend.

This crate covers the first A64 integer core used by the GAS frontend pipeline:
`nop`, `ret`, move-wide forms, integer `mov` aliases, add/subtract, compares,
basic logical operations, `ldr`/`str`, `b`/`bl` branch relocations, `ldp`/`stp`,
`adr`, and immediate shifts.
The checked-in fixture corpus under `fixtures/gas/aarch64/insn/` records byte
output generated offline with GNU `as`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_moxie`

`stratum_gas_moxie` translates GNU `as` Moxie instruction spelling into the canonical
`stratum_asm_moxie` operand shapes and returns byte-identical instruction bytes.

The adapter follows the GNU `as` Moxie input syntax: registers are `$fp`, `$sp`, and `$r0` through
`$r13`; indirect operands use `($rN)` or `imm($rN)`; and branch operands are PC-relative
targets. Numeric branch targets are encoded as GNU `as` does for an instruction at address
zero, which is sufficient for the checked-in golden instruction fixtures.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

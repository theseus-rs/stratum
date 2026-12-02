# `stratum_gas_mn10300`

GNU `as` syntax adapter for the Stratum MN10300 / AM30 / AM33 / `AM33_2` backend.

Parses MN10300/AM30/AM33/`AM33_2` assembly operands — including base (`d0`–`d3`, `a0`–`a3`),
extended (`e0`–`e7` / `r0`–`r15`), special (`sp`, `usp`, `mdr`, `psw`, `epsw`, `xr0`–`xr3`,
`mdrq`, `mcrh`, `mcrl`), and FPU (`fs0`–`fs31`, `fd0`–`fd30`, `fpcr`) registers, register lists
(`[d2, d3, a2, a3, other, exreg0, exreg1, exother]`), memory addressing modes (`(base)`,
`(disp, base)`, `(index, base)`, `(base+)`, `(base+, disp)`, `(abs)`), dual-issue paired
mnemonics (`op1_op2`), and raw data directives — and delegates instruction encoding to
`stratum_asm_mn10300`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

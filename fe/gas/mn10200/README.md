# `stratum_gas_mn10200`

GNU `as` syntax adapter for the Stratum MN10200 backend.

Parses MN10200 assembly instructions—covering data (`d0`–`d3`), address (`a0`–`a3`), and special
(`mdr`, `psw`) registers, immediate operands, register-indirect `(am)`, displacement `(disp, am)`,
indexed `(di, am)`, and absolute `(addr)` memory modes—and delegates encoding to
`stratum_asm_mn10200`, while continuing to support little-endian raw-data directives (`.byte`,
`.dc.b`, `.short`, `.2byte`, `.hword`, `.dc`, `.dc.w`, `.word`, `.long`, `.int`, `.4byte`, `.dc.l`,
`.quad`, `.8byte`).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_crx`

Clean-room National Semiconductor `CompactRISC` CRX GNU Assembler syntax adapter for Stratum.

Parses CRX mnemonics, `$`-prefixed immediates, `*+disp`/`*-disp` branch offsets, GPRs
(`r0`–`r15`, `ra`, `sp`), user-bank (`u0`–`u15`), coprocessor (`c0`–`c15`, `cs0`–`cs15`),
processor registers (`hi`, `lo`, `psr`, `intbase`, `isp`, `cfg`, `usp`, `uhi`, `ulo`), exception
vectors, `[u,i,d,b]` cache flags, `{rlist}`/`{ulist}`/`{clist}`/`{cslist}` register lists, and all
7 memory addressing modes before delegating encoding to `stratum_asm_crx`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

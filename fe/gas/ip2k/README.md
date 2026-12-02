# `stratum_gas_ip2k`

Clean-room IP2K GNU Assembler syntax adapter for Stratum.

Parses IP2K mnemonics, accumulator `W`, core SFR names, file-register addressing (`(IP)`, direct
`1..255`, `(DP)`/`off(DP)`, `(SP)`/`off(SP)`), `#lit8` literals, `loadh`/`loadl` literal and
16-bit address forms, bit-manipulation/skip forms, direct `call`/`jmp` targets, and literal data
directives (`.byte`, `.short`, `.word`, `.long`, `.int`), delegating instruction encoding to
`stratum_asm_ip2k`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

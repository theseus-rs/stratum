# `stratum_gas_s390`

GAS-facing IBM Z/SystemZ instruction adapter for Stratum.

This crate parses GNU `as` s390x operand syntax and implements a standalone s390x instruction
encoder using bare hardware encoding facts from the official IBM *z/Architecture Principles of
Operation* (`SA22-7832-13`, Fourteenth Edition, May 2022; see `THIRD_PARTY_NOTICES.md` and
[be/asm/systemz AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/systemz/AUDIT.md)).
The committed fixture in `fixtures/gas/s390/insn/core.txt` is captured offline from
`s390x-linux-gnu-as` strictly as a black-box byte oracle and checked by the shared GAS golden
integration test.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

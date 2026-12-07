# `stratum_gas_pdp11`

PDP-11 operand parser and instruction encoder for the Stratum assembly frontend.

This crate implements a standalone clean-room DEC PDP-11 operand adapter and
16-bit little-endian instruction encoder maintained under Stratum's two-team
clean-room black-box specification policy (`cleanroom-black-box`; companion
backend audit and notices live in [be/asm/pdp11/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/pdp11/AUDIT.md) and
[be/asm/pdp11/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/pdp11/THIRD_PARTY_NOTICES.md)).

Supported syntax covers bare register names (`r0..r7`, `sp`, `pc`, `ac0..ac5`,
`fr0..fr5`), `$` immediates, `@`/`*` indirection across all 8 addressing modes,
octal/decimal/hex/binary integer expressions with `.` location-counter relative
displacements, branches, `sob`, EIS, FIS, CIS, and FP-11/FPP instructions.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas`
assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

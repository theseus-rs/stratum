# `stratum_emu_z80`

Clean-room Zilog Z80 8-bit CPU emulator (`Z80`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
little-endian RAM (`Ram64k`), primary (`AF`/`BC`/`DE`/`HL`) and shadow (`AF'`/`BC'`/`DE'`/`HL'`)
registers, index registers `IX`/`IY`, `SP`, `PC`, core 8080-superset instructions, `JR`/`DJNZ`/
`EX`/`EXX`, `0xCB` bit/shift/rotate operations, `0xDD`/`0xFD` indexed operations, and `0xED` block
and extended instructions.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

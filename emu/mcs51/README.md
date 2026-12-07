# `stratum_emu_mcs51`

Clean-room Intel MCS-51 (8051) 8-bit microcontroller emulator (`Mcs51`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with Harvard memory
spaces — 64 KiB code memory (`MemorySpace::Code`), 64 KiB external data RAM (`MemorySpace::Data` /
XDATA), and 256 bytes of internal RAM (`iram`) — plus `A`, `B`, `PSW`, `SP`, `DPTR`, and `PC`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

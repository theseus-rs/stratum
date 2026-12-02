# `stratum_emu_pdp11`

Clean-room DEC PDP-11 16-bit CPU emulator (`Pdp11`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`)
with 64 KiB unified little-endian Von Neumann RAM (`Ram64k`), registers
`r0..r5`, `sp`, `pc`, and `psw`, even-aligned word access and instruction fetch,
all 8 PDP-11 addressing modes (including `sp`/`pc` step-by-2 rules), single- and
double-operand word/byte operations with exact `N/Z/V/C` condition-code flags,
`movb`/`mfps` register sign extension, branches, `jsr`/`rts`/`sob`/`mark`/`spl`/`mfpt`,
EIS (`mul`, `div`, `ash`, `ashc`, `xor`, `sxt`), traps (`bpt`, `iot`, `emt`, `trap`),
interrupt return (`rti`, `rtt`), and `halt`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

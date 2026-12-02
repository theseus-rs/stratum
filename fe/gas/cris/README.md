# `stratum_gas_cris`

GAS-facing Axis CRIS v10 (`criself`) and CRIS v32 instruction encoder for Stratum.

This crate implements a standalone CRIS v10 (`criself`) and CRIS v32 instruction encoder using
bare hardware encoding facts from the official Axis Communications *AXIS ETRAX 100LX Programmer's
Manual* (May 19, 2005, CRIS v10) and *ETRAX FS Designer's Reference* (August 21, 2007, CRIS v32).
It supports general registers `r0..r13`/`sp`/`pc`, special registers `p0..p15`
(`ccr`/`srp`/`ibr`/`brp`/`mof`/etc.), `.b`/`.w`/`.d` size suffixes, quick immediates, full
ALU/shift/multiply/bit/flag/branch/jump/return operations, and all CRIS addressing modes (`[rN]`,
`[rN+]`, `[rN+imm]`, `[rN+rM.b/w/d]`, `[rN+[rM].b/w/d]`, `[rN+[rM+].b/w/d]`, and immediates).

`be/asm/cris` pins the reviewed CRIS v32 subset ([be/asm/cris AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/cris/AUDIT.md)),
while this frontend encoder additionally implements bare CRIS v10 (`criself`) encodings from the
pinned official Axis ETRAX 100LX manual. See `THIRD_PARTY_NOTICES.md`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

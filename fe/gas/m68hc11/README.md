# `stratum_gas_m68hc11`

Clean-room M68HC11 / M68HC12 / HCS12X adapter for Stratum.

Base M68HC11 forms delegate to `stratum_asm_m68hc11` (pinned to the official NXP *M68HC11
Reference Manual*, Rev. 6.1). Extended M68HC12/HCS12X instruction forms are encoded from bare
hardware encoding facts recorded from the official NXP *S12XCPUV2 Reference Manual* (v02.05,
Appendix A Table A-1 covering both `HCS12` and `HCS12X`); offline compatibility captures serve
solely as black-box validation observations. See `THIRD_PARTY_NOTICES.md` and
[be/asm/m68hc11 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/m68hc11/AUDIT.md).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

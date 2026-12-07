# `stratum_gas_v850`

GAS-facing `V850` instruction adapter for Stratum.

The crate is `no_std` and exposes a fallible `encode` entry point for the seeded NEC/Renesas
V850 GNU `as` corpus. It currently covers selected fixed system forms, register/register and
immediate ALU operations, `ep`-relative and register-relative loads/stores, branches, `setf`,
and `jr`/`jarl` encodings. This crate is maintained under Stratum's two-team clean-room black-box
specification policy (`cleanroom-black-box`; companion backend audit and notices live in
[be/asm/v850/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/v850/AUDIT.md) and [be/asm/v850/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/v850/THIRD_PARTY_NOTICES.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

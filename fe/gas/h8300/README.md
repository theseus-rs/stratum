# `stratum_gas_h8300`

Clean-room instruction adapter for Renesas H8/300, H8/300H, H8S, and H8SX.

Base H8/300 forms delegate to `stratum_asm_h8300` (pinned to the official Renesas-hosted Hitachi
*H8/300 Programming Manual*, `ADE-602-025`). Extended H8/300H, H8S, and H8SX encodings are
implemented in `src/h8sx.rs` from bare hardware encoding facts recorded from the official
Renesas-hosted manuals (*H8/300H Series Software Manual* `REJ09B0213-0300`, *H8S/2600 Series,
H8S/2000 Series Software Manual* `REJ09B0139-0400`, and *H8SX Family Software Manual*
`REJ09B0102-0400`); offline compatibility captures from `h8300-elf-as` serve solely as
black-box validation observations. See `THIRD_PARTY_NOTICES.md` and
[be/asm/h8300 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/h8300/AUDIT.md).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

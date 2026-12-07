# `stratum_gas_csky`

Clean-room C-SKY V2 (`CK800` / `CK860F`) instruction parser and encoder for the Stratum assembler frontend.

This crate implements a standalone clean-room C-SKY V2 operand parser and instruction encoder
from `docs/provenance/cleanroom/csky.toml` maintained under Stratum's two-team clean-room
black-box specification policy (`cleanroom-black-box`; companion backend audit and notices live in
[be/asm/csky/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/csky/AUDIT.md) and
[be/asm/csky/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/csky/THIRD_PARTY_NOTICES.md)).

Two public entry points are provided:

- `encode`: encodes the baseline `ck800` integer C-SKY V2 profile in little-endian halfword order
  (rejecting `btsti16` and floating-point extensions with `"unsupported instruction form"`).
- `encode_ck860f_union`: encodes the full C-SKY V2 + `CK860F` floating-point union profile in
  little-endian halfword order.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

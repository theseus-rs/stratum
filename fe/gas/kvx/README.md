# `stratum_gas_kvx`

GNU `as`-compatible Kalray KVX (KV3 V1 / KV3 V2) instruction encoder for the Stratum GAS frontend.

This crate implements a standalone clean-room KVX operand parser and instruction encoder
maintained under Stratum's Tier 2 two-team clean-room black-box specification policy
(`cleanroom-black-box`; companion backend audit and notices live in
[be/asm/kvx/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/kvx/AUDIT.md) and
[be/asm/kvx/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/kvx/THIRD_PARTY_NOTICES.md)).

## API

- `Revision` (`Kv3V1`, `Kv3V2`)
- `ErrorKind`, `Error`, `Result`
- `encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>>`
- `encode_for_revision(revision: Revision, mnemonic: &str, operands: &str) -> Result<Vec<u8>>`

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

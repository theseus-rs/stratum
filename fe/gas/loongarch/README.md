# `stratum_gas_loongarch`

`LoongArch64` (`LA64`) operand parser and instruction encoder for the Stratum
assembly frontend.

This crate implements a standalone clean-room `LoongArch64` operand parser,
register alias resolver, pseudo-instruction expander (`li.w`, `li.d`, branch and
comparison aliases, `nop`, `ret`, `jr`, `move`), and instruction encoder backed
by `stratum_asm_loongarch` under Stratum's two-team clean-room black-box
specification policy (`cleanroom-black-box`; companion backend audit and notices
live in [be/asm/loongarch/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/loongarch/AUDIT.md) and [be/asm/loongarch/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/loongarch/THIRD_PARTY_NOTICES.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `encode(mnemonic, operands)`
for the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

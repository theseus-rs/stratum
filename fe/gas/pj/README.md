# `stratum_gas_pj`

Clean-room picoJava (`pj`) assembly text encoder for Stratum.

This crate implements a standalone clean-room picoJava operand parser and instruction encoder
maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; companion backend audit and notices live in
[be/asm/pj/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/pj/AUDIT.md) and
[be/asm/pj/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/pj/THIRD_PARTY_NOTICES.md)).

Supported instruction coverage:

- All 242 primary picoJava bytecodes (`0x00..=0xF6`), including 0-operand GAS zero-pad defaults
  and optional operandized forms, 5-byte `invokeinterface`, 5-byte `goto_w`/`jsr_w`, and 3-byte
  `breakpoint`.
- All 97 two-byte `0xFF`-prefixed extended bytecodes (`0xFF00..=0xFF7D`).
- Bare and compound `wide` (`0xC4`) forms (`wide`, `wide <op> <idx>`, `wide iinc <idx>, <delta>`).
- Bare and inline-operand `tableswitch` (`0xAA`) and `lookupswitch` (`0xAB`).
- Synthetic 6-byte `ipush` pseudo-instruction (`sipush` + `sethi`).
- Case-insensitive mnemonics, comma- or whitespace-separated operands, and integer expressions
  (decimal, hex, octal, binary, character constants, and standard arithmetic/bitwise operators).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `encode(mnemonic, operands)` alongside
`Error`, `ErrorKind`, and `Result`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

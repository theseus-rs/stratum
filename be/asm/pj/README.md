# `stratum_asm_pj`

picoJava (`pj`) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `docs/provenance/cleanroom/pj.toml`, `AUDIT.md`, and `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed Apache-2.0 OR MIT.

This backend encodes and decodes the complete picoJava bytecode instruction set:

- All 242 primary bytecodes (`0x00..=0xF6`), including standard JVM bytecodes,
  picoJava quick opcodes, indexed load/store operations, 5-byte `invokeinterface`,
  5-byte `goto_w`/`jsr_w`, and 3-byte `breakpoint` (`ca 00 00`).
- All 97 two-byte `0xFF`-prefixed extended opcodes (`0xFF00..=0xFF7D`).
- All 12 architectural `synthetic-operandized` forms (`ldc`, `ldc_w`, `ldc2_w`, `new`,
  `newarray`, `anewarray`, `checkcast`, `instanceof`, `multianewarray`, `ifnull`,
  `ifnonnull`, and `wide` Format 1).
- `wide` (`0xC4`) Format 1 (4-byte local load/store/`ret`) and Format 2 (6-byte
  `iinc`) instructions.
- Address-aware 4-byte PC-aligned `tableswitch` (`0xAA`) and `lookupswitch`
  (`0xAB`) instructions via `encode_instruction_at` and `decode_instruction_at`.
- The 6-byte synthetic `ipush` pseudo-instruction (`sipush` + `sethi`).
- Unconditional big-endian multi-byte instruction operands even when target data
  endianness is configured little-endian.
- Lossless raw-byte preservation (`insn8`, `insn`, `.byte`, `.inst`) for
  unassigned opcodes, truncated sequences, and non-canonical byte encodings.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, and `INSTRUCTIONS` implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

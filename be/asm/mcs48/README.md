# `stratum_asm_mcs48`

Intel MCS-48 (8048 / 8039) clean-room assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction encoding facts are maintained under Stratum's two-team
  clean-room black-box specification policy (`cleanroom-black-box`; see
  `docs/provenance/cleanroom/mcs48.toml`, `AUDIT.md`, and
  `THIRD_PARTY_NOTICES.md`).
- The Stratum implementation and checked-in neutral tables are first-party
  work licensed `Apache-2.0 OR MIT`.

This backend encodes and decodes the complete 256-slot MCS-48 opcode space:
all 230 defined 1-byte and 2-byte instructions (100 structured architectural
forms covering ALU, accumulator unary/rotate/BCD, data movement, exchange,
indirect internal and external RAM transfers, program-memory table loads,
11-bit bank jumps and calls, page-relative conditional branches, bit jumps,
`djnz`, register/memory bank selection, flag/interrupt/timer control, and I/O /
expander port operations), plus lossless 1-byte raw preservation (`insn8`,
`insn`, `.byte`, `.inst`) for the 26 unassigned opcode slots and truncated
2-byte prefixes.

Compatibility validation is maintained separately in
`docs/provenance/backends/families.json`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTION_FORMS`, and `INSTRUCTIONS` implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

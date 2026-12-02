# `stratum_asm_i8085`

Clean-room Intel 8085 assembly target backend for Stratum.

The codec covers all 246 structured Intel 8085 opcode slots across register (`r8`),
HL memory (`M`), register-pair (`pair`), stack-pair (`stack_pair`), 8/16-bit immediate,
16-bit direct-address, restart-code, I/O-port, `RIM`, and `SIM` forms. Multi-byte values
use low-byte-first encoding.

Canonical decoding emits lower-case mnemonics, typed register classes, an HL-based
`MemoryOperand` for `M`, immediate values for data and ports, and expressions for direct
addresses. Accepted spelling aliases such as `bc`, `hl`, `af`, `(hl)`, and raw-directive
spellings are first-party input conveniences. The ten blank opcode slots (`08`, `10`, `18`,
`28`, `38`, `CB`, `D9`, `DD`, `ED`, `FD`) decode one byte at a time as raw `insn` operands
without assigning undocumented semantics.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/i8085/AUDIT.md) and
[`docs/provenance/cleanroom/i8085.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/i8085.toml)).
The Rust codec and its tests are first-party Stratum work licensed `Apache-2.0 OR MIT`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

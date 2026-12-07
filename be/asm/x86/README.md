# `stratum_asm_x86`

x86 machine-code backend for Stratum.

The backend exposes `INSTRUCTION_FORMS = 5,340` forms derived solely from Tier 1 official hardware
architecture specifications (Intel SDM `325462-093US` and AMD64 APM Vol. 3 `24594` Rev. 3.39):

- **13 core hand-written structured forms**: bare one-byte `nop`, near `ret` with and without
  `uimm16`, far `retf` with and without `uimm16`, `int3`, 64-bit `syscall`, `ud2`, 64-bit `mov`
  register/register (`8b`/`89`), 64-bit `mov` register/memory and memory/register with canonical
  REX.W ModRM/SIB addressing, and 64-bit `mov` register/`uimm64` (`b8+rd`);
- **5,326 table-driven hardware forms** (`src/table.rs` and `src/codec.rs`) covering legacy
  16/32/64-bit, ModRM/SIB (16/32/64-bit memory), moffs (`0xa0..=0xa3`), `rel8`/`rel16`/`rel32`
  branches/calls, `+rd` register-embedded opcodes, `imm8`/`imm16`/`imm32`/`imm64`, REX, VEX, EVEX,
  SSE/AVX/AVX2/AVX-512, system, and x87 forms; and
- **1 lossless raw byte-stream form** preserving any explicit 1- to 15-byte sequence.

Undeclared encodings remain raw. See
[AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/x86/AUDIT.md) for exact scope,
verification, and exclusions.

## Provenance

- Only uncopyrightable bare hardware encoding facts (opcodes, prefixes, maps, ModRM/REX/VEX/EVEX
  bitfields, operand widths, and mode availability) are recorded from the official Intel and AMD
  manuals pinned in
  [THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/x86/THIRD_PARTY_NOTICES.md).
- The Rust table, codec, adapter, documentation, and tests are first-party Stratum work licensed
  under `Apache-2.0 OR MIT`.
- Black-box assembler output (`x86_64-linux-gnu-as` / `llvm-mc`) is used strictly for validation.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`, `METADATA`,
`INSTRUCTIONS`, `INSTRUCTION_FORMS`, and `opcode` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE)
or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

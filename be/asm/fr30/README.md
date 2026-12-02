# `stratum_asm_fr30`

Clean-room Fujitsu FR30 32-bit big-endian RISC assembly backend for Stratum.

Implements structured 16-bit, 32-bit (`ldi:20`, `copop`/`copld`/`copst`/`copsv`), and 48-bit
(`ldi:32`) encoding and decoding across ALU, shift, bit-memory, multiply/divide, load/store,
direct memory move (`dmov*`), branch/delay-slot, stack/frame, multi-register (`ldm*`/`stm*`),
resource, and coprocessor forms, plus `insn16`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

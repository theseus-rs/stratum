# `stratum_asm_frv`

Clean-room Fujitsu FR-V 32-bit big-endian VLIW assembly backend for Stratum.

Implements structured 32-bit big-endian encoding and decoding across integer register and
immediate ALU, indexed and immediate-displacement loads and stores (regular, address-update,
and non-faulting across general, floating-point, and coprocessor registers), swap, system/SPR/
cache/TLB/barrier operations, control flow (PC-relative branches, link-register branches, calls,
indirect jumps, traps, condition-register checks and logic), predicated (`c*`) instructions,
single/dual-single/double floating-point operations, media SIMD operations, coprocessor
operations, and VLIW `.p` packing bits, plus `insn32`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

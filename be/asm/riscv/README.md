# `stratum_asm_riscv`

RISC-V machine-code backend for Stratum.

The structured scope covers the complete ratified RV32 and RV64 ISA derived directly from bare hardware encoding facts in the official RISC-V International Instruction Set Manual (`riscv-isa-release-4c5188d-2026-12-04`): I, M, A, F, D, Q, C, Zcb, Zcmp, Zcmt, V, Zvbb/Zvkb, Zvbc, Zvkg, Zvkned, Zvknha/Zvknhb, Zvksed, Zvksh, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx, Zknd, Zkne, Zknh, Zksed, Zksh, Zfh, Zfhmin, Zfbfmin, Zvfbfmin, Zvfbfwma, Zfa, Zicond, Zicbo, Zicsr, Zifencei, Zihintpause, Zihintntl, Zacas, Zabha, Zalasr, Zawrs, Zicfiss, System, S, H, Svinval, Sdext, Smrnmi, and Ssctr.

`INSTRUCTION_FORMS` and `INSTRUCTIONS.len()` are **911**: 897 unique regular instruction names (909 width-specific machine assignments: 837 32-bit + 72 16-bit), 12 documented architectural aliases/hints (`nop`, `fence.tso`, `pause`, `ntl.*`, `prefetch.*`, `zext.h`, `zext.w`), and the `c.insn` and `insn` raw-preservation forms. Reserved, unallocated, custom, and longer-than-32-bit encodings round-trip cache-free through `c.insn` and `insn`.

The exact official specification URL, release tag, verified PDF SHA-256 digest, legality rules, and verification evidence are recorded in [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/riscv/AUDIT.md) and [`src/tables.rs`](https://github.com/theseus-rs/stratum/blob/main/be/asm/riscv/src/tables.rs).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, `INSTRUCTIONS`, `INSTRUCTION_FORMS`, `encode_instruction`, and `decode_instruction` implementing `stratum_asm::TargetBackend`.

## License

The Stratum implementation is licensed under either Apache-2.0 or MIT, at your option. Upstream specification rights are recorded separately and do not alter the implementation license.

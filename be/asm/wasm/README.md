# `stratum_asm_wasm`

WebAssembly assembly target backend for Stratum.

This crate supplies the checked-in WebAssembly backend consumed by `stratum_asm_targets`.
It exposes family metadata, aliases, modes, features, instruction definitions, and a
`backend()` constructor for use through `stratum_asm::TargetBackend`.

The backend completely covers its declared machine-code scope: MVP scalar,
control, memory, and numeric instructions; multi-value block types;
sign-extension; reference types; bulk memory; non-trapping conversions; tail
calls; typed function references; all 236 standard SIMD128 forms; and all 67
WebAssembly 2.0 atomic forms. It supports wasm32 and wasm64 default-memory
offsets.

Reserved, invalid, and undeclared-proposal bytes are preserved through raw
`insn` operands. See [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/wasm/AUDIT.md) for the exact scope, source hashes,
W3C specification notices, inventory counts, and exhaustive coverage proof.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

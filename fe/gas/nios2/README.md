# `stratum_gas_nios2`

GAS-facing Altera/Intel Nios II Classic instruction adapter for Stratum.

Implements clean-room encoding of Nios II Classic R-type, I-type, J-type, memory, branch,
control-register, cache, and standard pseudo-instructions in little-endian 32-bit machine code.
This crate is maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; companion backend audit and notices live in [be/asm/nios2/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/nios2/AUDIT.md) and
[be/asm/nios2/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/nios2/THIRD_PARTY_NOTICES.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

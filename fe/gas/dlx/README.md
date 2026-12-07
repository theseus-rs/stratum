# `stratum_gas_dlx`

Clean-room text adapter for DLX.

The adapter delegates byte emission to the clean-room `stratum_asm_dlx` backend
([be/asm/dlx/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/dlx/AUDIT.md)).
Operand-free approved forms are available now; structured parsing for the backend's typed
register, memory, immediate, and branch operands remains a frontend task. External black-box
assembler output is used for validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

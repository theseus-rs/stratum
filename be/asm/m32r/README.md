# `stratum_asm_m32r`

M32R assembly backend for Stratum.

The backend is independently implemented from the neutral facts in
`docs/provenance/cleanroom/m32r.toml`, extracted from the official Renesas M32R Family
Software Manual. It encodes and canonically decodes all 100 approved base and DSP forms,
including register, immediate, branch, control-register, and register-indirect memory fields.

The neutral assembly model does not carry memory pre/post-update direction. Those documented
forms therefore retain distinct stable opcode ids; an instruction with opcode zero selects the
canonical non-update form. Effective-address alignment is an execution-time constraint because
the backend cannot determine the value held in a base register. Relocatable expressions remain
the responsibility of the assembly IR's fixup layer.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_crx`

Clean-room National Semiconductor `CompactRISC` CRX 16/32/48-bit little-endian-halfword assembly
backend for Stratum.

Implements structured encoding and decoding across zero-operand/exception, binary ALU with `cst4`
compression, shifts/rotates, branches (`b<cc>`, `br`, `dbnz*`, `bal`, `cmpb<cc>*`, `j<cc>`,
`jump`, `s<cc>`, `cmov<cc>d`, `jal`, `jalid`), all 7 load/store addressing modes (register and
4-bit immediate), memory and register bit manipulation, stack/multi-register transfers, processor
register/cache/coprocessor operations, `ram`/`rim`/`getrfid`/`setrfid`, and the full `0x3008`
extended 2-register DSP/MAC/bit-count group, plus `insn16`/`insn8` raw preservation fallbacks.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

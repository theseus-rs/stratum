# `stratum_emu_bpf`

Clean-room RFC 9669 eBPF virtual machine emulator (`BpfVm`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 11 64-bit
registers (`r0..r10`), a 512-byte stack mapped at `STACK_BASE`, configurable linear data memory,
little-endian and big-endian (`stratum_oir::Endianness`) instruction/data encodings, ALU64, ALU32,
`LDDW`, `LDX`/`STX`/`ST`, `JMP`/`JMP32`, BPF-to-BPF local calls, host helper callbacks, and `EXIT`
returning `r0`. Program addresses in `MemorySpace::Code` and `pc()`/`set_pc()` are 8-byte-aligned
byte offsets.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

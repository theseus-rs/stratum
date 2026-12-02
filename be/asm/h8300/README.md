# `stratum_asm_h8300`

Clean-room base H8/300 assembly backend for Stratum.

The backend implements all 156 forms recorded from the official, vendor-hosted
*H8/300 Programming Manual*. It inserts and extracts the documented 8-bit and
16-bit register selectors, immediates, bit numbers, signed PC-relative branch
displacements, direct and indirect branch targets, and every base H8/300 memory
addressing mode.

Eight-bit absolute memory operands use their architectural `0xff00..=0xffff`
addresses. Register-indirect, displacement, and absolute addresses use
`MemoryOperand`; pre-decrement, post-increment, and memory-indirect branch targets
use the explicit target-specific kinds `pre-decrement`, `post-increment`, and
`memory-indirect`. All bits of 16-bit absolute word and direct branch operands are
preserved; the CPU treats bit 0 as zero when calculating their effective address.
Branch expressions represent the resolved signed displacement from the next
instruction and must be even. `pop`/`push` and the four conditional branch synonyms
encode normally and decode to the manual's primary `mov`, `bra`, `brn`, `bcc`, or
`bcs` spelling.

The exact source identity, field audit, and canonicalization decisions are recorded
in [`cleanroom/GAPS.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/h8300/cleanroom/GAPS.md). H8/300H, H8S, and H8SX are distinct
later modes and remain outside this crate's declared scope.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

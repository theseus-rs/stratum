# `stratum_asm_bpf`

BPF assembly target backend for Stratum.

This crate supplies the checked-in BPF backend consumed by `stratum_asm_targets`.
It exposes family metadata, aliases, modes, features, instruction encoding/decoding,
raw instruction round trips, and a `backend()` constructor for use through
`stratum_asm::TargetBackend`.

The backend models all 170 semantic instruction assignments in IETF RFC 9669
for eBPF `bpfel`/`bpfeb` instruction slots: ALU32/ALU64 operations,
signed division/modulo selectors, sign-extension moves and loads, endian/bswap
operations, memory and packet loads, stores, atomics, calls, conditional jumps,
and long jumps. The 172-form public inventory adds raw 64- and 128-bit
preservation forms. Unknown, reserved, or future instruction bytes are preserved with
`insn`/`insn128` raw operands for lossless object round trips.

Classic cBPF and unregistered platform extensions are not modeled as separate
structured targets. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/bpf/AUDIT.md) for the pinned RFC/IANA sources,
exact inventory proof, and exclusions.

Implementation provenance is deliberately separated:

- Neutral instruction facts come from IETF RFC 9669 and the authoritative IANA
  BPF Instructions registry; their copyright and use terms remain with the publishers.
- The Stratum implementation and checked-in neutral expression are first-party work licensed
  Apache-2.0 OR MIT.

Compatibility validation is not an implementation source. Its evidence, scope, tool versions,
and current status are maintained in the authoritative
[global backend provenance inventory](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/backends/families.json).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

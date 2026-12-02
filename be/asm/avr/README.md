# `stratum_asm_avr`

AVR assembly target backend for Stratum.

This crate supplies the checked-in AVR backend consumed by `stratum_asm_targets`.
It exposes family metadata, aliases, modes, features, instruction definitions, and a
`backend()` constructor for use through `stratum_asm::TargetBackend`.

The backend assembles and disassembles the complete 144-form encoding union documented by
Microchip DS40002198C for AVR, AVRe/AVRe+, AVRxm, AVRxt, and AVRrc. This includes every
documented arithmetic, control-flow, data-transfer, bit, program-memory, multiply, DES, and
read-modify-write syntax form. `lds16` and `sts16` select the AVRrc one-word encodings explicitly;
`lds` and `sts` select the two-word encodings.

The union is exposed independently of a particular device model through the family modes, while
object-producing callers default to the concrete GNU AVR2 profile and may select AVR3 or AVR5.
Concrete profiles reject instructions that require a different ELF machine selector; object
lowering rejects a coarse family-union mode rather than mislabeling it. Direct and displaced pointer
accesses use normal register/memory operands. `X+`/`Y+`/`Z+` and `-X`/`-Y`/`-Z` use
`TargetSpecific` operands named `post-increment` and `pre-decrement`, each containing the pointer
register. Absolute `jmp`/`call` operands are even byte addresses; relative branch operands are
signed instruction-word displacements. Architecturally undefined pointer-overlap combinations and
reserved primary words decode as raw `insn` values. The three `insn`/`.word`/`.inst` spellings emit
unsigned 16-bit raw words (and may explicitly emit an unsigned 32-bit value).

Completeness is demonstrated by an exact 144-entry syntax inventory, a structured round trip for
every entry and its operand boundaries, and exhaustive classification/re-encoding of all 65,536
primary words. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/avr/AUDIT.md).

Implementation provenance is deliberately separated:

- Neutral instruction facts come from the public
  [Microchip AVR Instruction Set Manual DS40002198C](https://ww1.microchip.com/downloads/aemDocuments/documents/MCU08/ProductDocuments/ReferenceManuals/AVR-InstructionSet-Manual-DS40002198.pdf),
  revision November 2024, reviewed-copy SHA-256
  `10356c30d3625b56a47cfd8a1192135f4e008d790a54042006bf84f86351c98e`. Its copyright
  and use terms remain with the publisher.
- The Stratum implementation and checked-in neutral expression are first-party work licensed
  Apache-2.0 OR MIT.

Compatibility validation is not an implementation source. Its evidence, scope, tool versions,
and current status are maintained in the authoritative
[global backend provenance inventory](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/backends/families.json).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

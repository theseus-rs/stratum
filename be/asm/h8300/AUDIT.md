# Provenance & Licensing Audit (`stratum_asm_h8300`)

## Summary

- **Source basis:** `public-specification`
- **Implementation license:** `Apache-2.0 OR MIT` (Stratum first-party Rust source)
- **Third-party notices:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)

## Recorded Sources

- **Hitachi H8/300 Programming Manual (ADE-602-025)**:  (Hitachi/Renesas copyright; public access through the official vendor document page; neutral instruction facts transcribed; implementation rights recorded separately.)

## Clean-Room & Redistribution Boundaries

Neutral H8/300 instruction-encoding facts were independently transcribed from the pinned official Hitachi/Renesas H8/300 Programming Manual (`ADE-602-025`). No vendor prose, diagrams, or code are redistributed.

No GPL/LGPL/GNU Binutils source code (`opcodes/`, `gas/`, `cgen/`, `testsuite/`) was read
or copied into this crate.

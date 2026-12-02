# Provenance & Licensing Audit (`stratum_asm_microblaze`)

## Summary

- **Source basis:** `public-specification`
- **Implementation license:** `Apache-2.0 OR MIT` (Stratum first-party Rust source)
- **Third-party notices:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)

## Recorded Sources

- **MicroBlaze Processor Reference Guide (UG984)**: 2026.1 English, release date 2026-06-23 (`ug984-vivado-microblaze-ref-en-us-2026.1.pdf`; official PDF locator <https://docs.amd.com/api/khub/maps/XQbihMZEaO3sI7NWJuf02w/attachments/ZCAV2lksDS0uKC9r~k5zDQ-XQbihMZEaO3sI7NWJuf02w/content>, verified PDF SHA-256 `e666061d3047d1cf973ff0bf0f7359e8d6dd289b7d3d251308e3849e904e9e61`; Chapter 5: Instruction Summary / Formats, MicroBlaze 32-bit Instructions, and MicroBlaze 64-bit Instructions; public AMD technical documentation; copyright retained by AMD/Xilinx. Record metadata and derived facts only.)

## Clean-Room & Redistribution Boundaries

Neutral MicroBlaze 32-bit/64-bit instruction-encoding facts were independently transcribed from the official AMD/Xilinx MicroBlaze Processor Reference Guide (UG984) into `docs/provenance/cleanroom/microblaze.toml`. No vendor prose, diagrams, or code are redistributed.

No GPL/LGPL/GNU Binutils source code (`opcodes/`, `gas/`, `cgen/`, `testsuite/`) was read
or copied into this crate.

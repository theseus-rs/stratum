# Provenance & Licensing Audit (`stratum_asm_m68hc11`)

## Summary

- **Source basis:** `public-specification`
- **Implementation license:** `Apache-2.0 OR MIT` (Stratum first-party Rust source)
- **Third-party notices:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)

## Recorded Sources

- **M68HC11 Reference Manual**: Rev. 6.1, May 21, 2007 (official locator <https://www.nxp.com/docs/en/reference-manual/M68HC11RM.pdf>, verified PDF SHA-256 `37fa698066de1928c1eca5af7397516103eafe9ed0566530c8db021bffbb1218`; Copyright Freescale Semiconductor / NXP Semiconductors / Motorola; official vendor-hosted reference manual; neutral instruction-encoding facts transcribed; implementation rights recorded separately.)

## Clean-Room & Redistribution Boundaries

Neutral M68HC11 instruction-encoding facts were independently transcribed from the official Motorola/Freescale/NXP M68HC11 Reference Manual (Rev. 6.1) into `docs/provenance/cleanroom/m68hc11.toml`. No vendor prose, diagrams, or code are redistributed.

No GPL/LGPL/GNU Binutils source code (`opcodes/`, `gas/`, `cgen/`, `testsuite/`) was read
or copied into this crate.

# Provenance & Licensing Audit (`stratum_asm_m32r`)

## Summary

- **Source basis:** `public-specification`
- **Implementation license:** `Apache-2.0 OR MIT` (Stratum first-party Rust source)
- **Third-party notices:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)

## Recorded Sources

- **M32R Family Software Manual**: Rev. 1.20, January 22, 2004 (`MEJ19B0001-0102Z` / `REJ09B0047-0120`; official locator <https://www.renesas.com/en/document/mas/m32r-family-software-manual>, verified PDF SHA-256 `25fd27af1527c5ccfd38d204d30b9a811480c1ef1db91d980f56e7f4b102a5f1`; official vendor-hosted software manual; copyright retained by Renesas. This record contains derived neutral ISA facts only.)

## Clean-Room & Redistribution Boundaries

Neutral M32R instruction-encoding facts were independently transcribed from the official Renesas M32R Family Software Manual (`REJ09B0047-0120` / Rev. 1.20) into `docs/provenance/cleanroom/m32r.toml`. No vendor prose, diagrams, or code are redistributed.

No GPL/LGPL/GNU Binutils source code (`opcodes/`, `gas/`, `cgen/`, `testsuite/`) was read
or copied into this crate.

# Kalray KVX (KV3 V1 / V2) clean-room backend audit

Status: Tier 2 two-team clean-room black-box implementation (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's fresh `#![no_std]` `kvx` encoder/decoder
(`INSTRUCTION_FORMS = STRUCTURED_FORMS + RAW_FORMS = 406 + 6 = 412`) for Kalray KVX KV3 V1
(`kv3-v1`, ELF flags `0x1308`) and KV3 V2 (`kv3-v2`, ELF flags `0x2308`) under Stratum's
**two-team clean-room black-box specification policy** (`cleanroom-black-box`).

- Neutral specification input: `docs/provenance/cleanroom/kvx.toml` (406 structured forms across
  ALU, BCU, LSU, MAU, ALL, and EXT execution units, bundle bit-31 rules, IMMX 37/43/64-bit
  extension rules, SFR table, and condition/rounding modifiers).
- Black-box verification oracle: `kvx-elf-as` (GNU Binutils `2.47.20260726`) inside
  `stratum-gas-oracle:2.47`, verifying `kv3-1` (`0x1308`) and `kv3-2` (`0x2308`) syllable encodings
  and IMMX extensions byte-for-byte.
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- No third-party assembler source code, vendor manuals, vendor prose, or external GPL testsuite
  inputs were inspected or redistributed in this crate.

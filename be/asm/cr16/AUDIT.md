# National Semiconductor CompactRISC CR16C clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 324`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `cr16` encoder/decoder (`270` checked assignment rows expanding to `321` structured forms including `nop`, plus `3` exact-width raw preservation forms = `324`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/cr16.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/cr16.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation, generator, and neutral assignment table).
- Publication status: `be/asm/cr16` and `fe/gas/cr16` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled `cr16-elf-as` (`2.47`) in `stratum-gas-oracle:2.47`.
- Neutral assignment table: `be/asm/cr16/tests/cr16c-v3.1-assignments.tsv` (SHA-256 `e9c484a0153cc9d8f376701e564020a239cfb73c5211446a48c46c97037a2998`).
- No third-party assembler source code, vendor manual prose, or external testsuite inputs are copied or redistributed in this crate.

## Exact scope & proof strategy

- `be/asm/cr16/tests/cr16c-v3.1-assignments.tsv` records `270` assignment rows across `23` CR16C instruction layouts. Twenty-five dual short/extended rows expand into short, `-1`-selector, and extended forms (`320` concrete forms), plus `nop` (`321` structured forms) and `3` exact-width 16/32/48-bit raw forms (`324` total).
- `be/asm/cr16/generate_codec_data.py` validates layout assignment, non-overlapping fields, and full 16/32/48-bit accounting; its stdout reproduces `be/asm/cr16/src/generated.rs` byte-for-byte.
- All `321` structured forms round-trip from typed boundary-valid operands without cached bytes, and an exhaustive 65,536-first-word test classifies every possible 16-bit prefix as structured, raw, or truncated multi-word.
- Reserved coprocessor/undefined space, CR16CPlus/device-specific additions, directives, macro expansion, conditional mnemonic aliases, relocation selection, relaxation, execution semantics, and object-container layout are outside this codec's completeness claim.

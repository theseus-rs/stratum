# LoongArch64 (LA64) clean-room backend audit

Status: structured clean-room codec (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `loongarch` encoder/decoder
(`INSTRUCTION_FORMS = FORMS.len() + RAW_FORMS = 451 + 3 = 454`) under Stratum's formally adopted
**two-team clean-room black-box specification policy** (`cleanroom-black-box`,
adopted `2026-12-02`; see `docs/provenance/README.md` and
`docs/provenance/cleanroom/process-log.md`).

- Neutral specification: `docs/provenance/cleanroom/loongarch.toml` (Team A black-box specification verified against `loongarch64-linux-gnu-as 2.47.20260726`).
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Team B `#![no_std]` Rust implementation).
- Publication status: `be/asm/loongarch` and its companion `fe/gas/loongarch` frontend crate are
  first-party implementations of neutral encoding facts accompanied by `AUDIT.md` and
  `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, vendor specification prose, or
  third-party testsuite inputs are copied or redistributed in this crate.

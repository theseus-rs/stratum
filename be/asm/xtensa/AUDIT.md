# Xtensa clean-room backend audit

Status: structured clean-room codec (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `xtensa` 24-bit core and 16-bit Code
Density encoder/decoder (`INSTRUCTION_FORMS = STRUCTURED_FORMS (197) + RAW_FORMS (3) = 200`)
under Stratum's formally adopted **two-team clean-room black-box specification
policy** (`cleanroom-black-box`; see `docs/provenance/cleanroom/xtensa.toml`,
`docs/provenance/README.md`, and `docs/provenance/cleanroom/process-log.md`).

- Specification input: `docs/provenance/cleanroom/xtensa.toml` (Team A neutral
  specification, verified against the compiled external `xtensa-linux-gnu-as`
  2.47.20260726 black-box oracle with `--no-transform`).
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/xtensa` is publishable under
  `Apache-2.0 OR MIT` as a first-party implementation of neutral encoding facts
  accompanied by `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, copyrighted vendor prose, or external
  testsuite inputs are copied or redistributed in this crate.

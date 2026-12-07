# C-SKY V2 (`CK800` / `CK860F`) clean-room backend audit

Status: structured clean-room codec (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `csky` encoder/decoder (`INSTRUCTION_FORMS = 258 + 8 = 266`)
under Stratum's formally adopted **two-team clean-room black-box specification policy**
(`cleanroom-black-box`; see `docs/provenance/README.md` and
`docs/provenance/cleanroom/process-log.md`).

- Neutral specification input: `docs/provenance/cleanroom/csky.toml` (Team A black-box specification).
- Verification oracle: compiled external `csky-elf-as` (`2.47.20260726`) inside `stratum-gas-oracle:2.47`.
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/csky` and `fe/gas/csky` are publishable under `Apache-2.0 OR MIT`
  as first-party implementations of neutral encoding facts accompanied by `AUDIT.md` and
  `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, vendor documentation prose, or external test inputs are
  copied or redistributed in this crate.

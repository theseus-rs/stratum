# Third-Party Notices (`stratum_asm_mips`)

`stratum_asm_mips` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## Clean-Room Black-Box Provenance

All instruction forms, bit masks, fixed opcodes, operand bitfields, register classes, and
encoding constraints in `stratum_asm_mips` are derived exclusively from Stratum's neutral
two-team clean-room specification
[`docs/provenance/cleanroom/mips.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/mips.toml)
(SHA-256 `95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b`), backed by
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/AUDIT.md).

Under Stratum's Tier 2 two-team clean-room black-box policy:

- No third-party source code, upstream architecture datasets, or copyrighted vendor manual text,
  diagrams, or section identifiers were used to author this crate.
- Neutral encoding facts were established by probing compiled external black-box assemblers
  (`mips-linux-gnu-as` 2.47.20260726 and `llvm-mc` 20.1.6) and recorded in
  `docs/provenance/cleanroom/mips.toml`.
- All Rust encoder/decoder tables, logic, documentation, and tests in `stratum_asm_mips` are
  independently authored Stratum first-party expression licensed under `Apache-2.0 OR MIT`.

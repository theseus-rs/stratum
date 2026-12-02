# Third-Party Notices (`stratum_gas_mips`)

`stratum_gas_mips` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## Clean-Room Black-Box Provenance

All MIPS32/MIPS64 instruction encodings in `stratum_gas_mips` are independently authored in
first-party Rust under Stratum's Tier 2 two-team clean-room black-box provenance policy, using the
neutral specification
[`docs/provenance/cleanroom/mips.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/mips.toml)
and audited in
[`https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/AUDIT.md).

Encodings are validated against compiled external black-box assemblers (`mips-linux-gnu-as` GNU
Binutils 2.47 and `llvm-mc` 20.1.6). No third-party source code, upstream architecture datasets, or
copyrighted vendor manual prose, diagrams, or section identifiers are used or redistributed.

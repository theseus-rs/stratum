# Third-Party Notices (`stratum_gas_ia64`)

`stratum_gas_ia64` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## Intel Itanium Architecture Software Developer's Manual (Tier 1 — Bare Hardware Facts Only)

Only uncopyrightable bare hardware encoding facts (the 128-bit bundle width, five-bit template
codes, 41-bit slot bit positions/order, and A1/A4/M1/M4/B4/imm21 slot bit layouts) were
independently recorded from the following official publisher-hosted manual. Copyright in the
manual remains with Intel Corporation; Stratum does not redistribute vendor manual PDFs, prose,
examples, or diagrams, and does not relicense Intel's copyrighted documentation under
`Apache-2.0 OR MIT`:

- **Intel Itanium Architecture Software Developer's Manual, Volume 3: Instruction Set Reference** (Revision 2.3, May 2010, Document Number `323207`)
  - Official URL: <https://www.intel.com/content/dam/www/public/us/en/documents/manuals/itanium-architecture-vol-3-manual.pdf> (Intel FR mirror: <https://www.intel.fr/content/dam/www/public/us/en/documents/manuals/itanium-architecture-vol-3-manual.pdf>)
  - Verified PDF SHA-256: `67cdd91b3d3781fc432fc1c2c1b31053d1f611ddc5064209431fc32029ffe6f2`
  - Copyright: 1999-2010 Intel Corporation (see also [be/asm/ia64 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/ia64/AUDIT.md)).

## GAS Bundling & Alias Behavior (Tier 2 — `cleanroom-black-box`)

Frontend-specific standalone single-instruction implicit bundle template selection
(`MII;;` `0x01`, `MLX;;` `0x05`, `MFI;;` `0x0d`, `MIB;;` `0x11` with `nop` slot padding) and
register/mnemonic aliases beyond bare Vol. 3 hardware facts are recorded under Tier 2
`cleanroom-black-box` in
[docs/provenance/cleanroom/ia64.toml](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/ia64.toml)
and verified against the compiled external black-box oracle `ia64-linux-gnu-as` (GNU Binutils
2.47) in `stratum-gas-oracle:2.47`.

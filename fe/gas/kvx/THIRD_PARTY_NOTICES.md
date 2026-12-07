# Third-party notices

This crate (`stratum_gas_kvx`) implements neutral Kalray KVX (KV3 V1 / KV3 V2) instruction-encoding facts
from `docs/provenance/cleanroom/kvx.toml` under Stratum's Tier 2 two-team clean-room black-box
specification policy (`cleanroom-black-box`; see `docs/provenance/README.md`).

- Copyright (c) Kalray S.A. — KVX and KV3 architecture names, trademarks, and specification
  copyrights remain the property of their respective owners.
- No third-party source code, machine-readable dataset, or copyrighted vendor prose
  is redistributed in this crate.
- The Rust parser, encoder, documentation, and tests in this crate are Stratum first-party work
  licensed under `Apache-2.0 OR MIT`.
- This crate is publishable under `Apache-2.0 OR MIT` alongside its clean-room audit record
  ([be/asm/kvx/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/kvx/AUDIT.md))
  and these third-party notices.

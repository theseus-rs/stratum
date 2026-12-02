# Third-party notices

This crate (`stratum_gas_csky`) implements neutral `C-SKY V2 (CK800 / CK860F)` instruction-encoding facts
from `docs/provenance/cleanroom/csky.toml` under Stratum's formally adopted two-team clean-room
black-box specification policy (`cleanroom-black-box`; see `docs/provenance/README.md`).

- No third-party source code, machine-readable dataset, or copyrighted vendor documentation prose
  is redistributed in this crate.
- Any C-SKY / T-Head Semiconductor trademarks and architectural specification copyrights remain
  the property of their respective owners (Copyright T-Head Semiconductor Co., Ltd. / Alibaba Group).
- The Rust parser, encoder, documentation, and tests in this crate are Stratum first-party work
  licensed under `Apache-2.0 OR MIT`.
- This crate is publishable under `Apache-2.0 OR MIT` alongside its clean-room audit record
  ([be/asm/csky/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/csky/AUDIT.md)) and these third-party notices.

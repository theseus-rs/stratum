# Third-party notices

This crate (`stratum_emu_m6809`) implements neutral Motorola 6809 CPU execution
semantics under Stratum's formally adopted two-team clean-room black-box
specification policy (`cleanroom-black-box`; see `docs/provenance/README.md`).

- No third-party source code, machine-readable dataset, or copyrighted vendor prose
  is redistributed in this crate.
- Any vendor trademarks and architectural specification copyrights remain the property
  of their respective owners (including Motorola / NXP Semiconductors for M6809).
- The Rust emulator, documentation, and tests in this crate are Stratum first-party
  work licensed under `Apache-2.0 OR MIT`.
- This crate is publishable under `Apache-2.0 OR MIT` alongside the companion backend
  audit record ([be/asm/m6809/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/m6809/AUDIT.md)) and these third-party notices.

# Third-Party Notices (`stratum_gas_x86`)

`stratum_gas_x86` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## Intel and AMD Official Architecture Manuals (Tier 1 — Bare Hardware Facts Only)

Only uncopyrightable bare hardware encoding facts (instruction opcodes, prefix bytes, map
escapes, REX/ModRM/SIB/VEX/EVEX bitfields, register indices, and immediate widths) were
independently recorded from the following official publisher-hosted manuals. Copyright in each
manual remains with its respective publisher; Stratum does not redistribute vendor manual PDFs,
prose, examples, or diagrams, and does not relicense copyrighted vendor documentation under
`Apache-2.0 OR MIT`:

- **Intel® 64 and IA-32 Architectures Software Developer's Manual Combined Volumes: 1, 2A, 2B, 2C, 2D, 3A, 3B, 3C, 3D, and 4** (Order Number `325462-093US`, September 2026)
  - Official URL: <https://cdrdv2-public.intel.com/929349/325462-093-sdm-vol-1-2abcd-3abcd-4.pdf>
  - Verified PDF SHA-256: `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`
  - Copyright: Intel Corporation.
- **AMD64 Architecture Programmer's Manual Volume 3: General-Purpose and System Instructions** (Publication No. `24594`, Revision `3.39`, October 2026)
  - Official URL: <https://docs.amd.com/api/khub/documents/BqEoC2FadIAgbrUdEzDJIg/content> (viewer: <https://docs.amd.com/v/u/en-US/24594_3.39_APM_Vol3>)
  - Verified PDF SHA-256: `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`
  - Copyright: 2013–2026 Advanced Micro Devices, Inc. (see also [be/asm/x86 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/x86/AUDIT.md)).

# Third-party notices

This crate implements first-party Rust encoders, decoders, and instruction descriptor tables
(`Apache-2.0 OR MIT`) for the AArch64 (A64) instruction set.

Bare A64 hardware encoding facts (instruction mnemonics, fixed bit masks, fixed bit values, and
variable bitfield positions/widths) were verified against the official Tier 1 architecture
specification:

- Title: Arm Architecture Reference Manual for A-profile architecture (`ARM DDI 0487`)
- Publisher: Arm Limited
- Version: Issue `M.d` (published `2026-09-29`)
- Official URL: `https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=`
  (linked from `https://developer.arm.com/documentation/ddi0487/latest/`)
- File: `DDI0487M_d_a-profile_architecture_reference_manual.pdf`
- SHA-256: `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`

Copyright (c) 2013-2026 Arm Limited or its affiliates. All rights reserved.

The referenced manual is a copyrighted vendor specification owned by Arm Limited. Stratum
records only uncopyrightable bare hardware encoding facts for software interoperability; no
specification prose, diagrams, or proprietary code are redistributed.

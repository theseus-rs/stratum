# Third-Party Notices

This crate (`stratum_gas_arm`) is original first-party Stratum Rust software licensed under
`Apache-2.0 OR MIT`.

## Authoritative Tier 1 Specification Source (Bare Hardware Facts Only)

Bare A32, T16, and T32 hardware instruction encoding facts (opcodes, bit masks, bitfield layouts,
condition codes, and relocation field widths) were derived solely from the official publisher-hosted
specification:

- **Title**: Arm Architecture Reference Manual for A-profile architecture (`ARM DDI 0487`)
- **Version / Issue**: Issue `M.d` (published `2026-09-29`)
- **Official PDF URL**: `https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=`
- **Canonical Page**: `https://support.arm.com/documentation/ddi0487/md/` (linked from `https://developer.arm.com/documentation/ddi0487/latest/`)
- **PDF SHA-256**: `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`
- **Scope**: Part F Chapters F3 (T32 Instruction Set Encoding), F4 (A32 Instruction Set Encoding), F5 (T32 and A32 Base Instruction Set Instruction Descriptions), and F6 (T32 and A32 Advanced SIMD and Floating-point Instruction Descriptions)

`ARM DDI 0487` is a copyrighted vendor specification:
Copyright © 2013-2026 Arm Limited or its affiliates. All rights reserved. (Non-Confidential.)

Stratum records only uncopyrightable bare hardware encoding facts for software interoperability.
No Arm manual prose, figures, or diagrams are redistributed.

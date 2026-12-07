# Clean-Room ISA Status

This table tracks the 23 families originally selected for clean-room specification
auditing (`docs/provenance/cleanroom/*.toml`).

As of **2026-12-04**:
- **5 families** (`h8300`, `m32c`, `m32r`, `m68hc11`, `microblaze`) have
  pinned official publisher manual specifications (recording only uncopyrightable
  bare hardware encoding facts) and approved structured codecs, and are publishable.
- **18 families** (`crx`, `csky`, `d10v`, `d30v`, `dlx`, `epiphany`, `fr30`, `frv`,
  `ip2k`, `iq2000`, `kvx`, `loongarch`, `mcore`, `mep`, `metag`, `mn10200`,
  `mn10300`, `mt`) — plus `alpha`, `arc`, `cr16`, `ft32`, `i8085`, `m6800`,
  `m6805`, `m6809`, `mcs48`, `mcs51`, `mips`, `mos6502`, `pdp11`, `pj`, `xtensa`,
  and the 22 December 2026 families (`nds32`..`z8k`), **55** Tier 2 families total —
  are implemented under Stratum's **two-team clean-room black-box specification
  policy** (`cleanroom-black-box`) and are publishable under `Apache-2.0 OR MIT`
  alongside their `AUDIT.md` and `THIRD_PARTY_NOTICES.md` files.

| Family | Public manual retrieval | Provenance basis | Crate publish status | Implementation status |
| --- | --- | --- | --- | --- |
| crx | unlocated | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (346 forms). |
| csky | clean-room reimplemented | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (120 forms: 16-bit, 32-bit, CK860F FPU). |
| d10v | unlocated | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (166 forms). |
| d30v | unlocated | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (138 forms). |
| dlx | mirror only (Tier 2) | `cleanroom-black-box` | publishable | Two-team clean-room structured codec (91 forms). |
| epiphany | official (ambiguous bits) | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec combining official Adapteva manual + clean-room resolution. |
| fr30 | mirror only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (167 forms). |
| frv | archive only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec. |
| h8300 | official | `public-specification` | publishable | Approved handwritten codec from pinned Hitachi/Renesas ADE-602-025 manual (156 forms). |
| ip2k | mirror only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (86 forms). |
| iq2000 | unlocated | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec. |
| kvx | clean-room reimplemented | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec for KV3-v1/KV3-v2 + IMMX extensions. |
| loongarch | clean-room reimplemented | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec for LA64 basic integer + FP + 22 FCMP conditions. |
| m32c | official | `public-specification` | publishable | Approved hybrid codec from pinned Renesas REJ09B0319-0100 manual (203 forms). |
| m32r | official | `public-specification` | publishable | Approved handwritten codec from pinned Renesas M32R manual (100 forms). |
| m68hc11 | official | `public-specification` | publishable | Approved handwritten codec from pinned NXP/Freescale M68HC11 manual (316 forms). |
| mcore | mirror/index only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec. |
| mep | overview only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (176 forms). |
| metag | overview only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (272 forms). |
| microblaze | official | `public-specification` | publishable | Approved handwritten codec from pinned AMD UG984 manual (270 forms). |
| mn10200 | mirror only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (162 forms). |
| mn10300 | mirror only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec (683 forms). |
| mt | overview only | `cleanroom-black-box` | publishable | Handwritten clean-room structured codec. |

# Third-Party Notices (`stratum_gas_m68hc11`)

`stratum_gas_m68hc11` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## NXP / Freescale / Motorola M68HC11 & S12/S12X Manuals (Tier 1 — Bare Hardware Facts Only)

Only uncopyrightable bare hardware encoding facts (instruction bit masks, operand field widths,
and addressing encodings) were independently recorded from the following official publisher-hosted
manuals. Copyright in each manual remains with NXP Semiconductors / Freescale Semiconductor /
Motorola; Stratum does not redistribute vendor manual PDFs, prose, examples, or diagrams, and
does not relicense vendor-copyrighted documentation under `Apache-2.0 OR MIT`:

- **M68HC11 Reference Manual** (Rev. 6.1, May 21, 2007)
  - Official URL: <https://www.nxp.com/docs/en/reference-manual/M68HC11RM.pdf>
  - Verified PDF SHA-256: `37fa698066de1928c1eca5af7397516103eafe9ed0566530c8db021bffbb1218`
  - Copyright: NXP Semiconductors / Freescale Semiconductor / Motorola (see also [be/asm/m68hc11 AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/m68hc11/AUDIT.md)).
- **S12XCPUV2 Reference Manual** (`S12XCPUV2`, v02.05, February 2006; Appendix A Table A-1 documents both `HCS12` (`S12CPUV2`) and `HCS12X` (`S12XCPUV2`) encodings)
  - Official URL: <https://nxp.my.site.com/sfc/servlet.shepherd/document/download/06957000004mVt6AAE?operationContext=S1>
  - Verified ZIP SHA-256: `f59cbf35b1dbadda31d04a1fa54e387e13ae57aedaac6b5acf53f7779201e287`
  - Verified extracted PDF SHA-256: `440be8feaa473b5f6691b7490304e140347587f5dc23bca629d832b49f77a8a4`
  - Copyright: NXP Semiconductors / Freescale Semiconductor.

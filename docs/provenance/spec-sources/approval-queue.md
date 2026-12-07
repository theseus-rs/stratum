# Clean-Room Source Approval Queue

This queue tracks legacy ISA families whose official opcode-level vendor manuals
were unlocated or required approval during the initial 2026-07 source audit.

## 2026-12-02 Policy Resolution

On **2026-12-02**, the project formally adopted the **two-team clean-room
black-box specification policy** (`cleanroom-black-box`; see
[`docs/provenance/README.md`](../README.md) and
[`docs/provenance/cleanroom/process-log.md`](../cleanroom/process-log.md)):

- The 14 queued families below (`crx`, `d10v`, `d30v`, `epiphany`, `fr30`,
  `frv`, `ip2k`, `iq2000`, `mcore`, `mep`, `metag`, `mn10200`, `mn10300`, `mt`),
  plus `ft32` and the 22 families added in December 2026 (`nds32`..`z8k`), are
  approved as `cleanroom-black-box` implementations.
- **Publication gate**: `cleanroom-black-box` `be/asm/<family>` and
  `fe/gas/<family>` crates are **publishable under `Apache-2.0 OR MIT`** when
  accompanied by `be/asm/<family>/AUDIT.md`, crate-level
  `THIRD_PARTY_NOTICES.md`, and copies of `LICENSE-APACHE` and `LICENSE-MIT`.
  The table below tracks optional future cross-verification against pinned
  official external specifications.

| Family   | Current source status (2026-12-02)                                                                        | Optional future manual cross-verification                                                         |
|----------|-----------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------|
| crx      | Approved `cleanroom-black-box` (publishable). No official public CRX opcode manual located.               | Pin an official or rights-approved National Semiconductor CRX Programmer's Reference Manual.      |
| d10v     | Approved `cleanroom-black-box` (publishable). Official Mitsubishi article is high-level only.             | Pin Mitsubishi Electric's D10V architecture/opcode manual.                                        |
| d30v     | Approved `cleanroom-black-box` (publishable). Official Mitsubishi article is high-level only.             | Pin Mitsubishi Electric's D30V architecture/opcode manual.                                        |
| epiphany | Approved `cleanroom-black-box` (publishable). Official Adapteva manual pinned; ambiguous cells resolved.  | Pin an official erratum/clarification for ambiguous Table 66 / TRAP / BITR / TESTSET bits.        |
| fr30     | Approved `cleanroom-black-box` (publishable). FR Family manual located only via third-party mirror.       | Pin an official Fujitsu/Infineon/Renesas FR Family Instruction Manual URL and SHA-256.            |
| frv      | Approved `cleanroom-black-box` (publishable). FR400 manual located only via Internet Archive.             | Pin official Fujitsu FR400/FR500/FR550 instruction-set manual URLs and SHA-256 digests.           |
| ip2k     | Approved `cleanroom-black-box` (publishable). IP2022 PRM located only via third-party mirror.             | Pin an official Ubicom/Qualcomm IP2022 Programmer's Reference Manual URL and SHA-256.             |
| iq2000   | Approved `cleanroom-black-box` (publishable). Only high-level product briefs located.                     | Pin an official Vitesse/Ubicom IQ2000 Design Manual URL and SHA-256.                              |
| mcore    | Approved `cleanroom-black-box` (publishable). NXP cites MCORERM/AD, no official public PDF located.       | Pin an official NXP/Motorola MCORERM/AD or MCORERM/D manual PDF and SHA-256.                      |
| mep      | Approved `cleanroom-black-box` (publishable). Toshiba overview PDF only; no public opcode manual.         | Pin an official Toshiba MeP architecture/instruction-set manual URL and SHA-256.                  |
| metag    | Approved `cleanroom-black-box` (publishable). Imagination public sources are high-level only.             | Pin an official Imagination META HTP GP/DSP/FPU TRM URL and SHA-256.                              |
| mn10200  | Approved `cleanroom-black-box` (publishable). Manual located only on user-uploaded mirror.                | Pin an official Panasonic/Nuvoton MN10200 instruction manual URL and SHA-256.                     |
| mn10300  | Approved `cleanroom-black-box` (publishable). Manual located only on third-party mirrors.                 | Pin an official Panasonic/Nuvoton MN1030/MN103S instruction manual URL and SHA-256.               |
| mt       | Approved `cleanroom-black-box` (publishable). High-level articles only; no public opcode manual.          | Pin an official Morpho MT/MS1/MS2 architecture/instruction-set manual URL and SHA-256.             |

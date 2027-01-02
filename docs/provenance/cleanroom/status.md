# Clean-Room ISA Status

This table tracks the 23 families originally selected for clean-room specification
auditing (`docs/provenance/cleanroom/*.toml`).

## Original 21: 2026-12-31 checkpoint

All 21 have approved neutral records. Five cite pinned public manuals and
sixteen use the two-team process. The inventory lists only `dlx`, `h8300`,
`m32c`, `m32r`, `m68hc11` and `microblaze` as `full-isa`. The other fifteen
are `core-subset`. Publication status does not establish ISA completeness.

The publisher links for [H8/300](https://www.renesas.com/ja/document/gde/h8300-programming-manual),
[M32C/80](https://www.renesas.com/en/document/mas/m32c80-series-software-manual?r=1053336),
[M32R](https://www.renesas.com/en/document/mas/m32r-family-software-manual) and
[M68HC11](https://www.nxp.com/docs/en/reference-manual/M68HC11RM.pdf) returned
manuals. AMD's [UG984 reader](https://docs.amd.com/r/en-US/ug984-vivado-microblaze-ref/Instruction-Summary)
now shows **2026.2**. The approved [MicroBlaze source](../spec-sources/microblaze.toml)
is the **2026.1** PDF, not the current web revision. The offline gate compares
recorded URLs and digests; this pass did not rehash the publisher downloads.

Run `scripts/check-spec-sources.sh --coverage` for current counts. At the start
of this pass 1,455 of 3,214 neutral forms across 13 families had operand syntax
but no operand tables. Normalizing 230 single-field locations left 1,225 such
forms across 12 families, including 508 generic FR-V and 78 generic MT entries.
Field location alone does not establish signedness, scaling or register maps.
Runtime form counts below are not counts of independent neutral descriptions.
For example, the MetaG audit lists 272 runtime forms but its manifest has 20
entries. Missing layouts require new Team A evidence, not extraction from Rust
or compatibility fixtures.

The comparison (`python3 -I -B scripts/check-cleanroom-codecs.py`) selects
363 forms and tested 1,763,333 inputs, including every value of the supported
single-field layouts. It passed 409 of 426 test groups. Of the 237 fixed inputs,
two KV3-v2 inputs, `fence` and `d1inval`, failed to decode.
They are part of a wider disagreement on 44 of 399 v2 forms: the manifest
gives shared v1/v2 values but the implementation selects different v2 words.
Do not replace those encodings with v1 values or change the record to match
the backend without independent evidence.

The remaining 15 groups re-encode byte-for-byte after the saved encoding is
cleared. For all 7,168 inputs across 14 IP2K `<fr>` forms, the API operand
differs from the register label (for example, a memory operand at field
value zero). All 524,288 MetaG `b` inputs decode with a different mnemonic
(`ba` at zero). Do not infer canonical syntax or address semantics from
byte preservation alone.

Other open differences encountered by independent public-API validation:

- CRX: 22 short register forms disagree on fixed bits. The 67 extended
  register forms matched. Recheck short byte and doubleword forms separately.
- D10V: accumulator syntax, several short masks and the usable width of long
  branch fields need checking. D30V: four immediate-branch operand layouts
  differ from the typed API. The current tested automatic branch policy can
  round unaligned targets down; explicit long forms preserve the low bits.
- Epiphany: all 64 short `fabs` patterns fall back to raw, consistent with
  an explicit reserved-encoding test but inconsistent with the manifest.
  The two-byte `unimpl` pattern also overlaps longer instructions. The
  neutral `testset`, `bitr` and `trap` rows still contain four unresolved
  field markers despite the earlier summary of black-box resolution.
- IQ2000: 14 packet forms have one immediate in the neutral syntax and two
  in the typed API. MCore has a register-vs-immediate alias disagreement for
  `rolc` and `rotlc`. IP2K rejects odd targets; the neutral record does not
  specify page extraction or how to treat out-of-page addresses.
- MeP: some masks describe only part of the instruction and collide when
  treated as a complete word. MN10300 needs evidence for AM33 tied registers.

These observations are not substitutes for Team A source facts.

Team A can preview 120 newly authored checks with
`python3 -I -B scripts/probe-cleanroom-oracle.py --dry-run`. On a host with
the approved image, run `python3 -I -B scripts/probe-cleanroom-oracle.py --docker`.
The default checks cover both KV3 revisions, including the 42 disputed
operand-bearing forms, and six MN10200/MN10300 fixed prefixes. Add
`--extended` to either command to select a separate 42 size/mask probes:
33 CRX register forms and nine Epiphany samples. Those checks do not establish
operand positions.

For the 283 two-register forms with missing operand tables, preview the
register experiment separately:

```sh
python3 -I -B scripts/probe-cleanroom-oracle.py --dry-run --registers crx fr30 iq2000 mcore mep mn10300
```

Replace `--dry-run` with `--docker` on the approved Team A host. Select one
or more families. The first pass varies one register bit at a time and checks
mixed pairs. A candidate must also match every register pair (1,024 for
IQ2000; 256 otherwise) with the recorded fixed bits, consistent lengths and
no unexplained changes. The output lists bit positions from low to high for
each operand in syntax order; bit 0 is the low bit of the **first byte**.
Register spellings, options, widths and byte ordering are hypotheses.
Rejection may indicate a wrong spelling, restricted operands, an alias,
shortening or a mask conflict. It is not proof an instruction is absent.

Only the Team A scripts and selected neutral records are mounted read-only.
The `stratum-gas-oracle:2.47` image must already be present.
Docker access was denied in the checkpoint environment; a dry run does **not**
verify assembler behavior. Keep any observations within Team A until the
neutral facts are reviewed.

## Publication inventory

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

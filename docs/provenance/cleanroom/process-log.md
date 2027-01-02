# Clean-Room Process Log

This log records the clean-room process split used for the initial neutral ISA
rewrite work.

## 2026-07-01

Coordinator role:

- Did not promote any family spec to `approved`.
- Kept production backend replacement blocked while specs remain pending,
  pending-approval, or draft.
- Added repository checks that reject approved specs with missing structured
  sources/forms or forbidden fixture/GAS/binutils citations.

Specification worker scopes:

| Worker | Role | Write scope |
| --- | --- | --- |
| Helmholtz | Public-source spec extraction | `crx`, `d10v`, `d30v`, `dlx`, `epiphany`, `fr30`, `frv` TOMLs |
| Zeno | Public-source spec extraction | `h8300`, `ip2k`, `iq2000`, `kvx`, `m32c`, `m32r`, `m68hc11` TOMLs |
| Aristotle | Public-source and blocker extraction | `mcore`, `mep`, `metag`, `microblaze`, `mn10200`, `mn10300`, `mt` TOMLs |
| Plato | Implementation pipeline scaffolding | Clean-room scripts and schema docs only |

All workers were instructed not to read existing production backend
implementations for the 21 fixture-derived families, checked-in GAS fixtures,
generated fixture tables, GNU binutils/opcodes sources, GAS testsuite files, or
GPL assembler implementations.

## 2026-07-10 through 2026-07-11

Coordinator and specification-review role:

- Promoted `dlx`, `h8300`, `kvx`, `m32c`, `m32r`, `m68hc11`, and
  `microblaze` only after their neutral manifests named public sources and
  structured forms. Family-specific gaps remain explicit in the manifests and
  package audit notes; approval of a neutral manifest does not imply runtime
  completeness.
- Kept the other fourteen families in pending/draft states and replaced their
  production machine tables with unpublished zero-form quarantine backends.
- Recorded exact primary-source versions, sections, and public locators in the
  all-family inventory independently from black-box oracle metadata.

Implementation and integration role:

- Consumed the approved neutral manifests through the shared structured codec
  or reviewed family adapters, without making compatibility captures a
  production input.
- Added exhaustive or boundary-focused round-trip tests and routed unproved
  encodings to raw forms or explicit quarantine rather than inferring missing
  facts.
- Reclassified checked-in implementations that lack a byte-for-byte generator
  as `handwritten`. KVX is `hybrid`: its compact codec data is reproducible from
  the checked-in command, while its Rust runtime adapter is maintained code.
- Added an automated regeneration comparison and made both generic generator
  templates emit a separate first-party Stratum dual-license record.
- Re-reviewed the MicroBlaze data-stream and bit-field diagrams against the
  current public UG984 pages. Corrected the four `getd`/`putd` modifier maps to
  their distinct D-form positions, implemented the documented `bsefi` and
  `bsifi` width rules, and promoted all 270 reviewed forms to complete only
  after exhaustive encode/decode tests passed.
- Re-reviewed all 156 original H8/300 forms against the pinned Hitachi
  ADE-602-025 manual. Implemented every documented register, immediate, branch,
  jump, control-register, bit, and memory field; made aliases canonical on
  decode; and promoted the base H8/300 scope to complete after exhaustive
  form and invalid-operand tests passed. H8/300H, H8S, and H8SX remain outside
  this source and backend scope.
- Re-reviewed all 203 M32C/80 Chapter 4.2 forms against the pinned Renesas
  REJ09B0319-0100 manual. Added reproducible neutral codec data and implemented
  every size, format, general/bit address, extension, indirect prefix,
  immediate, selector, register-list, and branch rule in maintained code.
  Corrected the INT byte order and DIVU headings in the neutral record and
  promoted the declared M32C/80 mode only after all-form structural re-encoding,
  truncation, boundary, invalid-operand, and canonical-alias tests passed.
- Audited the complete LoongArch Volume 1 version 1.10 Appendix B inventory.
  Recorded all 357 encoding templates and all 22 assigned FCMP condition
  selectors, generating 399 structured LA64 V1.1 forms. Corrected 26 `_DB`
  atomic spellings and eight overly broad or narrow decoder masks, then marked
  the declared LA64 scope complete only after every form structurally
  re-encoded exactly and assigned/reserved selector tests passed.

## 2026-12-02

Formal provenance & license remediation pass:

- **Formally adopted the two-team clean-room black-box specification policy**
  (`cleanroom-black-box`) for legacy/unverified ISA families whose official
  opcode-level vendor manuals are unlocated or not yet pinned with external
  URLs and SHA-256 digests:
  - Applies to the 15 two-team clean-room families (`crx`, `d10v`, `d30v`,
    `epiphany`, `fr30`, `frv`, `ft32`, `ip2k`, `iq2000`, `mcore`, `mep`,
    `metag`, `mn10200`, `mn10300`, `mt`) and the 22 newly added families
    (`nds32` through `z8k`).
  - Initially held all `cleanroom-black-box` backend crates (`be/asm/<family>`) and
    companion GAS encoder/emitter crates (`fe/gas/<isa>` + `fe/gas/emit`) at
    `publish = false` while replacing placeholder stubs and establishing
    clean-room provenance artifacts.
  - Replaced dishonest single-`nop` dummy `[[forms]]` stubs and contradictory
    `blocker` keys in `docs/provenance/cleanroom/*.toml`, replaced placeholder
    `public-specification` / local `README.md` entries in `families.json`, and
    rewrote/created honest `AUDIT.md` and `THIRD_PARTY_NOTICES.md` files for all
    37 crates.
- **Stripped verbatim third-party code/JSON/taxonomy/prose**:
  - Removed verbatim Arm JSON ASTs from `be/asm/arm/cleanroom/` (later superseded in Phase 4 by full official-manual Tier 1 re-derivation).
  - Removed verbatim Sail source code column from legacy `be/asm/mips/cleanroom/` (later superseded in Phase 4 by Tier 2 `cleanroom-black-box` rewrite).
  - Removed legacy taxonomy columns from `be/asm/x86/spec/` and added attribution headers (later superseded in Phase 4 by full official-manual Tier 1 re-derivation).
  - Removed 1,253 verbatim Kalray PDF `title` strings from
    `docs/provenance/cleanroom/kvx.toml` and regenerated `codec_data.rs`.
  - Added workspace-root `THIRD_PARTY_NOTICES.md`, added missing
    `be/asm/riscv/THIRD_PARTY_NOTICES.md`, and added the missing copyright line
    in `be/asm/wasm/THIRD_PARTY_NOTICES.md`.
- **Purged GNU binutils `gas/testsuite/` inputs**:
  - Replaced all 21 `gas/testsuite`-derived `fixtures/gas/*/insn/core.txt` files
    with freshly authored Stratum first-party vectors whose machine bytes were
    captured offline via the compiled `stratum-gas-oracle:2.47` black-box oracle.
- **Packaging & CI compliance**:
  - Bundled `LICENSE-APACHE` and `LICENSE-MIT` inside all publishable
    workspace crates, updated `fe/c/driver/wix/main.wxs` and
    `.github/workflows/release-post-announce.yml` to include license and
    third-party notice files, and expanded `scripts/audit-licenses.sh` to audit
    every workspace crate.
- **Clean-room black-box publication policy update**:
  - Established Stratum's Tier 2 `cleanroom-black-box` publication criteria:
    two-team clean-room ISA crates (`be/asm/<family>`, `fe/gas/<family>`, and
    `emu/<family>`) are publishable under `Apache-2.0 OR MIT` only once backed
    by a real compiled external black-box oracle, a committed neutral Team A
    specification (`docs/provenance/cleanroom/<family>.toml`), `AUDIT.md` (on
    `be/asm/<family>`), crate-local `THIRD_PARTY_NOTICES.md`, `LICENSE-APACHE`,
    and `LICENSE-MIT`.
  - Reclassified the 7 formerly restrictive-rights manual families (`csky`,
    `kvx`, `loongarch`, `mcs48`, `pdp11`, `pj`, `xtensa` — 7 `be/asm/*`, 6
    `fe/gas/*`, and 2 `emu/*` crates) to `cleanroom-black-box` and removed
    restrictive-manual generated tables and manifest scripts for `csky`, `kvx`,
    `loongarch`, and `xtensa`.
  - Crates awaiting committed Team A neutral specifications, external oracle
    verification, isolated pre-delete -> Team A -> Team B rewrites (for the 7
    formerly restrictive-manual families), or Tier 1 dataset re-derivation (plus
    aggregate crates in their publish closure) remain locked at `publish = false`
    until full remediation and verification pass.

## 2026-12-04 — Phase 4 Dataset Removal, Two-Tier Closure & Full Publish Unlock

- **Deleted all 6 upstream dataset manifests, generators, and derived tables**
  (`be/asm/x86`, `be/asm/aarch64`, `be/asm/arm`, `be/asm/riscv`, `be/asm/powerpc`,
  and `be/asm/mips`), and removed Sections 2–6 of root `THIRD_PARTY_NOTICES.md`.
- **Completed Tier 1 official-manual re-derivation** (bare hardware encoding facts only,
  verified against GNU `as` 2.47 / `llvm-mc` black-box oracles) for:
  - `x86` (`5,170` forms from Intel SDM `325462-093US` and AMD64 APM Vol. 3 `24594` Rev. 3.39),
  - `aarch64` (`4,994` forms from `ARM DDI 0487` Issue `M.d`),
  - `arm` (`2,223` forms from `ARM DDI 0487` Issue `M.d`),
  - `riscv` (`911` forms from *The RISC-V Instruction Set Manual* `riscv-isa-release-4c5188d-2026-12-04`), and
  - `powerpc` (`306` forms from OpenPOWER Foundation *Power ISA Version 3.1C*).
- **Completed Tier 2 two-team clean-room black-box implementation for `mips`**
  (`344` forms in `docs/provenance/cleanroom/mips.toml`, verified against `mips-linux-gnu-as`
  2.47.20260726 and `llvm-mc` 20.1.6).
- **Updated workspace inventory and unlocked all 214 crates**: `28` Tier 1
  `public-specification` families + `55` Tier 2 `cleanroom-black-box` families = `83` ISA
  families; **0** crates remain `publish = false` under `Apache-2.0 OR MIT`.

## 2026-12-31: original 21 follow-up

The current inventory supersedes the July quarantine. No manual, mirror,
dataset or new oracle was approved during this pass. No fixture was used as
an implementation input. This entry describes the follow-up process, not a
retrospective certification of the original implementation.

- Specification processes normalized existing neutral facts only. They
  identified numeric bit numbering, disambiguated the MN opcode prefix order
  by checking for mask collisions and located 230 single-variable fields in
  nine families. The existing masks, values and syntax were retained. No
  register numbering, sign, scale or PC origin was inferred from a mask.
- Independent validation processes used the approved records as inputs and
  exercised compiled Stratum APIs. A round trip without preserved bytes
  tests internal consistency; it is not verification against an independent
  assembler. Discrepancies were not fed back into the records as ISA facts.
- Separate implementation processes addressed instruction-boundary loss on
  FR30 and KVX, signed KVX immediates, MeP decoded-branch relaxation, MCore
  control-register collisions and odd IP2K branch targets. DLX and D30V
  received regression tests without changes to their existing normalization
  policies.
- The coordinator bound reviewed source metadata to the neutral records
  and added a strict progress check. The external Team A probes were prepared
  independently; their live execution requires the approved assembler image.
  See [status.md](status.md) for unresolved evidence and reproduction steps.
- A follow-up public API check found a signed subtraction overflow on FR30
  and concrete MeP branch operands that could be lost on editing. Independent
  implementation workers added checked branch and call arithmetic and
  preserved the decoded MeP displacement form when editing operands. The
  assembler's separate opcode-zero relaxation policy remains unchanged.
  Replaying 10,863 focused cases per build profile passed in debug and release.
- A separate specification process reviewed the IQ2000 packet syntax. The
  neutral record establishes a single immediate placeholder, but does not
  determine its encoding. No field positions were imported from the codec.
  Team A register experiments were prepared and tested with synthetic data
  only. Their hypotheses are not additions to the approved specifications.

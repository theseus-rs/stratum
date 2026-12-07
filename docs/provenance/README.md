# Provenance Records

This directory records source, attribution, and redistribution decisions for all 83
registered `be/asm` ISA backends, clean-room specifications, and checked-in golden
fixtures.

## Source & Licensing Policy

1. **Public specification (`public-specification`)**:
   - Production instruction tables derived solely from pinned official publisher-hosted
     specifications (bare uncopyrightable hardware encoding facts only; upstream
     machine-readable datasets and third-party mirrors are prohibited).
   - Every `public-specification` source record must cite a verifiable external
     URL (`http://` or `https://`), an explicit document version/edition/commit,
     and (where checked-in manifests exist) matching on-disk SHA-256 digests.
   - Verbatim upstream code, JSON rule ASTs, or copyrighted manual prose must not
     be redistributed under `Apache-2.0 OR MIT`; Stratum records only neutral
     hardware bit-mask/field facts and retains full upstream attribution in
     crate-level `THIRD_PARTY_NOTICES.md` and workspace-root `THIRD_PARTY_NOTICES.md`.
   - **Restrictive-rights and third-party-mirror policy**: Any `public-specification`
     family whose cited manual carries non-commercial/no-derivatives license terms,
     incompatible source licenses, or confidential/NDA terms (e.g., CC BY-NC-ND 4.0,
     CC BY-NC, CC BY-ND, Sun Community Source License, "exclusive property",
     "confidential", or "NDA-only") **must remain `publish = false`**
     across `be/asm/<family>`, `fe/gas/<family>`, and `emu/<family>` (enforced
     unconditionally by `scripts/audit-licenses.sh` and
     `scripts/check-backend-provenance.py --release`) unless approved by legal review.
     Standard publisher document-copyright notices on publicly available official
     hardware specifications (such as `"All rights reserved"`, standard PDF copyright
     boilerplate on Intel, AMD, Arm, IBM, HP, or IETF documents, or public ISA
     specification EULAs such as OpenPOWER Power ISA v3.1C) are **not** conflated with
     redistribution rights because Stratum never redistributes manual PDFs, prose,
     diagrams, pseudocode, or code—only uncopyrightable bare hardware encoding facts—and
     preserves accurate upstream copyright and license notices in `THIRD_PARTY_NOTICES.md`
     and `families.json`.
     All 7 formerly restrictive-source families (`csky`, `kvx`, `loongarch`, `mcs48`,
     `pdp11`, `pj`, `xtensa`), the 10 historical-mirror/gated-manual families
     (`alpha`, `arc`, `cr16`, `dlx`, `i8085`, `m6800`, `m6805`, `m6809`, `mcs51`, `mos6502`),
     and `mips` (whose official `MD00087` PDF download is gated) are maintained under
     Stratum's two-team `cleanroom-black-box` policy (**0** restrictive-source or
     unapproved-mirror families remain in Tier 1, leaving `28` `public-specification`
     families + `55` audited `cleanroom-black-box` families = **83** families).
     Unapproved third-party scans, archives, and university mirrors (e.g., `bitsavers.org`,
     `web.archive.org`, unofficial course pages, unapproved `*.kernel.org` mirrors) and
     third-party dataset corpora are prohibited in Tier 1; only two explicitly audited
     legacy primary-archive locators are allowlisted (`https://cs.stanford.edu/~knuth/`
     for `mmix` and `https://parisc.docs.kernel.org/` for `parisc`, where HP/HPE no
     longer hosts the 1994 PA-RISC 1.1 PDF directly). Any family without an approved
     Tier 1 specification with a verified SHA-256 uses Tier 2 `cleanroom-black-box`
     backed by a compiled external black-box oracle.

2. **Two-team clean-room black-box specification (`cleanroom-black-box`, adopted 2026-12-02)**:
   - Formally approved for legacy or unverified ISA families where no official
     opcode-level vendor manual with clear public access has been pinned yet.
   - Under the two-team clean-room boundary, Team A observes compiled black-box
     assembler/emulator behavior (never reading third-party assembler/emulator
     source code or GPL testsuite inputs) to author neutral architectural
     encoding facts; Team B independently implements the Rust codec solely from
     those neutral facts.
   - `cleanroom-black-box` families (`be/asm/<family>` and matching
     `fe/gas/<family>` encoder crates) are **publishable under `Apache-2.0 OR MIT`**
     provided they ship with `be/asm/<family>/AUDIT.md`, crate-level
     `THIRD_PARTY_NOTICES.md`, and copies of `LICENSE-APACHE` and `LICENSE-MIT`
     (enforced by `scripts/audit-licenses.sh` and
     `scripts/check-backend-provenance.py --release`).
   - GNU `as` is used only as an offline black-box byte oracle; checked-in
     `fixtures/gas/*/insn/core.txt` inputs must be first-party Stratum vectors
     (never copied from GNU binutils `gas/testsuite/`).

3. **First-party implementation (`first-party-implementation`)**:
   - Stratum's Rust codec, tests, and architecture-neutral raw-byte transport
     helpers are independently licensed `Apache-2.0 OR MIT`, recorded separately
     from external specification copyright/access terms.

## Directory Layout

- `backends/families.json`: Authoritative provenance inventory for all **83**
  registered `be/asm` families (`targets/isa-support.toml`). Validated by
  `python3 scripts/check-backend-provenance.py`.
- `cleanroom/<family>.toml`: Neutral clean-room specification records for tracked
  clean-room families, validated by `scripts/check-cleanroom-specs.sh`.
- `spec-sources/<family>.toml`: Retrieved vendor manual research records and
  usability evaluations, validated by `scripts/check-spec-sources.sh`.
- `sources/<family>/SOURCE.toml`: Resolution records for families originally
  quarantined pending approved sources (`mep`, `metag`, `mt`).
- `object-fixtures.md`: Provenance policy for checked-in `.o` object fixtures.

## Enforcement Gates

Run `scripts/audit-licenses.sh` before publishing or cutting releases:

- Audits **all** workspace packages (not only `be/asm/`): every crate must
  declare `Apache-2.0 OR MIT`, workspace-root `LICENSE-APACHE` and
  `LICENSE-MIT` must exist, and any crate-local `LICENSE-APACHE` / `LICENSE-MIT`
  copies must be identical to the workspace license files.
- Verifies workspace-root and crate-level `THIRD_PARTY_NOTICES.md` completeness.
- Rejects production backend or GAS references to `fixtures/gas/`.
- Runs `scripts/check-backend-provenance.py` (`--release` when
  `RELEASE_ISA_PROVENANCE=1`), `scripts/check-backend-source-separation.py`,
  `scripts/check-cleanroom-specs.sh`, `scripts/check-spec-sources.sh`, all local
  manifest verifiers, `scripts/check-publish-closure.py` (unconditionally), and
  `scripts/check-release-provenance-gates.py`.
- Under `RELEASE_ISA_PROVENANCE=1`, restrictive-source families are permitted
  only while their crates remain strictly `publish = false`; any publishable
  backend must satisfy full official-publisher bare-facts `public-specification` (with
  external URL, exact version, and verified hashes), audited
  `cleanroom-black-box` (with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`), or
  first-party `raw-byte-transport` provenance.

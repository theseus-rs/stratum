# Assembly Backend Provenance Inventory

`families.json` is the authoritative provenance inventory for all **83** assembly
backend families registered in `targets/isa-support.toml`. It records actual
implementation provenance, external specification citations, and black-box
validation records without inventing unverified manual versions or URLs.

## Status model

- `inventory_status` is `recorded` when the evidence has been catalogued and
  `blocked` when the current production implementation is not eligible for
  release or clean-room acceptance.
- `source_basis` is one of:
  - `public-specification` — derived from a verifiable external public
    specification with an external `http://`/`https://` URL, explicit version/
    edition/commit, and verified manifest digests (where applicable).
  - `cleanroom-black-box` — derived under Stratum's formally adopted (2026-12-02)
    two-team clean-room black-box specification policy (neutral encoding facts
    authored from black-box execution without reading third-party source code).
    Families using `cleanroom-black-box` are publishable under `Apache-2.0 OR MIT`
    when accompanied by `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
  - `first-party-implementation` — architecture-neutral first-party scope (such
    as `raw-byte-transport`).
  - `mixed` — combines a verified public specification with first-party or
    clean-room extensions.
  - `pending-approved-source` — quarantined pending an approved source.
- `implementation_status` is `spec-derived`, `cleanroom-handwritten`,
  `first-party`, `mixed`, or `blocked-derived-table`.
- `implementation_license` is Stratum's implementation license (`Apache-2.0 OR MIT`),
  kept strictly separate from external specification copyright/access terms.
- `declared_scope_completeness` is `complete`, `partial`, `not-demonstrated`, or
  `blocked`, scoped strictly to whether the family's declared modes, extensions,
  and instruction forms are fully implemented and tested.
- `isa_completeness` distinguishes architectural breadth independently of declared
  scope:
  - `full-isa` — covers the documented instruction set for the target ISA/revision.
  - `core-subset` — covers a substantial structured core instruction subset, with
    remaining extensions/forms explicitly excluded or preserved as raw words.
  - `narrow-subset` — covers a narrow architectural slice of a larger ISA.
  - `raw-transport-only` — implements raw byte/bundle transport only without
    structured instruction encoding.

Each `sources` entry records an implementation basis:
- A `public-specification` source record must cite an external URL (`http://` or
  `https://`) in `locator` and a real document version/edition/commit in `version`
  (never a self-referential crate `README.md` or generic date placeholder).
- A `cleanroom-black-box` source record cites its Stratum clean-room record or
  crate `AUDIT.md` and requires `AUDIT.md` and `THIRD_PARTY_NOTICES.md` alongside
  the crate.
- A non-first-party source record must never claim `Apache-2.0 OR MIT`; Stratum's
  dual license belongs solely in `implementation_license` or a
  `first-party-implementation` source record.

Black-box GNU `as` oracle names, versions, targets, and captured-output locations
belong strictly in `validation` (never in `sources`).

## Validation

Run:

```sh
python3 scripts/check-backend-provenance.py
python3 scripts/check-backend-provenance.py --release
python3 scripts/check-backend-source-separation.py
```

The validator requires all **83** registry families, checks all required fields
and enums, verifies evidence paths and oracle target/version records, rejects
GNU/binutils/GAS/GPL/fixture references outside `validation`, cross-checks
checked-in manifest SHA-256 digests, enforces real external URLs and versions on
`public-specification` sources (allowing only official publisher hosts plus the
explicitly audited `mmix` and `parisc` legacy primary-archive exceptions),
enforces `publish = false` on all restrictive-license/confidential-source families
(CC BY-NC/ND, SCSL, exclusive property, confidential, NDA-only), and requires
`AUDIT.md` and `THIRD_PARTY_NOTICES.md` on all `cleanroom-black-box` families
under `--release`.

# GAS fixtures

This tree contains checked-in first-party Stratum GAS test fixtures and offline
GNU `as` black-box byte captures.

- `fixtures/gas/<family>/insn/core.txt` holds first-party Stratum instruction
  smoke/core fixtures (`HEXBYTES<TAB>GAS syntax`). Every assembly input line must
  be first-party Stratum material (never copied from GNU binutils `gas/testsuite/`).
- `fixtures/gas/<family>/emit/` holds first-party `.s` inputs and offline-captured
  `.o` byte-identity oracles (see [`docs/provenance/object-fixtures.md`](../../docs/provenance/object-fixtures.md)).
- `fixtures/gas/<family>/<family>.manifest` (where present) is generated from the
  offline corpus and consumed by `fe/gas/golden`. See
  [`docs/gas-isa-rollout.md`](../../docs/gas-isa-rollout.md) for the golden oracle
  model and rollout rubric.

Regenerate or re-verify fixtures strictly offline with GNU `as` as a black-box oracle:

```sh
oracle/verify-fixtures.sh --strict [family ...]
scripts/gen-golden.sh [family ...]
```

Do not run oracle generation in CI. CI only replays committed fixture bytes; GNU `as`
source and GPL testsuite files are never read or copied as provenance for Stratum code.

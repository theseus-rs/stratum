# Clean-Room ISA Reimplementation

The 21 legacy compatibility-derived ISA backends and any additional backend
promoted through this directory, including LoongArch, use the same two-role
clean-room workflow.

The specification role may read approved public ISA manuals, approved licensed
source documents, or approved black-box oracle observations. That role writes
only neutral facts into `docs/provenance/cleanroom/<family>.toml`: instruction
names, operand fields, masks, values, aliases, encoding formulas, endianness,
feature gates, and citations.

The implementation role may read only those neutral TOML files, the public
Stratum interfaces, and reusable clean-room generator/runtime code. It must not
read GPL assembler source, current fixture-derived backend implementations, or
fixture-generated Rust tables.

Existing GAS fixtures remain validation oracles only. They must not be consumed
by production backend code or generated production tables.

Run `scripts/check-cleanroom-specs.sh` and `scripts/check-spec-sources.sh` after
editing any family file here. The normal license audit runs both checks.

Approved specs are intentionally held to a stricter shape than placeholders:
they must use structured `[[sources]]` and `[[forms]]` tables, must not contain placeholder `source = "..."`
citations, and must not cite fixture outputs, GAS tests, GNU binutils/opcodes
sources, or GPL assembler implementations. Two-team families must additionally
provide `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.

A spec may claim `generated` or `hybrid` only when its checked-in `[generation]`
command (for example, a crate-local `be/asm/<family>/generate_codec_data.py`
script) reproduces the declared artifact byte-for-byte; `scripts/check-cleanroom-generation.py`
performs that comparison during the normal audit. Otherwise it must say
`handwritten`, even if tooling helped create an earlier revision.

## Original 21 families

- `scripts/check-spec-sources.sh --coverage` compares the declared ISA scope
  with the neutral form inventory. It counts forms with syntax beyond the
  mnemonic but no operand tables and fields explicitly named `unresolved_*`.
  These counts are a lower bound on missing field descriptions, not a
  count of missing runtime instructions.
- `scripts/check-spec-sources.sh --require-full-isa` additionally rejects
  partial scopes, declared subsets, missing tables and unresolved fields. This
  stricter progress check is separate from the release provenance check.
- `python3 scripts/check-cleanroom-codecs.py` builds a temporary offline Rust
  test binary against the public backend APIs. It checks completely masked
  operand-free forms and every bit pattern of supported single-field layouts
  (currently at most 19 bits). For example,
  `python3 scripts/check-cleanroom-codecs.py mn10200 mn10300` includes all
  6,696 register and displacement patterns from the 36 single-field records.
  The tests group identical alias encodings, check the mnemonic, consumed
  length and operand shape, clear the saved encoding and require exact
  re-encoding. A failing group reports counts by first failing check for
  each input, with one example per category. No raw fallback counts as a match.
  A disagreement requires independent investigation, not copying bytes from
  the backend into the spec.

These checks cannot certify historical process isolation, verify the contents
of remote documents, or establish full architectural coverage on their own.
See [status.md](status.md) for the current evidence gaps.

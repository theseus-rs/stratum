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

Run `scripts/check-cleanroom-specs.sh` after editing any family file here. The
normal license audit also runs this check.

Approved specs are intentionally held to a stricter shape than placeholders:
they must use structured `[[sources]]` tables (and `[[forms]]` tables unless
`cleanroom_policy = "two-team-black-box"` applies to a two-team
clean-room black-box family backed by `AUDIT.md` and `THIRD_PARTY_NOTICES.md`), must not contain placeholder `source = "..."`
citations, and must not cite fixture outputs, GAS tests, GNU binutils/opcodes
sources, or GPL assembler implementations.

A spec may claim `generated` or `hybrid` only when its checked-in `[generation]`
command (for example, a crate-local `be/asm/<family>/generate_codec_data.py`
script) reproduces the declared artifact byte-for-byte; `scripts/check-cleanroom-generation.py`
performs that comparison during the normal audit. Otherwise it must say
`handwritten`, even if tooling helped create an earlier revision.

# ISA Specification Source Retrieval

This directory records specification sources for the original 21 clean-room
reimplementations, `csky`, `loongarch` and additional registered families.
The records track where a spec
was found and whether it is strong enough to use as clean-room implementation
input.

Do not commit third-party manuals or copied manual text here. Record titles,
publishers, versions, URLs, rights notes, and whether the source contains
opcode-level instruction facts. If the only located copy is a user-uploaded
mirror or snippet, keep `implementation_usable = false` until the project has
approved that source or found an official replacement.

Each `<family>.toml` record uses this shape:

```toml
family = "example"
status = "official | public-mirror | mixed | unlocated | approval-required"
implementation_usable = false
retrieved = "YYYY-MM-DD"
notes = "Short review note."

[[sources]]
title = "Manual title"
publisher = "Vendor or author"
version = "Revision/date"
url = "https://example.invalid/manual.pdf"
access = "official | mirror | archive | academic | article | snippet"
rights = "Public vendor manual; copyright retained by publisher."
opcode_level = true
use_for_implementation = false
notes = "Relevant chapters or blocker details."
```

`implementation_usable = true` requires at least one source with
`opcode_level = true` and `use_for_implementation = true`. Every source marked
for implementation needs a reviewed `sha256` for the manual PDF. A reader URL
can cite the corresponding PDF digest. If the record is not usable, **no**
individual entry can be marked usable, including non-opcode background material.

For the 23 baseline families, `scripts/check-spec-sources.sh` binds public
manual URL and PDF digest pairs to the backend inventory and neutral record.
It compares metadata offline, not the remote file contents. For two-team
families it requires the inventory to cite the matching approved neutral
manifest. Approval of a two-team specification does not grant permission to
use the manuals in this directory. See [approval-queue.md](approval-queue.md)
for optional manual cross-checks.

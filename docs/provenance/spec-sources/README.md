# ISA Specification Source Retrieval

This directory records specification sources for the 23 ISA families tracked
through the clean-room specification workflow (the 21 original clean-room
reimplementations plus `csky` and `loongarch`). The records track where a spec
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
use_for_implementation = true
notes = "Relevant chapters or blocker details."
```

`implementation_usable = true` requires at least one source with
`opcode_level = true` and `use_for_implementation = true`.

See `approval-queue.md` for the remaining families that need an official
replacement source, source-approval decision, or approved black-box plan before
their clean-room specs can advance to implementation.

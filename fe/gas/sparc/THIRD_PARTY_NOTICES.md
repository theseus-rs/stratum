# Third-Party Notices (`stratum_gas_sparc`)

`stratum_gas_sparc` is first-party Stratum software licensed under either the Apache License,
Version 2.0 or the MIT License at your option (see `LICENSE-APACHE` and `LICENSE-MIT`).

## SPARC International Architecture Manuals (Tier 1 — Bare Hardware Facts Only)

Only uncopyrightable bare hardware encoding facts (instruction bit masks, op2/op3/opf values,
register/condition fields, alignment constraints, and mode availability) were independently
recorded from the following official publisher-hosted specifications. Copyright in each manual
remains with SPARC International, Inc. and its publishers; Stratum does not redistribute manual
PDFs, prose, examples, or diagrams, and does not relicense SPARC International's copyrighted
documentation under `Apache-2.0 OR MIT`:

- **The SPARC Architecture Manual, Version 8** (`SAV080SI9308`)
  - Official URL: <https://sparc.org/wp-content/uploads/2014/01/v8.pdf.gz> (from <https://sparc.org/technical-documents/specifications/>)
  - Verified `.pdf.gz` SHA-256: `39d441b20fc87ed1d620a9e487d2bc7fe7b89d5be05f2fbcc4cd0c76ec0067c4`
  - Verified extracted PDF SHA-256: `af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38`
  - Copyright: 1991, 1992 SPARC International, Inc.
- **The SPARC Architecture Manual, Version 9** (`SAV09R1459912`)
  - Official URL: <https://sparc.org/wp-content/uploads/2014/01/SPARCV9.pdf.gz> (from <https://sparc.org/technical-documents/specifications/>)
  - Verified `.pdf.gz` SHA-256: `c3fa500500679c516099aad437518b520460568352e2dfeb326d96caf9e57461`
  - Verified extracted PDF SHA-256: `72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62`
  - Copyright: 1994 SPARC International, Inc. (see also [be/asm/sparc AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/sparc/AUDIT.md)).

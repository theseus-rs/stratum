# `stratum_asm_systemz`

SystemZ assembly target backend for Stratum.

## Declared machine-code scope

This crate completely implements its checked 153-form IBM z/Architecture scope:

- 130 assignments listed in Appendix B of IBM *z/Architecture Principles of Operation*,
  SA22-7832-13;
- 20 explicit branch/no-operation aliases and first-party syntax adapters; and
- exact raw 2-, 4-, and 6-byte forms selected by the architectural first-byte length rule.

The structured assignments cover selected RR, I, RRE, RI, RIL, RX, RS, SI, RXY, RSY, and SIY
integer, branch, immediate, and memory instructions. The checked manifest is
`spec/zarchitecture-sa22-7832-13-declared.tsv`; `spec/verify_manifest.py` reconstructs it from the
production tables, verifies exact order and count, and can independently confirm every manual row
against the pinned official IBM PDF.

Completeness is intentionally limited to that manifest. Every other valid, reserved, facility-
dependent, privileged, floating-point, decimal, vector, crypto, I/O, and implementation-specific
encoding is preserved through an architecture-sized raw `insn` form. The `s390` spelling is a
compatibility target alias; the declared structured inventory is the z/Architecture subset above,
not the complete historical ESA/390 ISA.

All decodes preserve their original bytes for OIR transport. Tests additionally discard that cache
and prove structured and raw re-encoding from semantic operands. Raw decodes are marked
non-canonical, reserved fields are rejected from structured decoding, and register name/class/index
identity is checked strictly.

## Provenance

The source is IBM *z/Architecture Principles of Operation*, Fourteenth Edition (May 2022),
SA22-7832-13, obtained from IBM's official documentation service:

<https://www.ibm.com/docs/en/module_1678991624569/pdf/SA22-7832-13.pdf>

Reviewed PDF SHA-256:
`87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a`.

Only neutral interoperability facts are independently recorded. IBM prose, figures, and source code
are not redistributed or copied. The manifest, verifier, implementation, documentation, and tests
are first-party Stratum work under Apache-2.0 OR MIT. See `AUDIT.md` and
`THIRD_PARTY_NOTICES.md`.

## Verification

```text
python3 be/asm/systemz/spec/verify_manifest.py \
  tmp/pdfs/ibm-zarchitecture-sa22-7832-13.pdf
cargo test -p stratum_asm_systemz
cargo clippy -p stratum_asm_systemz --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p stratum_asm_systemz --no-deps
scripts/check-backend-provenance.py
scripts/check-backend-source-separation.py
```

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either Apache-2.0 or MIT at your option.

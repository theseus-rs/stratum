# PA-RISC machine-code and provenance audit

Status: complete for the declared PA-RISC 1.1 default-completer subset.

## Authoritative source

- Hewlett-Packard, *PA-RISC 1.1 Architecture and Instruction Set Reference Manual*, Third
  Edition, February 1994, HP part number 09740-90039.
- Linux kernel PA-RISC legacy documentation archive (audited legacy primary-archive exception;
  see `docs/provenance/spec-sources/parisc.toml`, since Hewlett-Packard / HPE no longer hosts the
  1994 PA-RISC 1.1 PDF directly):
  <https://parisc.docs.kernel.org/en/latest/_downloads/f15883d2c095ac4e7606ac263ab8d883/Pa11_acd.pdf>
- reviewed PDF SHA-256:
  `9ebb5eb9a178202027f26d415ade387710f0800fa10aa932662227f8b0510949`
- reviewed PDF size and extent: 1,379,453 bytes and 424 pages.
- reviewed physical PDF pages: 124-126 (`ldwx`, `ldhx`, `ldbx`), 171 (`add`), 185 (`sub`),
  193-195 (`or`/`copy`/`nop`, `xor`, `and`), 234 (`ldsid`), 236 (`mtctl`), 239 (`mfctl`), and
  240 (`sync`).
- neutral manifest SHA-256:
  `ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0`

The manual states that it contains proprietary information protected by copyright. Copyright and
all rights in the manual remain with Hewlett-Packard. Stratum independently records only neutral
interoperability facts: instruction names, fixed masks and values, register-field positions,
default completer values, alias relationships, and fixed word width. No manual prose, diagrams,
or implementation is copied. The manifest, verifier, codec, documentation, and tests are
first-party work under `Apache-2.0 OR MIT`.

## Exact scope

The 14 checked rows are:

- exact `nop` and `sync` words;
- the `copy r,t` alias for `or r,r0,t` and its more-specific `nop` alias;
- default-condition `and`, `or`, `xor`, `add`, and `sub`, with all three five-bit GPR fields;
- default-completer `ldbx`, `ldhx`, and `ldwx`, with all index, base, and target GPR fields;
- `mtctl` and `mfctl`, with all general/control-register selector values; and
- default-space `ldsid`, with all base and target GPR values.

The alias rows overlap only in the manual-documented chain `nop` ⊂ `copy` ⊂ `or`. Priority makes
the most specific spelling canonical. The union has exactly 265,217 words. One raw form covers the
4,294,702,079-word complement, for 15 public forms total.

## Proof strategy

`spec/verify_manifest.py` pins the manual by byte size, page count, and SHA-256; checks text anchors
on every reviewed instruction page; requires the exact row/mask/value/form set; validates sequential
priority; symbolically proves that the only selector intersections are the documented alias chain;
enumerates every variable-field assignment; and reproduces the exact structured/raw union counts.

Rust tests require the manifest to match the production tables byte-for-byte at the field level.
They independently enumerate all 265,217 structured words, decode each word, remove cached bytes,
and require canonical operand-based re-encoding to reproduce it. Tests also cover both storage
orders supported by the generic adapter, truncated input, raw preservation, every named register
alias, control-register spelling, register class/name/index consistency, and malformed operands.

## Explicit exclusions

All PA-RISC instructions outside the 14 rows are excluded, including non-default condition and
load completers, immediate forms, branches, other loads/stores, floating-point, multimedia,
privileged/system operations, and PA-RISC 2.0 additions. Excluded words remain losslessly raw.
Execution semantics, condition evaluation, privilege policy, timing, parser syntax, pseudo-ops
outside `copy`/`nop`, symbol resolution, relocation selection, relaxation, and object-container
layout are outside scope. Private encodings absent from the public material are also excluded.

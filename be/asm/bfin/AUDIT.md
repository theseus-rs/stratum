# Blackfin machine-code and provenance audit

Status: complete for the declared Revision 2.2 core-16 system/control/cache scope.

## Authoritative source

- Analog Devices, *Blackfin Processor Programming Reference*, Revision 2.2, February 2013,
  ADSP-BF5xx and ADSP-BF60x processors.
- official publisher locator:
  <https://www.analog.com/media/en/dsp-documentation/processor-manuals/Blackfin_pgr_rev2.2.pdf>
- reviewed PDF SHA-256:
  `f07b8930875d892be5885b750580cd799ec9a64ea84764824942aafab752777f`
- reviewed pages: Appendix C, Table C-22 sheets 1-3, printed pages C-142 through C-144.
- checked neutral manifest SHA-256:
  `b8f6b5bad38794d627ac1013a952e462d09b55ad3830d9501366e2c77b9bc17f`

The manual remains subject to Analog Devices' copyright and terms. Stratum independently records
only neutral machine facts: instruction identifiers, fixed masks and values, low selector field
widths, allowed register numbers, and 16-bit little-endian storage. No manual prose, diagrams, or
vendor implementation are copied. The manifest, generator, Rust adapter, and tests are
first-party work under `Apache-2.0 OR MIT`.

## Exact scope

The checked TSV contains these 31 disjoint 16-bit assignments:

- eleven fixed forms: `nop`, five returns, `idle`, `csync`, `ssync`, `emuexcpt`, and `abort`;
- `cli` and `sti` with all eight data registers;
- indirect `jump`, `call`, `call_pc`, and `jump_pc` with all eight pointer registers;
- `raise` and `excpt` with all sixteen unsigned four-bit selectors;
- `testset` with the six published pointer-register selectors;
- both data-register/condition-code moves and condition-code negation; and
- four cache operations with base and postincrement addressing, each across all eight pointer
  registers.

These are 31 structured forms because a form is an opcode assignment with a parameterized operand
contract, not one concrete selector value. Two exact-width raw forms yield the public count of 33.

## Proof strategy

`generate_codec_data.py` parses the manifest, requires exactly 31 sequential unique assignments,
proves that each fixed mask and operand field partitions all sixteen bits, rejects values outside
the mask, and proves pairwise assignment disjointness. Its formatted stdout must exactly reproduce
`src/generated.rs`.

Tests independently compare every TSV mask/value row with the production table. Each structured
form is assembled from typed boundary-valid operands, decoded, stripped of its cached bytes, and
re-encoded exactly. Selector tests cover all pointer/data registers and all four-bit immediate
values, reject `TESTSET` selectors 6 and 7, and reject cross-class register substitution.

An exhaustive test decodes every one of the 65,536 possible halfwords, checks whether it belongs to
one of the declared valid assignments or the raw fallback, removes cached bytes, and re-encodes the
same two bytes. Truncated one-byte input returns no instruction. Explicit raw values enforce their
16- or 32-bit range.

## Explicit exclusions

Completeness applies only to the 31 assignments enumerated above. The remainder of the fourteen
Table C-22 sheets, all forty Table C-23 32-bit sheets, parallel instruction groups, DSP/vector
operations, hardware-loop constructs, debug/emulation operations outside the fixed form above,
anomaly policy, processor-model availability, execution semantics, and timing are excluded.

The canonical typed IR uses distinct mnemonic names for source spellings whose punctuation carries
semantics (`call_pc`, `jump_pc`, and `_postinc` cache forms). Blackfin source parsing and pretty
printing, directives, pseudo-operations, symbol resolution, PC-relative calculation, relocation
selection, relaxation, and object-container layout belong to other layers.

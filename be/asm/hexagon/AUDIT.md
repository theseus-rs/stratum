# Hexagon machine-code and provenance audit

Status: complete for the declared V68 standalone core/control subset.

## Authoritative source

- Qualcomm Technologies, Inc., *Hexagon V68 Programmer's Reference Manual*.
- document number 80-N2040-46 Rev. B, June 2020.
- official publisher locator:
  <https://docs.qualcomm.com/doc/80-N2040-46/80-N2040-46_REV_B_Hexagon_V68_Programmers_Reference_Manual.pdf>
- reviewed PDF SHA-256:
  `fdff411d007d8403ccfff3237f5d7267d81d50066107d8e1abe25c041289d8cc`
- checked neutral manifest SHA-256:
  `68fe71275e11f73cdeba18ff4e6f3eaa147a6ac14fc6ce6ca1a2b24b22550870`

The manual remains subject to Qualcomm's copyright and terms. Stratum independently expresses only
neutral machine facts: instruction identifiers, fixed masks and values, field positions and
widths, the standalone packet Parse selector, operand ranges, and byte order. No vendor code or
manual prose is an implementation source. All repository implementation material is first-party
work under `Apache-2.0 OR MIT`.

## Exact scope

The manifest records four disjoint assignments from the following printed pages:

- page 175: canonical standalone `nop`, word `0x7f00c000`;
- page 225: canonical standalone `jumpr Rs`, with the complete five-bit `s5` register field;
- pages 272-273: `dealloc_return`, using the manual's documented mapping to
  `r31:30=dealloc_return(r30):raw`; and
- page 389: solo `trap0(#u8)`, with its complete split eight-bit immediate field.

The public count is five: four structured assignments and one raw 32-bit fallback form. The
parameterized assignments cover exactly 290 words: 256 `trap0` selectors, 32 `jumpr` registers,
and two fixed words. The remaining 4,294,967,006 words are raw in this declared scope.

## Proof strategy

Tests independently parse the checked TSV and require exact agreement with the production opcode,
mnemonic, mask, and value table. They prove every pair of assignments is disjoint and calculate the
exact structured/raw word counts from the mask widths.

All 256 unsigned `trap0` values and all 32 `jumpr` registers are assembled, decoded, stripped of
cached bytes, and re-encoded byte-for-byte. The fixed forms, raw fallback, little- and big-endian
storage, exact four-byte truncation behavior, raw range, register range, register name/index
consistency, and preserved-encoding width are tested. Raw decodes are explicitly noncanonical so
cache-free re-encoding exercises the raw encoder.

## Explicit exclusions

Completeness applies only to the four assignments listed above with packet Parse=`0b11`. All other
V68 assignments, non-standalone Parse values, packet grouping and slot validation, loop packets,
duplex and compound instructions, extenders, predicates, HVX/vector instructions, audio/CABAC
extensions, older or newer Hexagon revisions, processor configuration, execution semantics, and
timing are outside the declared structured scope and remain raw.

Source parsing, assembler mappings other than the documented fixed `dealloc_return` mapping,
pretty printing, directives, symbols, relocation selection, relaxation, and object-container
layout belong to other layers.

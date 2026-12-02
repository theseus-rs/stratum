# Z80 codec audit

## Scope and clean-source rule

This audit covers `be/asm/z80/**`. Architecture facts were checked only against
the official public Zilog manual identified below. Implementation and test
behavior were checked only from first-party Stratum code. No compatibility
fixture, captured assembler output, GNU/binutils implementation, third-party
opcode table, emulator, or other external implementation was inspected or used.

The Zilog publication is copyrighted reference material. It contributes only
neutral interface facts: opcode fields, instruction and operand names, byte
order, prefix assignments, addressing modes, and numeric domains. No Zilog
software, prose, diagram, or generated artifact is included. The Rust codec and
tests are separate first-party work under `Apache-2.0 OR MIT`; the external and
first-party records remain separate in `METADATA.provenance`.

## Exact public source

- Zilog, Inc., *Z80 CPU User Manual*, document UM0080.
- Revision/version: `UM008011-0816`, September 2016.
- Official locator: <https://www.zilog.com/docs/z80/um0080.pdf>.
- SHA-256:
  `e3c83da5a5d8e372364c20fa53665e6fbb165ec6ac38c8c1eebc359603447b5e`.
- Relevant manual sections:
  - **Z80 CPU Instructions**, pages 32-64;
  - **Addressing Modes**, pages 34-38;
  - Table 4, **Instruction Notation Summary**, page 39;
  - **Instruction Op Codes**, pages 40-64, especially Tables 6-20;
  - **Z80 Instruction Description**, pages 69-315, including 8-bit loads
    (71-97), 16-bit loads (99-129), block transfer/search (130-142), arithmetic
    and logical forms (145-203), rotate/shift forms (205-240), bit forms
    (243-260), jump/call/return forms (262-292), and I/O forms (295-315).

The PDF is publicly downloadable from Zilog and remains Copyright 2016 Zilog,
Inc. It is not represented as MIT/Apache-2.0 material; only the neutral facts
listed above are used.

## Completeness proof

The source-derived encoding inventory is:

| Encoding space | Source-listed forms | Proof rule |
| --- | ---: | --- |
| nonprefix root | 252 | all byte values except the four `CB`/`DD`/`ED`/`FD` prefixes |
| `CB` | 248 | 7 rotate/shift operations × 8 operands, plus BIT/RES/SET × 8 bits × 8 operands |
| `ED` | 58 | 42 `x=1` load/I/O/arithmetic/control forms plus 16 block forms |
| `DD`/`FD`, excluding indexed bit | 78 | 39 source-listed IX forms and the corresponding 39 IY forms |
| `DD CB`/`FD CB` indexed bit | 62 | 7 rotate/shift plus 8 BIT, 8 RES, and 8 SET forms for each index register |
| **total documented** | **698** | sum of the independently recorded spaces |

The exhaustive source-space test records a 16-by-16 root mnemonic matrix and
independent masks for every `CB`, `ED`, `DD`, `FD`, `DD CB`, and `FD CB` opcode.
For every slot it checks documented-versus-raw classification, canonical
mnemonic, exact byte consumption with trailing input, every truncated prefix,
and raw feature assignment. It independently derives the five counts above and
requires their sum to equal `DOCUMENTED_FORMS`.

A second exhaustive test walks every candidate encoding produced by the codec,
decodes its typed operands, removes the encoding cache, and requires canonical
re-encoding. Source-unlisted prefixed slots are excluded from the documented
count and are separately required to round-trip exactly as raw bytes.

The public `INSTRUCTIONS` constant contains three representative fixed smoke
entries. It is not the completeness source.

## Source-backed corrections

The audit found and corrected three semantic defects:

1. `ED 63` and `ED 6B` were raw even though the manual's `LD (nn),dd` and
   `LD dd,(nn)` descriptions on pages 103 and 108 explicitly include HL. They
   now decode as documented `ld` forms, raising the total from 696 to 698.
2. `DD/FD E9` is the documented `JP (IX/IY)` encoding. The prior field match
   incorrectly assigned that meaning to `DD/FD D3`; the source mask now
   classifies `E9` as `jp` and `D3` as source-unlisted raw.
3. Table 4 defines `n` as unsigned `0..=255`. Ordinary immediate and port fields
   now reject negative values; signed byte acceptance remains limited to `d`,
   resolved relative displacement, and the explicitly first-party raw escape.

Public root truncation now consistently returns incomplete, matching the
prefix and indexed paths.

## Canonical aliases and prefix/raw policy

The two HL `ED` load encodings above are source-listed semantic aliases of the
shorter root encodings `22` and `2A`. Decode preserves their four bytes but sets
`InstructionEncoding::canonical` to false. With the cache retained they encode
byte-for-byte; after it is removed the encoder deliberately selects the shorter
root form. All other source-listed forms are canonical and round-trip from typed
operands.

The manual does not list `CB` SLL, IXH/IYH/IXL/IYL operations, register-result
indexed-bit forms, most `ED` slots, or irrelevant/repeated index prefixes as
instructions. The codec does not infer semantics for them. Complete
source-unlisted prefix sequences decode as exact raw `insn` bytes; incomplete
prefix sequences return `None`. Raw encoding is nonempty, case-insensitive, and
accepts only integer immediate/expression bytes in `-128..=255`.

Mnemonic and register matching is case-insensitive. `AF'` and `AF′` are the
source spelling of the alternate accumulator/flags register; compatibility
spellings `af_alt`, `afprime`, and `af_prime` are also accepted. No
source-unlisted mnemonic alias is accepted or claimed.

## Typed operands and numeric domains

Decode uses typed 8/16-bit/special registers, `MemoryOperand` for `(HL)`,
absolute, and signed `(IX/IY+d)` memory, condition-code operands, immediate or
expression values, and target-specific `port`/`port_c` operands. Sixteen-bit
fields are little-endian.

Table 4 defines `n` as unsigned `0..=255`, `nn` as unsigned `0..=65535`, `d` as
signed `-128..=127`, and `b` as `0..=7`. Endpoint and adjacent rejection tests
cover each domain. Restart operands are restricted to the eight source-listed
vectors `0, 8, ..., 56`.

The manual describes source-level relative target `e` as `-126..=129` from the
jump opcode and encodes `e-2`. The codec's resolved operand is instead the
stored displacement from the following instruction, so its exact domain is
signed `-128..=127`; decode and encode are symmetric at both endpoints.

## Target declarations and exclusions

The sole declared mode is `z80`. Features `base`, `cb`, `ed`, `ix`, and `iy`
label the audited encoding groups; `raw` labels source-unlisted byte
preservation. They are descriptive metadata rather than instruction gates.

The audit does not claim parser/directive syntax, pseudo-instructions,
relocation selection, repeated-prefix execution behavior, timing, flag or bus
effects, interrupt execution, or CPU emulation.

## Release assessment

- Exact primary source identity, version, locator, sections, and hash: **pass**.
- Independent 698-form root/prefix inventory: **pass**.
- Every source-listed slot classified and canonically decoded: **pass**.
- Source-unlisted prefix/raw and truncation policy: **pass**.
- Aliases, unsigned/signed boundaries, and typed lowering: **pass**.
- Separate Zilog-reference and first-party MIT/Apache-2.0 provenance: **pass**.

The Z80 family is complete enough for the global release manifest for the
September 2016 UM0080 revision 11-0816 baseline, within the exclusions above.

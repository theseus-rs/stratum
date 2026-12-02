# MSP430 and MSP430X CPUX clean-source audit

The backend was audited against two official Texas Instruments family user
guides:

- *MSP430F2xx, MSP430G2xx Family User's Guide*, SLAU144K, revised August 2022:
  <https://www.ti.com/lit/ug/slau144k/slau144k.pdf>
  - SHA-256: `841493836042c4dc2979ebe9a7b42f4e6f373a01edc34ee6d26445ae38a2f7b2`
  - base CPU addressing and instruction formats: PDF pages 47-64
  - base instruction inventory: Table 3-17, PDF pages 63-64
  - CPUX formats and inventories: Sections 4.5-4.6, PDF pages 146-257
  - base and extended emulated aliases: Tables 4-7 and 4-15, PDF pages
    148-149 and 158
  - complete CPUX selector map: Table 4-20, PDF page 163
- *MSP430x5xx and MSP430x6xx Family User's Guide*, SLAU208Q, revised March
  2018: <https://www.ti.com/lit/ug/slau208q/slau208q.pdf>
  - SHA-256: `e2005587ff6dc6763e2520789a4fcb3010380ab3a02a64c88d0ae22858b5d896`
  - register and nonregister extension words: PDF pages 218-219
  - extended Format I and Format II layouts: PDF pages 220-223
  - extended aliases and compact address forms: PDF pages 224-225
  - complete selector map and binary descriptions: PDF pages 229-231

The guides remain copyrighted by Texas Instruments. Stratum records neutral
machine facts only; the handwritten implementation and tests are maintained
separately under `Apache-2.0 OR MIT`.

## Declared scope

The production scope is the complete base 16-bit MSP430 CPU instruction set
plus the MSP430X CPUX instruction set: all double-operand, single-operand,
jump, extension-word, compact 20-bit address, `CALLA`, multi-register,
multi-bit shift, repeat-prefix, and documented emulated forms. SLAU208Q's
CPUXV2 chapter is used as an independent official encoding cross-check; its
documented cycle-count differences do not change this backend's machine-code
scope.

The 218 reported source forms comprise 24 base double-operand forms, 10 base
single-operand forms, 12 jump spellings, 37 base emulated forms, 36 extended
double-operand forms, 23 extended single-operand forms, 26 compact address and
multi-register/shift forms, 45 extended emulated forms, four repeat-prefix
forms, and one raw-word form.

Peripheral registers, device-specific coprocessor behavior, source parsing,
directives, pseudo-expansion policy beyond the documented aliases, relaxation,
relocation selection, and object-container layout are outside this backend.
Reserved selector combinations and reserved extension-word bits are not given
invented mnemonics; they remain available through `insn`/`.word`/`.inst`.

## Result and evidence

The audit corrected the CPUX Format-II extension layout so a single operand's
bits 19:16 use extension bits 3:0, as Figure 6-31 specifies. It also corrected
`CLRA` to its documented one-word `MOV #0,Rdst` encoding, preserves register
repeat and zero-carry selectors structurally, validates reserved extension
bits, rejects unpredictable immediate destinations, prevents memory syntax
from accidentally selecting source-only constant-generator encodings, and
handles modulo-16 `POPM` register fields exactly as the binary table defines.

Tests cover every documented mnemonic and size family, every documented
emulated alias, all addressing classes, numeric boundaries, exact former-gap
encodings, reserved selectors, and truncated input. An exhaustive sweep of all
65,536 primary words removes cached bytes from every decode and requires an
exact re-encode of the consumed bytes. A second exhaustive sweep covers all
2,048 extension-word selectors across register, nonregister Format I,
register Format II, indexed Format II, and immediate Format II representatives;
each selector must either round-trip structurally without cached bytes or
remain a lossless raw word.

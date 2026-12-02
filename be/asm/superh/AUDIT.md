# SuperH SH-4 machine-code audit

The backend's declared scope was checked against the official public manual:

- Renesas, *SH-4 Software Manual*, document REJ09B0318-0600,
  Revision 6.00, September 13, 2006:
  <https://www.renesas.com/en/document/mas/sh-4-software-manual>
- reviewed PDF SHA-256:
  `577a998dd0f926a5dd9de756bd97c3c886b595a7892a960009b3bdbee895b1e7`
- checked-in neutral assignment manifest SHA-256:
  `bb63bd48152c1ece676c4011364afd5bda01bfb9c6f53c6855c65fb0262b20cd`

The manual remains subject to Renesas's terms. Stratum transcribes only neutral
facts: mnemonic names, fixed and variable instruction bits, operand fields,
field widths, scaling, register classes, and byte order. The implementation and
its independently expressed tests are first-party work licensed under
`Apache-2.0 OR MIT`.

## Coverage

Tables 7.3 through 7.12 contain exactly 234 distinct 16-bit assignment
patterns: fixed-point transfer, arithmetic, logic, shift, branch, system/cache,
single-precision and double-precision floating point, FPU control, and graphics
acceleration. `tests/sh4-assignments.tsv` records the mnemonic and bit pattern
for every row without copying descriptions. A test converts those patterns to
mask/value pairs and proves exact equality with the 234 checked-in definitions.
The public inventory is 235 forms after adding the raw-word preservation form.

The audit added the eleven formerly missing assignments: six double-precision
memory moves and double-precision FABS, FLOAT, FNEG, FSQRT, and FTRC. Tests now
encode every assignment at both ends of every register, displacement,
immediate, and branch field. An exhaustive test decodes and uncached-reencodes
all 65,536 instruction words in both SH byte orders; reserved words remain raw.

Several FPU assignments deliberately overlap at the bit level because their
interpretation depends on runtime FPSCR.PR, FPSCR.SZ, and FPSCR.FR state. A
stateless decoder uses the single-precision/general-register interpretation as
its canonical spelling, while the structured encoder accepts every documented
DR/XD/FV form and produces the same documented word.

## Explicit exclusions

The completeness claim is the SH-4 instruction set in Revision 6.00 of the
manual. It does not claim SH-2A 32-bit instructions, SH-4A additions, DSP
extensions, or device/customer-specific instructions. Those modes are not
declared aliases; unrecognized 16-bit words are preserved as raw words.

Source parsing, directives, macro/pseudo-instruction expansion, runtime FPU
state tracking, privilege enforcement, delay-slot legality, relocation
selection, relaxation, and object-container layout are outside this individual
instruction codec.

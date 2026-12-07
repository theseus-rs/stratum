# `stratum_asm_powerpc`

First-party PowerPC / Power ISA fixed-width codec for Stratum (`ppc32` and `ppc64`).

## Declared machine-code scope

The structured scope comprises 305 pairwise-disjoint instruction forms derived directly from bare
hardware encoding facts in OpenPOWER Foundation *Power ISA Version 3.1C* (Book I Chapters 1–3,
Book II Chapter 4, and Book III Chapters 4–5):

- branches (`b`/`ba`/`bl`/`bla`, `bc`/`bca`/`bcl`/`bcla`, `bclr[l]`, `bcctr[l]`, `bctar[l]`);
- system calls and barriers (`sc`, `scv`, `rfid`, `rfscv`, `isync`, `sync`, `eieio`);
- condition-register and boolean operations (`crand`, `cror`, `crnand`, `crxor`, `crnor`, `crandc`,
  `creqv`, `crorc`, `mcrf`, `mcrxrx`, `mtocrf`, `mtcrf`, `mfocrf`, `mfcr`, `setb`, `setbc`,
  `setbcr`, `setnbc`, `setnbcr`);
- 32-bit and 64-bit loads and stores (`lbz*`, `lhz*`, `lha*`, `lwz*`, `lwa*`, `ld*`, `stb*`,
  `sth*`, `stw*`, `std*`, byte-reverse `*brx`, and load-reserve/store-conditional `l*arx` /
  `st*cx.`);
- fixed-point add/subtract and select (`addi`, `addis`, `addpcis`, `add[o][.]`, `addic[.]`,
  `subf[o][.]`, `subfic`, `addc[o][.]`, `adde[o][.]`, `subfc[o][.]`, `subfe[o][.]`,
  `addme[o][.]`, `addze[o][.]`, `subfme[o][.]`, `subfze[o][.]`, `addex`, `neg[o][.]`, `isel`);
- multiply/divide/modulo (`mulli`, `mullw[o][.]`, `mulhw[.]`, `mulhwu[.]`, `divw[o][.]`,
  `divwu[o][.]`, `divwe[o][.]`, `divweu[o][.]`, `modsw`, `moduw`, `mulld[o][.]`, `mulhd[.]`,
  `mulhdu[.]`, `divd[o][.]`, `divdu[o][.]`, `divde[o][.]`, `divdeu[o][.]`, `modsd`, `modud`);
- comparisons and traps (`cmpi`, `cmpli`, `cmp`, `cmpl`, `cmprb`, `cmpeqb`, `twi`, `tw`, `tdi`,
  `td`);
- logical, sign-extend, bit-count, and parity (`andi.`, `andis.`, `ori`, `oris`, `xori`, `xoris`,
  `and[.]`, `xor[.]`, `nand[.]`, `or[.]`, `orc[.]`, `nor[.]`, `eqv[.]`, `andc[.]`, `extsb[.]`,
  `extsh[.]`, `extsw[.]`, `cmpb`, `cntlzw[.]`, `cntlzd[.]`, `cnttzw[.]`, `cnttzd[.]`, `popcntb`,
  `popcntw`, `popcntd`, `prtyw`, `prtyd`);
- 32-bit and 64-bit rotate/shift (`rlwinm[.]`, `rlwnm[.]`, `rlwimi[.]`, `rldicl[.]`, `rldicr[.]`,
  `rldic[.]`, `rldimi[.]`, `rldcl[.]`, `rldcr[.]`, `slw[.]`, `srw[.]`, `srawi[.]`, `sraw[.]`,
  `sld[.]`, `srd[.]`, `sradi[.]`, `srad[.]`);
- BCD assist and byte-reverse (`cdtbcd`, `cbcdtd`, `addg6s`, `brh`, `brw`, `brd`); and
- MSR and fixed-SPR moves (`mtmsr`, `mtmsrd`, `mfmsr`, `mtxer`, `mfxer`, `mtlr`, `mflr`, `mtctr`,
  `mfctr`, `mtsrr0`, `mfsrr0`, `mtsrr1`, `mfsrr1`, `mttar`, `mftar`).

After update-form (`RA != 0`, `RA != RT`) and `bcctr[l]` (`BO[2] = 1`) legality checks, the table
classifies 2,391,823,724 of the 4,294,967,296 32-bit words. All remaining words are preserved
through the single raw `insn` form (`.word` and `.inst` aliases), giving `INSTRUCTION_FORMS = 306`.

## Provenance

Bare hardware encoding facts (opcodes, bit masks, field widths, and invalid-form rules) are
derived solely from the official OpenPOWER Foundation *Power ISA Version 3.1C* PDF (May 26, 2024;
SHA-256 `56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb`).

See `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTIONS`, `INSTRUCTION_FORMS`, and `MANIFEST_SHA256`, implementing
`stratum_asm::TargetBackend`.

## License

Stratum's implementation is licensed under either Apache-2.0 or MIT at your option.

# Third-Party Notices

Stratum itself is dual-licensed universally across the entire repository under the
[Apache License, Version 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT) at your
option (`Apache-2.0 OR MIT`, with zero license exceptions).

This file aggregates attribution, copyright notices, and license texts for official
architecture specifications and direct third-party Rust dependencies referenced or
bundled by Stratum components.

---

## 1. Direct and Transitive Rust Dependencies (`Cargo.lock`)

All direct and transitive Rust dependencies in the workspace are permissively dual-licensed
under `Apache-2.0 OR MIT`. Upstream copyright notices and license terms for every external
crate in `Cargo.lock` are preserved below for binary distributions (such as `stratum-c`):

- `allocator-api2` `0.2.21` — `MIT OR Apache-2.0`
  (Copyright (c) Zakarum and `allocator-api2` contributors; upstream `LICENSE-MIT` omits an explicit copyright line)
- `hashbrown` `0.17.2` — `MIT OR Apache-2.0`
  (`Copyright (c) 2016 Amanieu d'Antras`)
- `rustc-hash` `2.1.3` — `Apache-2.0 OR MIT`
  (Copyright (c) The Rust Project Developers; upstream `LICENSE-MIT` omits an explicit copyright line)

Under the MIT option, the following permission notice applies to each crate above (and the
Apache License, Version 2.0 text is distributed alongside in `LICENSE-APACHE`):

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 1b. Statically Linked Toolchain & C Runtime Libraries (Binary Distributions)

Prebuilt release binaries distributed by Stratum (such as `stratum-c` archives published via
`dist-workspace.toml` and `.github/workflows/release-post-announce.yml`) statically link
compiler-supplied runtime libraries for their target platform. Their upstream copyright notices
and license terms are preserved below:

### Rust Standard Library (`core`, `alloc`, `std`, and bundled standard-library crates)

- **Rust Standard Library** — `Apache-2.0 OR MIT`
  - Copyright (c) The Rust Project Developers (see <https://thanks.rust-lang.org>; Apache License,
    Version 2.0 text in `LICENSE-APACHE`, MIT permission notice in §1 above).
  - Includes in-tree library components carrying additional copyright notices per Rust's
    `COPYRIGHT-library.html`:
    - `library/backtrace`: Copyright (c) 2014 Alex Crichton (`Apache-2.0 OR MIT`).
    - `library/std/src/sync/mpmc`: Copyright (c) 2019 The Crossbeam Project Developers
      (`Apache-2.0 OR MIT`).
    - LLVM runtime / `compiler_builtins` portions: Copyright (c) 2003-2019 University of Illinois
      at Urbana-Champaign (`Apache-2.0 WITH LLVM-exception`,
      <https://spdx.org/licenses/LLVM-exception.html>; the LLVM Object-form embedding exception
      waives Apache-2.0 §§4(a), 4(b), and 4(d) for compiled object output; full Apache-2.0 text is
      provided in `LICENSE-APACHE`).
- **Unicode Character Database tables (`library/core/src/unicode`)** — `Unicode-3.0`:

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Data Files or Software, and to permit persons to
whom the Data Files or Software are furnished to do so, provided that
either (a) this copyright and permission notice appear with all copies of
the Data Files or Software, or (b) this copyright and permission notice
appear in associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

### `musl` C Standard Library (`*-unknown-linux-musl` release binaries)

Release archives targeting `*-unknown-linux-musl` statically link `musl` libc under the MIT
License:

```text
Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### MinGW-w64 Runtime (`*-pc-windows-gnu` release binaries)

Release archives targeting `*-pc-windows-gnu` statically link MinGW-w64 runtime startup and CRT
components under the Zope Public License (ZPL) Version 2.1 (alongside public-domain / permissive
components):

```text
Copyright (c) 2009 - 2013 by the mingw-w64 project

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions in source code must retain the accompanying copyright
   notice, this list of conditions, and the following disclaimer.
2. Redistributions in binary form must reproduce the accompanying copyright
   notice, this list of conditions, and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. Names of the copyright holders must not be used to endorse or promote
   products derived from this software without prior written permission from
   the copyright holders.
4. The right to distribute this software or to use it for any purpose does
   not give you the right to use Servicemarks (sm) or Trademarks (tm) of
   the copyright holders. Use of them is covered by separate agreement with
   the copyright holders.
5. If any files are modified, you must cause the modified files to carry
   prominent notices stating that you changed the files and the date of any
   change.

Disclaimer

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS ``AS IS'' AND ANY
EXPRESSED OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### GCC Runtime & Platform System Libraries (`*-linux-gnu`, `*-windows-gnu`, `*-windows-msvc`)

- **GCC Runtime Libraries (`libgcc` / `crt*`)**: Compiled release binaries built with GCC-based
  toolchains combine GCC runtime startup/unwinder objects as Target Code under the GCC Runtime
  Library Exception, Version 3.1 (`GCC-exception-3.1`,
  <https://www.gnu.org/licenses/gcc-exception-3.1.html>), which permits conveying compiled Target
  Code generated by an Eligible Compilation Process under Stratum's `Apache-2.0 OR MIT` terms.
- **Windows MSVC / Universal CRT (`*-pc-windows-msvc`)**: Windows MSVC release binaries link
  against Microsoft Universal CRT / Windows APIs under Microsoft's Distributable Code terms
  (and `aarch64-pc-windows-msvc` cross-builds using `cargo-xwin` require accepting Microsoft's
  Windows SDK / Visual Studio license terms at build time).

---

## 2. World Wide Web Consortium (W3C) WebAssembly Specifications (`be/asm/wasm`, `fe/gas/wasm`, `be/object/wasm`)

Neutral WebAssembly binary opcode, prefix, and immediate-layout facts were verified against and
implemented solely from the official World Wide Web Consortium (W3C) and W3C WebAssembly
Community Group specifications:

- W3C *WebAssembly Core Specification* (Candidate Recommendation Draft, 3 December 2026;
  <https://www.w3.org/TR/2026/CRD-wasm-core-2-20261203/>, latest at
  <https://www.w3.org/TR/wasm-core-2/>; HTML SHA-256
  `913d5fc170e3bb9c5ecb71dffcc5cda16618acdaeca7d483a72aabdcf69aeed2`).
- W3C *WebAssembly Core Specification, Version 2.0* (Candidate Recommendation Snapshot,
  17 December 2024; <https://www.w3.org/TR/2024/CR-wasm-core-2-20241217/>; HTML SHA-256
  `ee9773c8e60be487720dbcddf23f4a8e5600d09cca58b166f03ee6c974591ef7`).
- W3C WebAssembly Community Group *WebAssembly 2.0 + Threads* (Draft 2023-10-10 / Editor's Draft
  30 September 2023; <https://webassembly.github.io/threads/core/bikeshed/>; HTML SHA-256
  `e889fed1c6e82575071722c1436f58d747f9f523497a0fa3eb58acf3e76da8b1`).
- W3C WebAssembly Community Group *WebAssembly 2.0 + Tail Calls* (Editor's Draft, 1 March 2023;
  <https://webassembly.github.io/tail-call/core/bikeshed/>; HTML SHA-256
  `794f235646a0c7247cc299f64c385a5cba05945acdf1bbb5244caaf8514519be`).
- W3C WebAssembly Community Group *WebAssembly 2.0 + Typed Function References* (Editor's Draft,
  9 December 2024; <https://webassembly.github.io/function-references/core/bikeshed/>; HTML SHA-256
  `53add6823de864acb8f73b934b56f448fdb229d3662b7c12a0e82aaf53fb505e`).
- W3C WebAssembly Community Group *WebAssembly 2.0 + Multi-Memory* (Editor's Draft,
  4 September 2024; <https://webassembly.github.io/multi-memory/core/bikeshed/>; HTML SHA-256
  `f516016136069b4d7d9f6b105ac04df4a93d380fcb5a537752f2383d78dc2083`; `fe/gas/wasm` adapter).
- W3C WebAssembly Community Group *Exception Handling* (Draft 2025-03-20;
  <https://webassembly.github.io/exception-handling/core/appendix/index-instructions.html>; HTML
  SHA-256 `f443d265f133319cc3363fe3a6808671427049d643e6698dcd32fddfdb7755fb`; and legacy
  exception-handling proposal specification
  <https://raw.githubusercontent.com/WebAssembly/exception-handling/main/proposals/exception-handling/legacy/Exceptions.md>,
  SHA-256 `9c23e466f576e40b97b6e5b99570fdd6ffa415706647f7381da28234ebb246e0`; `fe/gas/wasm`
  adapter).

Copyright (c) World Wide Web Consortium (W3C) and the WebAssembly Community Group, made available
under the W3C Software and Document Notice and License
(<https://www.w3.org/copyright/software-license-2023/>). The W3C specifications are copyrighted
standards provided "AS IS" without warranty of any kind, express or implied, and World Wide Web
Consortium (W3C) does not endorse Stratum. Stratum does not redistribute or modify W3C
specification text, prose, or diagrams; only uncopyrightable neutral binary-encoding facts are
encoded in Rust, and Stratum's Rust code is independently licensed under `Apache-2.0 OR MIT`.

---

## 3. Repository CI Templates (`.github/workflows/release.yml`, `.github/workflows/web.yml`)

The repository's GitHub Actions release workflow (`.github/workflows/release.yml`) is
derived from `axodotdev` (`cargo-dist`) under `MIT OR Apache-2.0` (see `LICENSE-APACHE` and
the MIT permission notice below). Per Apache-2.0 §4(b), Stratum contributors modified the
generated workflow to add the pre-plan `provenance` job (`cargo deny check` and
`RELEASE_ISA_PROVENANCE=1 scripts/audit-licenses.sh`), gate `plan` on `provenance`, and
scope release SBOM generation to `fe/c/driver/Cargo.toml`.

The repository's GitHub Actions web-documentation workflow (`.github/workflows/web.yml`)
is derived from `axodotdev` (`oranda`) under `MIT OR Apache-2.0` (see `LICENSE-APACHE` and the
MIT permission notice below). Per Apache-2.0 §4(b), Stratum contributors modified the starter
workflow to run `cargo deny check` and `RELEASE_ISA_PROVENANCE=1 bash scripts/audit-licenses.sh`
before building and to copy `LICENSE-APACHE`, `LICENSE-MIT`, and `THIRD_PARTY_NOTICES.md`
into `public/`.

```text
Copyright (c) 2022-2024 axodotdev (cargo-dist)
Copyright (c) 2023-2024 axodotdev (oranda)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 4. Public Architecture Specifications (`be/asm/*`, `fe/gas/*`, `emu/*`)

The upstream vendor and standards manuals listed below (together with W3C WebAssembly in §2,
making **28** Tier 1 `public-specification` / mixed ISA families) are copyrighted specifications
owned by their respective publishers. Stratum records only uncopyrightable bare hardware
instruction-encoding facts (opcodes, bit masks, bit positions, field widths, and operand
ranges) independently transcribed from pinned official specifications; Stratum does not
redistribute upstream manual PDFs, prose, footnotes, diagrams, or code, and does not
relicense third-party documentation. Stratum's original Rust code is independently licensed
under `Apache-2.0 OR MIT` alongside crate-local `THIRD_PARTY_NOTICES.md` files:

- **`aarch64` (`be/asm/aarch64`, `fe/gas/aarch64`)**: *Arm Architecture Reference Manual for A-profile architecture* (`ARM DDI 0487`, Issue `M.d`, published `2026-09-29`; <https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=>, linked from <https://developer.arm.com/documentation/ddi0487/latest/>; `DDI0487M_d_a-profile_architecture_reference_manual.pdf`; verified PDF SHA-256 `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`; Copyright 2013-2026 Arm Limited or its affiliates. All rights reserved; bare hardware encoding facts only; implementation rights recorded separately.)
- **`arm` (`be/asm/arm`, `fe/gas/arm`)**: *Arm Architecture Reference Manual for A-profile architecture* (`ARM DDI 0487`, Issue `M.d`, published `2026-09-29`; <https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=>, canonical <https://support.arm.com/documentation/ddi0487/md/>; `DDI0487M_d_a-profile_architecture_reference_manual.pdf`; verified PDF SHA-256 `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`; Copyright 2013-2026 Arm Limited or its affiliates. All rights reserved; Non-Confidential; bare hardware encoding facts only; implementation rights recorded separately.)
- **`avr` (`be/asm/avr`, `fe/gas/avr`, `emu/avr`)**: *Microchip AVR Instruction Set Manual, DS40002198C* (November 2024; reviewed copy SHA-256 10356c30d3625b56a47cfd8a1192135f4e008d790a54042006bf84f86351c98e; Copyright 2024 Microchip Technology Inc. and its subsidiaries; public specification terms; neutral facts only)
- **`bfin` (`be/asm/bfin`, `fe/gas/bfin`)**: *Analog Devices Blackfin Processor Programming Reference* (Revision 2.2, February 2013, Part Number `82-000556-01`; <https://www.analog.com/media/en/dsp-documentation/processor-manuals/Blackfin_pgr_rev2.2.pdf>; verified PDF SHA-256 `f07b8930875d892be5885b750580cd799ec9a64ea84764824942aafab752777f`; Copyright Analog Devices, Inc.; bare hardware encoding facts only; implementation rights recorded separately.)
- **`bpf` (`be/asm/bpf`, `fe/gas/bpf`, `emu/bpf`)**: *IETF RFC 9669, BPF Instruction Set Architecture (ISA), and the IANA BPF Instructions registry* (RFC 9669, October 2024, text SHA-256 54f2d19798d73937befd63ebf7fa65f1a2f1d4a5be29404fb641ca73bb8a1469; Copyright (c) 2024 IETF Trust and the persons identified as the document authors. All rights reserved. Subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents <https://trustee.ietf.org/license-info>; IANA registry updated 2024-11-22, XML SHA-256 7c1ade2ac0d174bc9ff01efc5ca95c0de4d14a991407ca92971565ea7d9e3449; neutral instruction-encoding facts transcribed; implementation rights recorded separately.)
- **`cris` (`be/asm/cris`, `fe/gas/cris`)**: *Axis Communications AB AXIS ETRAX 100LX Programmer's Manual* (May 19, 2005; CRIS v10 ISA; <https://www.axis.com/dam/public/25/67/ab/etrax-100lx-programmer%E2%80%99s-manual-en-US-33419.pdf>; verified PDF SHA-256 `22a7e86933e348597c0064fb1bd01e0297fec321a3bd2316f0a07eeff8cc5bec`; `fe/gas/cris`); *Axis Communications AB ETRAX FS Designer's Reference* (August 21, 2007; CRIS v32 ISA; <https://www.axis.com/dam/public/41/22/b1/etrax-fs-designers-reference-en-US-34120.pdf>; verified PDF SHA-256 `6bb9cb0d1c67c66f83129b2e33fc199f83074de435e3cc98c75ff5af91e3e88e`; manifest SHA-256 `dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c`; Copyright Axis Communications AB; bare hardware encoding facts only.)
- **`h8300` (`be/asm/h8300`, `fe/gas/h8300`)**: *Hitachi H8/300 Programming Manual* (`ADE-602-025`, 1st Edition, December 1989; <https://www.renesas.com/ja/document/gde/h8300-programming-manual>; verified PDF SHA-256 `0ff800a836e07d4f329a08ff3592bb1cbf932870988cd47aed698631053d02d8`); *Renesas H8/300H Series Software Manual* (`REJ09B0213-0300`, Rev. 3.00, December 13, 2004; <https://www.renesas.com/en/document/mas/h8300h-series-software-manual>; verified PDF SHA-256 `b9d0809895dcafb17ba1b45796ab52bee62f88cd59df99a3777cce3728983dd0`); *Renesas H8S/2600 Series, H8S/2000 Series Software Manual* (`REJ09B0139-0400`, Rev. 4.00, February 24, 2006; <https://www.renesas.com/en/document/mas/h8s2600-series-h8s2000-series-software-manual>; verified PDF SHA-256 `5a1fcf1a83c7bf2534846d9a0533cdb1b64c7b942b59411a60cf2a05fd587ebe`); *Renesas H8SX Family Software Manual* (`REJ09B0102-0400`, Rev. 4.00, September 18, 2008; <https://www.renesas.com/en/document/mas/h8sx-family-software-manual>; verified PDF SHA-256 `95c7468b55e4a5be28a29566c6cc384cfe118f51deb5f2cef99e53e37cb22055`; Copyright Hitachi, Ltd. / Renesas Electronics Corporation; bare hardware encoding facts only; implementation rights recorded separately.)
- **`hexagon` (`be/asm/hexagon`)**: *Qualcomm Hexagon V68 Programmer's Reference Manual* (Document 80-N2040-46 Rev. B, June 2020; reviewed PDF SHA-256 fdff411d007d8403ccfff3237f5d7267d81d50066107d8e1abe25c041289d8cc; Qualcomm public specification terms; independently expressed neutral instruction facts only; implementation rights recorded separately.)
- **`ia64` (`be/asm/ia64`, `fe/gas/ia64`)**: *Intel Itanium Architecture Software Developer's Manual, Volume 3: Instruction Set Reference* (Revision 2.3, May 2010, Document Number `323207`; <https://www.intel.com/content/dam/www/public/us/en/documents/manuals/itanium-architecture-vol-3-manual.pdf>; Intel FR mirror <https://www.intel.fr/content/dam/www/public/us/en/documents/manuals/itanium-architecture-vol-3-manual.pdf>; verified PDF SHA-256 `67cdd91b3d3781fc432fc1c2c1b31053d1f611ddc5064209431fc32029ffe6f2`; Copyright 1999-2010 Intel Corporation; bare hardware encoding facts only; implementation rights recorded separately). Frontend-specific standalone single-instruction implicit bundle template selection (`0x01 MII;;`, `0x05 MLX;;`, `0x0d MFI;;`, `0x11 MIB;;` with `nop` slot padding) and ABI register aliases in `fe/gas/ia64` are supplemented under Tier 2 `cleanroom-black-box` in `docs/provenance/cleanroom/ia64.toml` and verified against `ia64-linux-gnu-as` (2.47).
- **`lm32` (`be/asm/lm32`, `fe/gas/lm32`, `emu/lm32`)**: *Lattice Semiconductor LatticeMico32 Processor Reference Manual* (December 2012 edition; reviewed audit copy SHA-256 ff76cd756d7efa47659f8fbc2b8abb45d2364c52c997e7bd91b2a56287522edb; current official download SHA-256 da6b033ad4e74dc67275bd22e597cf8559b3e032987ad39fa764927f161ac7cd; Lattice Semiconductor copyright; public access to the official specification; neutral instruction-encoding facts transcribed; implementation rights recorded separately.)
- **`m32c` (`be/asm/m32c`, `fe/gas/m32c`)**: *M32C/80 Series Software Manual* (Rev. 1.00, May 31, 2006, REJ09B0319-0100; reviewed PDF SHA-256 f8c939dfba6ca6d6653e3bf713d6975fd570232840186b9f088fbe1b6f796427; Official vendor-hosted manual; copyright retained by Renesas. Record metadata and derived facts only.)
- **`m32r` (`be/asm/m32r`, `fe/gas/m32r`)**: *M32R Family Software Manual* (Rev. 1.20, January 22, 2004, MEJ19B0001-0102Z / REJ09B0047-0120; reviewed PDF SHA-256 25fd27af1527c5ccfd38d204d30b9a811480c1ef1db91d980f56e7f4b102a5f1; Official vendor-hosted software manual; copyright retained by Renesas. This record contains derived neutral ISA facts only.)
- **`m68hc11` (`be/asm/m68hc11`, `fe/gas/m68hc11`)**: *M68HC11 Reference Manual* (Rev. 6.1, May 21, 2007; <https://www.nxp.com/docs/en/reference-manual/M68HC11RM.pdf>; verified PDF SHA-256 `37fa698066de1928c1eca5af7397516103eafe9ed0566530c8db021bffbb1218`); *S12XCPUV2 Reference Manual* (`S12XCPUV2`, v02.05, February 2006; <https://nxp.my.site.com/sfc/servlet.shepherd/document/download/06957000004mVt6AAE?operationContext=S1>; verified ZIP SHA-256 `f59cbf35b1dbadda31d04a1fa54e387e13ae57aedaac6b5acf53f7779201e287`; verified extracted PDF SHA-256 `440be8feaa473b5f6691b7490304e140347587f5dc23bca629d832b49f77a8a4`; Appendix A Table A-1 documents both `HCS12` (`S12CPUV2`) and `HCS12X` (`S12XCPUV2`) encodings for `fe/gas/m68hc11`; Copyright NXP Semiconductors / Freescale Semiconductor / Motorola; bare hardware encoding facts only; implementation rights recorded separately.)
- **`m68k` (`be/asm/m68k`, `fe/gas/m68k`)**: *Motorola M68000 Family Programmer's Reference Manual* (`M68000PM/AD`, 1992; <https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf>; verified PDF SHA-256 `06e4864b78da0e815054cead9326b7ec9914661f240fd39a455f2061ff47c4e8`); *MC68020 / MC68EC020 Microprocessors User's Manual* (`MC68020UM/AD`, First Edition, 1992; <https://www.nxp.com/assets/documents/data/en/data-sheets/MC68020UM.pdf>; verified PDF SHA-256 `fbe70a64cd3c15141d2d351b992bc58247875975325714cd53c0dc6f2ebfdea8`); *M68040 User's Manual* (`M68040UM/AD`, Revised 1992/1993; <https://www.nxp.com/docs/en/reference-manual/MC68040UM.pdf>; verified PDF SHA-256 `aed5a038586dd2f610068efa01919fc552dc65bfd1a9274a333bad29dbd48894`); *MC68881/MC68882 Floating-Point Coprocessor User's Manual* (`MC68881UM/AD`, Second Edition; <https://www.nxp.com/docs/en/reference-manual/MC68881UM.pdf>; verified PDF SHA-256 `bb8cbc5262212a431ecb56fd4e5ba6334ecdc5f5ff996bedd729180c91700f2c`; Copyright Motorola, Inc. / Freescale Semiconductor / NXP Semiconductors; bare hardware encoding facts only; Stratum implementation rights recorded separately.)
- **`microblaze` (`be/asm/microblaze`, `fe/gas/microblaze`)**: *MicroBlaze Processor Reference Guide (UG984)* (2026.1 English, release date 2026-06-23, `ug984-vivado-microblaze-ref-en-us-2026.1.pdf`; reviewed PDF SHA-256 e666061d3047d1cf973ff0bf0f7359e8d6dd289b7d3d251308e3849e904e9e61; Public AMD technical documentation; copyright retained by AMD/Xilinx. Record metadata and derived facts only.)
- **`mmix` (`be/asm/mmix`, `fe/gas/mmix`)**: *Donald E. Knuth, MMIXware 1.0 and official MMIX opcode documentation* (Frozen MMIXware 1.0 source dated 2013-10-17; archive SHA-256 aa64c4b9dc3cf51f07b330791f8ce542b0ae8a1132e098fa95a19b31350050b4; opcode page SHA-256 1efcf02f295230c543080330c85c949023640db7fd30e2353ab290a2f009dd8e; MMIXware programs expressly placed in the public domain by the author; separate opcode documentation used for neutral facts only; Stratum implementation rights recorded separately.)
- **`moxie` (`be/asm/moxie`, `fe/gas/moxie`, `emu/moxie`)**: *Anthony Green, Moxie Architecture Reference* (Page updated 2014-12-29; HTTP Last-Modified 2019-12-15; reviewed copy SHA-256 2cb64f51e171967c63f2e22406d9d9c5cca833c6e2bdd28c68a2400d1e0f792a; Author copyright; public access to the architecture reference; neutral instruction-encoding facts transcribed; implementation rights recorded separately.)
- **`msp430` (`be/asm/msp430`, `fe/gas/msp430`, `emu/msp430`)**: *Texas Instruments MSP430F2xx, MSP430G2xx Family User's Guide* (SLAU144K, revised August 2022; SHA-256 841493836042c4dc2979ebe9a7b42f4e6f373a01edc34ee6d26445ae38a2f7b2; Texas Instruments copyright; public access to the official specification; neutral instruction-encoding facts transcribed; Stratum implementation rights recorded separately.); *Texas Instruments MSP430x5xx and MSP430x6xx Family User's Guide* (SLAU208Q, revised March 2018; SHA-256 e2005587ff6dc6763e2520789a4fcb3010380ab3a02a64c88d0ae22858b5d896; Texas Instruments copyright; public access to the official specification; neutral instruction-encoding facts cross-checked against the CPUXV2 family guide; Stratum implementation rights recorded separately.)
- **`parisc` (`be/asm/parisc`, `fe/gas/hppa`)**: *Hewlett-Packard PA-RISC 1.1 Architecture and Instruction Set Reference Manual, Third Edition* (February 1994, HP part 09740-90039; audited Linux PA-RISC legacy archive <https://parisc.docs.kernel.org/en/latest/_downloads/f15883d2c095ac4e7606ac263ab8d883/Pa11_acd.pdf>; reviewed PDF SHA-256 9ebb5eb9a178202027f26d415ade387710f0800fa10aa932662227f8b0510949; manifest SHA-256 ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0; Copyright Hewlett-Packard Company. All rights reserved; bare hardware encoding facts only; manual PDF and prose are not redistributed.)
- **`powerpc` (`be/asm/powerpc`, `fe/gas/ppc`)**: *OpenPOWER Foundation Power ISA Version 3.1C* (Version 3.1C, May 26, 2024; <https://files.openpower.foundation/s/9izgC5Rogi5Ywmm/download/OPF_PowerISA_v3.1C.pdf>; landing page <https://openpowerfoundation.org/specifications/isa/>; verified PDF SHA-256 `56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb`; Copyright OpenPOWER Foundation (2021) / IBM Corporation (1994, 2021); OpenPOWER Power ISA EULA in PDF front matter; bare hardware encoding facts only; implementation rights recorded separately.)
- **`riscv` (`be/asm/riscv`, `fe/gas/riscv`)**: *The RISC-V Instruction Set Manual* (Unprivileged, Privileged, Profiles, and Debug/Trace; release tag `riscv-isa-release-4c5188d-2026-12-04`, 2026-12-04; <https://github.com/riscv/riscv-isa-manual/releases/download/riscv-isa-release-4c5188d-2026-12-04/riscv-spec.pdf>; verified PDF SHA-256 `ad2d0f0ad9c8864f4a1d7277883fad5782336b540aa6bd6047a50a13b32ce801`; Copyright RISC-V International, CC-BY-4.0 <https://creativecommons.org/licenses/by/4.0/>, provided "AS-IS" without warranties of any kind per CC-BY-4.0 Section 5; no manual prose or diagrams are copied or redistributed, and RISC-V International does not endorse Stratum; bare hardware encoding facts only.)
- **`sparc` (`be/asm/sparc`, `fe/gas/sparc`)**: *SPARC International, The SPARC Architecture Manual, Version 8* (Revision `SAV080SI9308`; <https://sparc.org/wp-content/uploads/2014/01/v8.pdf.gz> from <https://sparc.org/technical-documents/specifications/>; verified `.pdf.gz` SHA-256 `39d441b20fc87ed1d620a9e487d2bc7fe7b89d5be05f2fbcc4cd0c76ec0067c4`; verified extracted PDF SHA-256 `af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38`; Copyright 1991, 1992 SPARC International, Inc.); *SPARC International, The SPARC Architecture Manual, Version 9* (Revision `SAV09R1459912`; <https://sparc.org/wp-content/uploads/2014/01/SPARCV9.pdf.gz> from <https://sparc.org/technical-documents/specifications/>; verified `.pdf.gz` SHA-256 `c3fa500500679c516099aad437518b520460568352e2dfeb326d96caf9e57461`; verified extracted PDF SHA-256 `72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62`; Copyright 1994 SPARC International, Inc.; bare hardware encoding facts only.)
- **`superh` (`be/asm/superh`, `fe/gas/sh`)**: *Renesas SH-4 Software Manual, REJ09B0318-0600* (Revision 6.00, September 13, 2006; reviewed PDF SHA-256 577a998dd0f926a5dd9de756bd97c3c886b595a7892a960009b3bdbee895b1e7; Copyright Renesas Electronics Corporation (formerly Hitachi, Ltd.); public vendor documentation terms; neutral instruction-encoding facts transcribed; implementation rights recorded separately.)
- **`systemz` (`be/asm/systemz`, `fe/gas/s390`)**: *IBM z/Architecture Principles of Operation* (Fourteenth Edition, May 2022, Publication `SA22-7832-13`; <https://publibfp.dhe.ibm.com/epubs/pdf/a227832d.pdf>; alternate IBM Docs URL <https://www.ibm.com/docs/en/module_1678991624569/pdf/SA22-7832-13.pdf>; verified PDF SHA-256 `87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a`; Copyright IBM Corporation; bare hardware encoding facts only.)
- **`wdc65816` (`be/asm/wdc65816`, `emu/wdc65816`)**: *Western Design Center W65C816S Datasheet* (March 13, 2024; reviewed PDF SHA-256 b9177e1b045d2c8a801d1b23619abb4e5b29b88868fa491df7296dbc0b13447e; Copyright 1981-2024 The Western Design Center, Inc.; official publicly downloadable datasheet; neutral ISA facts only; implementation rights recorded separately.)
- **`x86` (`be/asm/x86`, `fe/gas/x86`)**: *Intel® 64 and IA-32 Architectures Software Developer's Manual Combined Volumes: 1, 2A, 2B, 2C, 2D, 3A, 3B, 3C, 3D, and 4* (Order Number `325462-093US`, September 2026; <https://cdrdv2-public.intel.com/929349/325462-093-sdm-vol-1-2abcd-3abcd-4.pdf>; verified PDF SHA-256 `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`; Copyright Intel Corporation) and *AMD64 Architecture Programmer's Manual Volume 3: General-Purpose and System Instructions* (Publication No. `24594`, Revision `3.39`, October 2026; <https://docs.amd.com/api/khub/documents/BqEoC2FadIAgbrUdEzDJIg/content>, viewer <https://docs.amd.com/v/u/en-US/24594_3.39_APM_Vol3>; verified PDF SHA-256 `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`; Copyright 2013-2026 Advanced Micro Devices, Inc.; bare hardware encoding facts only; implementation rights recorded separately.)
- **`z80` (`be/asm/z80`, `fe/gas/z80`, `emu/z80`)**: *Zilog Z80 CPU User Manual UM0080* (UM008011-0816, September 2016; reviewed PDF SHA-256 e3c83da5a5d8e372364c20fa53665e6fbb165ec6ac38c8c1eebc359603447b5e; Copyright 2016 Zilog, Inc.; official publicly downloadable manual; neutral ISA facts only; implementation rights recorded separately.)

---

## 5. Two-Team Clean-Room Black-Box Backends (`be/asm/*`, `fe/gas/*`, `emu/*`)

The remaining **55** ISA families (`alpha`, `arc`, `cr16`, `crx`, `csky`, `d10v`, `d30v`, `dlx`, `epiphany`, `fr30`, `frv`, `ft32`, `i8085`, `ip2k`, `iq2000`, `kvx`, `loongarch`, `m6800`, `m6805`, `m6809`, `mcore`, `mcs48`, `mcs51`, `mep`, `metag`, `mips`, `mn10200`, `mn10300`, `mos6502`, `mt`, `nds32`, `nios2`, `ns32k`, `or1k`, `pdp11`, `pj`, `pru`, `rl78`, `rx`, `s12z`, `score`, `spu`, `tic30`, `tic4x`, `tic54x`, `tic6x`, `tilegx`, `tilepro`, `v850`, `vax`, `visium`, `xgate`, `xstormy16`, `xtensa`, `z8k`)
are maintained under Stratum's Tier 2 two-team clean-room black-box policy (`cleanroom-black-box`).
In particular, `mips` (`docs/provenance/cleanroom/mips.toml`, verified against `mips-linux-gnu-as` 2.47.20260726 and `llvm-mc` 20.1.6) is maintained under Tier 2 `cleanroom-black-box`.
Their `be/asm/<family>`, companion `fe/gas/<family>`, and companion `emu/<family>` (`emu/dlx`,
`emu/i8085`, `emu/m6800`, `emu/m6805`, `emu/m6809`, `emu/mcs48`, `emu/mcs51`, `emu/mos6502`,
`emu/pdp11`) crates are publishable under `Apache-2.0 OR MIT` alongside their audit records and
notices. None redistribute third-party assembler/emulator source code, vendor manuals, or GPL
testsuite material; all vendor architecture names and trademarks remain the property of their
respective owners. Per-crate specification records, audit records, and notices live at
`docs/provenance/cleanroom/<family>.toml`, `be/asm/<family>/AUDIT.md`,
`be/asm/<family>/THIRD_PARTY_NOTICES.md`, `fe/gas/<family>/THIRD_PARTY_NOTICES.md`, and
`emu/<family>/THIRD_PARTY_NOTICES.md`.

---

## 6. Trademarks

All third-party product names, instruction set architecture names, logos, and trademarks
referenced in Stratum (including GNU, Arm, Intel, AMD, RISC-V, IBM, MIPS, PowerPC, SPARC,
W3C WebAssembly, and all other hardware vendor architecture names) remain the property of
their respective owners. References are solely for descriptive and interoperability purposes
and do not imply endorsement by or affiliation with any trademark holder.

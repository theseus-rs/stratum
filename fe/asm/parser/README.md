# `stratum_asm_parser`

Canonical Stratum assembly parser and printer.

This crate intentionally parses and prints Stratum's own canonical assembly syntax, turning
source text into `AsmModule`s for semantic validation and object lowering, and printing
`AsmModule`s back to lossless canonical source: sections, labels, alignment, byte/integer data,
zero fill, and structured instruction operands.

Canonical output declares the complete symbol table before section contents, using hex-encoded
UTF-8 names so empty names and duplicate spellings remain unambiguous:

```asm
.symtab id=0 name=5f7374617274 section=0 offset=0x0 size=5 binding=global kind=function flags=exported
.symtab id=1 name=657874 section=none offset=0x0 size=0 binding=global kind=function flags=undefined|imported
.section name=2e74657874 kind=text align=16 flags=r-x address=relocatable
.item id=0
.label symbol=0
.item id=1
.insn opcode=42 encoding=canonical:e800000000
call imm(0)
.fixup section=0 item=1 offset=0x1 width=4 target=5f5f7374726174756d5f73796d626f6c5f363537383734 symbol=1 kind=plt addend=-4
```

Bindings are `local`, `global`, or `weak`; kinds are `none`, `function`, `object`, or `section`;
and flags are `none` or a `|`-separated combination of `undefined`, `imported`, and `exported`.
Section and instruction metadata preserve container properties, opcode form identity, required
features, and exact cached bytes. Every item has a serialized `.item id=...`, so `.fixup`
ownership remains stable even when items from different sections had interleaved arena IDs.
Fixups encode the complete target expression and optionally record an exact numeric symbol
identity.

Canonical item forms include `.dataitem` (which retains all values as one item), `.directive`
with ordered expression arguments, `.fileline`, and `.opaque`. Names and nested expressions use
hex-encoded UTF-8 where necessary, including empty names.

Non-default concrete targets are asserted before module contents with a canonical header such as
`.target arch=aarch64 endian=little ptr=64`. Parsing rejects the source when that identity
differs from the target selected by the caller. A nonzero format-specific ELF header value is
serialized as `.elf_flags 0x...`; omitting the directive means zero, so disassembly and
reassembly preserve processor ABI flags without adding noise to default modules.

The operand grammar is regular and target-deferred:

- `reg(name[,class=class][,index=n])` or `%name`
- `imm(expr)` and `expr(expr)`
- `mem(base=reg,index=reg,scale=n,disp=expr)`
- `lane(n)`, `pred(name)`, `mask(name)`, `cc(name)`
- `target(kind,operand,...)` for generated per-ISA operand kinds
- `opaque(name)` for preserved operands that need later target-specific interpretation

## What it provides

- **`parse`**: parses canonical Stratum assembly text for a given `AsmTarget` into an
  `AsmModule`.
- **`print`**: formats an `AsmModule` back into canonical Stratum assembly text.
- **`Error` / `Result`**: error types covering syntax errors and underlying `stratum_asm`
  model errors.

## Example

```rust
use stratum_asm::AsmTarget;
use stratum_asm_parser::{parse, print};
use stratum_oir::TargetSpec;

let source = ".text\n_start:\nnop\n";
let module = parse(source, AsmTarget::from_spec(TargetSpec::x86_64())).unwrap();
let canonical = print(&module).unwrap();

assert!(canonical.contains(".section name=2e74657874"));
assert!(canonical.contains("nop"));
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

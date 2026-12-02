# `stratum_gas_symbols`

GNU Assembler (GAS) compatible symbol model and symbol table for the Stratum assembly
frontend.

This crate is the bookkeeping stage of the **GAS-compatible frontend layer**: it lives between
the GAS lexer/parser and the backend lowering that builds `AsmModule`s. It records every symbol
a GAS translation unit declares or defines and tracks the directive-faithful state transitions
GAS applies as it scans source, following the GAS manual's
[Symbols](https://sourceware.org/binutils/docs/as/Symbols.html) chapter.

## What it provides

- **`SymbolId`**: a small `Copy` handle into a `SymbolTable`.
- **`GasSymbol`**: the per-symbol record carrying its name, its `SymbolValue` state, its
  linkage `SymbolBinding`, its entity `SymbolKind`, its refining `SymbolFlags`, an optional
  size, an optional section association, and whether it has been explicitly declared external.
  These reuse the `stratum_oir` enums that `stratum_asm::AsmSymbol` is built from, so a GAS
  symbol projects cleanly onto the neutral assembly model.
- **`SymbolValue`**: the value/definition state of a symbol — `Undefined` (a forward reference
  or `.extern`), `Label { section, offset }` (a normal label), `Absolute` (set via
  `.set`/`.equ`/`=`), `Equate { value, lazy }` (`.equiv`/`.eqv`, protected from redefinition),
  `Common { size, align }` (`.comm`/`.lcomm`), and deferred/section-relative assignment states.
- **`SymbolTable`**: an interning table with O(1) lookup-by-name that models the GAS directives
  that create, define, and refine symbols (`define_label`, `set`, `equ`, `equiv`, `eqv`,
  `global`, `weak`, `local`, `extern_`, `comm`, `lcomm`, `set_size`, `set_type`,
  `set_visibility`). Referencing an unknown name auto-creates an `Undefined` placeholder that a
  later definition fills in, faithfully modelling GAS forward references.

## Example

```rust
use stratum_gas_symbols::{SymbolTable, SymbolValue};
use stratum_oir::{SymbolBinding, SymbolKind};

let mut symbols = SymbolTable::new();
let id = symbols.global("_start");
symbols.define_label("_start", ".text", 0)?;
symbols.set_type("_start", SymbolKind::Function)?;
symbols.set("MAGIC", 0x2a)?;

let entry = symbols.get(id).expect("symbol exists");
assert_eq!(entry.binding(), SymbolBinding::Global);
assert_eq!(entry.kind(), SymbolKind::Function);
assert_eq!(entry.section(), Some(".text"));
assert!(matches!(entry.value(), SymbolValue::Label { offset: 0, .. }));
# Ok::<(), stratum_gas_symbols::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_codeview`

A compact `CodeView` (`C13`) line/symbol codec that maps PE machine-address ranges to and from
source spans and function records — the debug seam for the PE/COFF codec and the Windows
counterpart of `stratum_dwarf`.

## What it provides

- **`DebugTable`, `LineEntry`, and `FuncEntry`**: self-contained provenance records pairing
  machine-address ranges with `stratum_diagnostics::Span`-equivalent file/position offsets and
  function extents.
- **`encode` and `decode`**: round-trip a `DebugTable` through a four-byte-aligned `CodeView`
  `C13` debug blob (`CV_SIGNATURE_C13` followed by length-prefixed subsections).
- **`from_object` and `apply_to_object`**: bridge between `DebugTable` and the format-neutral
  `stratum_oir::DebugInfo` attached to an `ObjectModule`.

### Scope and limitations

The emitted `C13` subsection set is `DEBUG_S_STRINGTABLE`, `DEBUG_S_FILECHKSMS`, `DEBUG_S_LINES`,
and `DEBUG_S_SYMBOLS`. `DEBUG_S_LINES` carries address-to-source rows, while `DEBUG_S_SYMBOLS`
carries function provenance as `S_GPROC32` / `S_FRAMEPROC` / `S_END` records with `T_NOTYPE`.

Variable locations, a full PDB type stream, rich type records, and lexical scopes are
intentionally out of scope until the MIR/LIR/codegen stages exist to populate them.

## Example

```rust
use stratum_codeview::{DebugTable, FuncEntry, LineEntry, decode, encode};

let table = DebugTable {
    lines: vec![LineEntry {
        address: 0x1400_1000,
        length: 6,
        file: 0,
        start: 0,
        end: 18,
    }],
    funcs: vec![FuncEntry {
        address: 0x1400_1000,
        length: 0x10,
        name: "mainCRTStartup".to_string(),
    }],
};

let bytes = encode(&table)?;
let decoded = decode(&bytes)?;
assert_eq!(decoded, table);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

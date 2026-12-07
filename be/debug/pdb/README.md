# `stratum_pdb`

An MSF 7 / PDB read/write codec for Stratum debug metadata.

## What it provides

- **`PdbFile` and model records** (`PdbInfo`, `NamedStream`, `PdbModule`, `PdbTypeRecord`,
  `PdbFieldRecord`, `PdbTypeKind`, `PdbSymbolRecord`, `PdbSymbolKind`, `PdbLineRecord`,
  `PdbSourceRecord`, `PdbScopeRecord`, `PdbVariableRecord`, `PdbRawStream`): an in-memory
  representation of a modern MSF 7 PDB file.
- **`read` and `write`**: parse modern MSF 7 PDB files (accepting standard MSF block sizes and
  reconstructing discontiguous streams through the stream directory) and emit deterministic MSF 7
  files using 4096-byte blocks.
- **`from_object` and `apply_to_object`**: adapt modeled source, line, function, type, symbol,
  scope, and PE/PDB identity records between `PdbFile` and `stratum_oir::DebugInfo` on an
  `ObjectModule`.

### Scope and limitations

The codec reads and writes modern PDB files as an MSF container with fixed PDB, TPI, DBI, and IPI
streams plus named streams such as `/names`, `/globals`, `/publics`, and `/stratum/dbi`. The
fixed DBI stream uses a native-shaped DBI header with global and public stream references, while
Stratum-specific module metadata lives in `/stratum/dbi` so stream 3 is not a private marker
payload. Unknown streams are preserved in `PdbFile::raw_streams`.

FASTLINK/minimal and obsolete pre-MSF7 PDB variants are detected and rejected as unsupported
rather than silently misparsed.

## Example

```rust
use stratum_oir::{BinaryFormat, ObjectModule, TargetSpec};
use stratum_pdb::{apply_to_object, from_object, read, write};

let module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
let pdb = from_object(&module)?;
let bytes = write(&pdb)?;
let parsed = read(&bytes)?;

assert_eq!(write(&parsed)?, bytes);

let mut rebuilt = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
apply_to_object(&mut rebuilt, &parsed)?;
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

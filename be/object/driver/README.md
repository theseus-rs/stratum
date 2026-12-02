# `stratum_object_driver`

Format sniffing and read/write orchestration across the Stratum binary codecs.

This crate provides a single format-neutral entry point over `stratum_elf`, `stratum_macho`,
`stratum_pe`, and `stratum_wasm` so callers can read and write `stratum_oir::ObjectModule` values
without dispatching on `BinaryFormat` by hand.

## What it provides

- **`sniff`**: identifies a binary container's `BinaryFormat` from its leading magic bytes:
  - ELF (`\x7FELF`)
  - 64-bit little-endian Mach-O (`\xCF\xFA\xED\xFE`) and 32-bit little-endian Mach-O
    (`\xCE\xFA\xED\xFE`)
  - PE/COFF (`MZ`)
  - WebAssembly (`\0asm`)
- **`read`**: sniffs the format from raw bytes and dispatches to the matching codec, returning an
  `ObjectModule` (or `Error::BadMagic` if the prefix is unrecognized).
- **`write`**: selects the codec from `ObjectModule::format` and serializes the module to bytes.

## Example

```rust
use stratum_object_driver::{read, sniff, write};
use stratum_oir::BinaryFormat;
use stratum_wasm::samples;

let module = samples::hello_world_wasm32_wasi()?;
let bytes = write(&module)?;

assert_eq!(sniff(&bytes), Some(BinaryFormat::Wasm));
let reparsed = read(&bytes)?;
assert_eq!(reparsed.format(), BinaryFormat::Wasm);
assert_eq!(write(&reparsed)?, bytes);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

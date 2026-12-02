# `stratum_elf`

ELF (Executable and Linkable Format) read/write codec for the Stratum object pipeline.

`Elf` implements `stratum_oir::OirBridge`: `read` parses ELF bytes into a format-neutral
`ObjectModule`, and `write` serializes an `ObjectModule` back into a deterministic ELF image.

## What it provides

- **`Elf`**: zero-sized marker implementing `stratum_oir::OirBridge`, plus free functions `read`,
  `write`, and streaming `write_to` over an `ElfSink`.
- **`ElfFile`**: lossless native ELF32/ELF64 parser (little- and big-endian) exposing headers,
  program headers, sections, symbols, relocations, dynamic entries, and notes while preserving
  the original byte stream.
- **`samples`**: canonical ELF sample builders for `x86_64`, `aarch64`, and other mapped target
  families.

## Canonical subset and scope

This crate implements Stratum's strict, canonical ELF subset; it is not a general-purpose
reader for arbitrary compiler or linker output. The neutral bridge accepts a file only when all
runtime-relevant metadata has an exact OIR projection and the canonical writer can reproduce its
semantics. The lossless subset includes ELF32 and ELF64, little- and big-endian encodings,
Stratum target-identity mappings, `PT_LOAD`/`PT_TLS`, note and GNU-property overlays,
`PT_DYNAMIC`/`PT_GNU_RELRO`, `SHT_PROGBITS`/`SHT_NOBITS`/`SHT_NOTE`, linked
`SHT_HASH`/`SHT_GNU_HASH`/`SHT_DYNSYM`/`SHT_STRTAB`/`SHT_DYNAMIC` tables, merge/string entry
metadata, ordinary `SHT_GROUP`/COMDAT membership, `SHT_SYMTAB`/`SHT_STRTAB`, and
`SHT_REL`/`SHT_RELA` in relocatable objects. Interpreter/PHDR/stack/EH-frame program headers,
dynamic version tables, runtime relocations in linked images, target-specific ABI sections and
flags, unsupported note metadata, and other metadata without an OIR representation are
deliberately rejected by `read`. They remain available through the lossless native `ElfFile`
parser and its original byte stream.

The `Shared` object kind can preserve the modeled dynamic tables and overlays, but does not claim
full dynamic-loader interoperability; `Core` likewise does not claim arbitrary platform core-note
support. An `e_machine` mapping identifies the OIR target but does not advertise every platform ABI
variant for that architecture. Toolchain-specific ARM, MIPS, RISC-V, and similar objects commonly
require nonzero `e_flags` or auxiliary sections and are outside the neutral bridge until those facts
are modeled explicitly.

The writer emits a canonical layout — an ELF header, loadable program headers, section
contents, section headers, a symbol/string table, and relocation sections when present — that
is byte-idempotent under `write → read → write` for images Stratum produces.

## Example

```rust
use stratum_elf::{Elf, samples};
use stratum_oir::OirBridge;

let module = samples::hello_world_x86_64_linux().unwrap();
let bytes = Elf.write(&module).unwrap();
let reparsed = Elf.read(&bytes).unwrap();
assert_eq!(bytes, Elf.write(&reparsed).unwrap());
```

## Features and compatibility

This crate is `#![no_std]` (with `alloc`) and has no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE)
or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

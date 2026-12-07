# `stratum_utils`

Shared `no_std` utilities, fast hash collections, and lossless binary-format macros for the
Stratum compiler.

This crate provides hash-map and hash-set aliases backed by `hashbrown` and
`rustc_hash::FxBuildHasher`, intended for compiler-internal tables where keys are trusted and
fast hashing is preferred over `HashDoS` resistance. It also provides declarative macros for
modeling binary-format enums and bitflags without discarding unrecognized raw values.

## What it provides

- **`HashMap<K, V>`**: `hashbrown::HashMap` using `rustc_hash::FxBuildHasher`.
- **`HashSet<V>`**: `hashbrown::HashSet` using `rustc_hash::FxBuildHasher`.
- **`Hasher`**: re-exported `rustc_hash::FxHasher`.
- **`lossless_enum!`**: defines a `no_std`, `Copy` integer-backed enum that preserves
  unrecognized raw values in a catch-all variant.
- **`lossless_flags!`**: defines a `no_std`, `Copy` integer-backed bitflags newtype with bit
  queries and bitwise operators while retaining unknown bits.

## Example

```rust
use stratum_utils::{HashMap, lossless_enum, lossless_flags};

lossless_enum! {
    /// Example section tag.
    pub enum Tag: u8 {
        /// Executable code.
        Code = 1,
        /// Initialized data.
        Data = 2,
        ;
        /// Preserves unknown tag values losslessly.
        Other(u8),
    }
    default 1;
}

lossless_flags! {
    /// Example memory permission flags.
    pub struct Perm: u8 {
        /// Readable.
        const READ = 1 << 0;
        /// Writable.
        const WRITE = 1 << 1;
    }
}

let mut sections = HashMap::default();
sections.insert(".text", (Tag::from_raw(1), Perm::READ));
assert_eq!(sections.get(".text"), Some(&(Tag::Code, Perm::READ)));
assert_eq!(Tag::from_raw(99).raw(), 99);
assert_eq!(Perm::from_raw(0x81).raw(), 0x81);
```

## Features

`stratum_utils` is `#![no_std]` (with heap-backed `HashMap`/`HashSet` via `hashbrown`). It
defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_arena`

Data-oriented storage primitives shared across the Stratum compiler.

Stratum favors [data-oriented design](https://en.wikipedia.org/wiki/Data-oriented_design):
instead of pointer-heavy trees of heap-allocated nodes (`Box<Node>`), every intermediate
representation stores its nodes in a flat arena and refers to them with small, strongly-typed
integer identifiers. This keeps traversals cache-friendly, makes deallocation trivial (drop one
`Vec`), and lets subtrees move across threads without lifetime gymnastics.

## What it provides

- **`Id<T>`**: a 32-bit, strongly-typed handle into an `Arena<T>`. Distinct element types `T`
  cannot be confused at compile time, and `Id<T>` is `Copy`, `Send`, and `Sync`.
- **`Arena<T>`**: a flat `Vec`-backed store that allocates sequential `Id<T>` handles with
  `O(1)` amortized allocation, checked lookup, indexing, and allocation-order iteration.
- **`Symbol` / `Interner`**: string interning so repeated identifiers are stored once and
  compared in `O(1)` via copyable 32-bit `Symbol` handles.
- **`Error` / `Result`**: error reporting for `u32::MAX` capacity limits and unknown symbols.

## Example

```rust
use stratum_arena::{Arena, Id, Interner};

let mut arena = Arena::new();
let a: Id<i32> = arena.alloc(10).unwrap();
let b: Id<i32> = arena.alloc(20).unwrap();
assert_eq!(arena[a] + arena[b], 30);

let mut interner = Interner::new();
let x = interner.intern("hello").unwrap();
let y = interner.intern("hello").unwrap();
assert_eq!(x, y);
assert_eq!(interner.resolve(x).unwrap(), "hello");
```

## Features

`stratum_arena` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

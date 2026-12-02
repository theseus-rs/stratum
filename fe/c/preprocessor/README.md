# `stratum_c_preprocessor`

The C preprocessor for Stratum (translation phase 4).

This crate executes the C preprocessor over the preprocessing-token stream produced by
[`stratum_c_lexer`](https://github.com/theseus-rs/stratum/blob/main/fe/c/lexer/README.md). It is
decoupled from the filesystem through the `IncludeResolver` trait, so it can be exercised
entirely in memory, and it knows nothing about the C grammar: its output is an expanded
preprocessing-token stream that `stratum_c_parser` finalizes.

## Coverage

- **Macros**: object- and function-like, including `#` (stringize), `##` (paste), rescanning,
  and blue painting via per-token hide sets; variadic macros (`...` / `__VA_ARGS__`); `#undef`.
- **Conditionals**: the full `#if`/`#ifdef`/`#ifndef`/`#elif`/`#else`/`#endif` family with a
  constant-expression evaluator (arithmetic, bitwise, shifts, comparisons, logical operators,
  the ternary operator, `defined`, and character constants).
- **Inclusion**: `#include` with quoted, angled, and computed (macro-expanded) header names,
  recorded in the `SourceMap` for provenance.
- **Other directives**: `#error` (diagnostic), and `#line` / `#pragma` (accepted and ignored).

## What it provides

- **`preprocess`**: the entry point, returning a `preprocessor::PreprocessResult` carrying the
  expanded `tokens` and any `diagnostics`.
- **`IncludeResolver`**: trait decoupling `#include` lookup from the host filesystem, with
  `MapIncludeResolver` (in-memory) and `FsIncludeResolver` (filesystem, under `std`)
  implementations plus `include::ResolvedInclude`.
- **`eval` / `macros` / `util` / `error`**: public submodules for `#if` constant-expression
  evaluation, `#define` parsing, token spelling/stringize helpers, and error types.

## Example

```rust
use stratum_arena::Interner;
use stratum_c_preprocessor::{MapIncludeResolver, preprocess};
use stratum_diagnostics::SourceMap;

let src = "#define N 2\nint a[N];\n";
let mut map = SourceMap::new();
let file = map.add_root("main.c", src).unwrap();
let mut interner = Interner::new();
let mut resolver = MapIncludeResolver::new();

let result = preprocess(file, src, &mut interner, &mut map, &mut resolver);
assert!(!result.has_errors());
assert!(!result.tokens.is_empty());
```

## Features

This crate is `#![no_std]` with `alloc` by default.

- **`std`** *(disabled by default)*: enables `FsIncludeResolver` for resolving `#include`
  directives against host filesystem directories.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

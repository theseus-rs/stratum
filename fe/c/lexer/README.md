# `stratum_c_lexer`

The dialect-aware C lexer for Stratum (early translation phases).

This crate turns raw source text into a stream of **preprocessing tokens** (`PpToken`),
performing only the earliest translation phases: line splicing (`\`-newline), comment removal,
and preprocessing tokenization. It deliberately stops short of distinguishing keywords from
identifiers, parsing numeric values, or concatenating adjacent string literals; those steps
belong *after* preprocessing and are handled during token finalization in `stratum_c_parser`.

The lexer is entirely **context-free**: it knows nothing about `#include`, macros, or the C
grammar. The "typedef lexer hack" is resolved later, in the parser. Keyword classification is
dialect-gated for C89/C90, C99, C11, C17/C18, and C23 via `Dialect`.

## What it provides

- **`lex` / `LexResult`**: the entry point turning source text and a `FileId` into a stream of
  preprocessing tokens and diagnostics.
- **`PpToken` / `PpTokenKind`**: identifiers, preprocessing numbers, character and string literal
  spellings, punctuators, newline markers, and stray characters, each with a `Span` and
  whitespace context.
- **`Token` / `TokenKind` / `Keyword` / `Punctuator`**: the finalized token vocabulary shared by
  downstream parser and driver crates.
- **`Dialect`**: ISO C standard levels (`C89`, `C99`, `C11`, `C17`, `C23`) for dialect-gated
  keyword classification.
- **`Error` / `Result`**: error handling for interner and source-map operations.

## Example

```rust
use stratum_arena::Interner;
use stratum_c_lexer::{PpTokenKind, lex};
use stratum_diagnostics::SourceMap;

let src = "int x = 1;";
let mut map = SourceMap::new();
let file = map.add_root("main.c", src).unwrap();
let mut interner = Interner::new();

let lexed = lex(src, file, &mut interner).unwrap();
assert!(!lexed.has_errors());
assert!(matches!(lexed.tokens[0].kind, PpTokenKind::Identifier(_)));
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

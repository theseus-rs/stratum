# `stratum_c_parser`

Token finalization plus a recursive-descent, dialect-gated C parser for Stratum.

This crate performs the last two steps before a C AST exists:

1. **Token finalization**: converts preprocessing tokens (`PpToken`) into final tokens
   (`Token`) — distinguishing keywords from identifiers according to the selected `Dialect`,
   decoding numeric and character constants, and concatenating adjacent string literals.
2. **Parsing**: a recursive-descent parser over the finalized token stream that produces a
   `CAst` translation unit, resolving `typedef` names through a scoped symbol table (the
   "lexer hack" handled here, not in `stratum_c_lexer`).

Type and symbol *resolution* beyond the typedef table is deliberately left to later stages:
the parser emits unresolved names.

The parser supports dialect gates for C89/C90, C99, C11, C17/C18, and C23. C23 support is
syntactic at this stage; later semantic passes decide how much of each construct is fully
modeled.

## What it provides

- **`finalize` / `finalize_with_dialect`**: preprocessing tokens to finalized tokens, returning
  a `FinalizeResult`.
- **`parse` / `parse_with_dialect`**: finalized tokens to a `CAst`, returning a
  `Result<ParseResult>` with diagnostics.
- **`Error` / `Result`**: error handling for AST allocation failures.

## Example

```rust
use stratum_arena::Interner;
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_diagnostics::SourceMap;

let src = "int main(void) { return 0; }";
let mut map = SourceMap::new();
let file = map.add_root("main.c", src).unwrap();
let mut interner = Interner::new();

let lexed = lex(src, file, &mut interner).unwrap();
let finalized = finalize(&lexed.tokens, &mut interner);
let parsed = parse(&finalized.tokens, interner).unwrap();

assert!(!parsed.has_errors());
assert!(parsed.ast.root().is_some());
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

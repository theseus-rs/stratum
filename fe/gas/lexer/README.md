# `stratum_gas_lexer`

GNU Assembler (GAS) compatible lexer for the Stratum assembly frontend.

This crate is the first stage of the **GAS-compatible frontend layer** that lives alongside
Stratum's canonical assembly surface. It turns GAS source text into a flat token stream with
byte-accurate `Span`s, faithfully following GAS lexical conventions as configured per target by
GNU `as`.

## What it provides

- **`Token` / `TokenKind`**: a small, `Copy` token vocabulary covering symbols, numeric and
  floating literals, string and character constants, local-label references (`1f`/`1b`), every
  GAS operator and punctuator, statement separators, end-of-line, and end-of-file.
- **`Syntax`**: the per-target lexical policy (comment characters, line-comment characters,
  statement separators, whether `$` or `@` are symbol characters, and C-style comment support).
  `Syntax::gnu_default()` models the common ELF default (`#` comments, `;` separators,
  `/* */` block comments).
- **`Lexer`**: a streaming, allocation-free scanner that yields `Token`s or a spanned `Error`.
- **`lex` / `lex_with_token_limit`**: fallible whole-source collection with a default 16 MiB
  token-metadata budget (`DEFAULT_TOKEN_LIMIT`), or a caller-selected lower cardinality bound.
  Source length itself is not restricted, so long comments and spellings do not consume token
  slots; capacity and allocation failures return `ErrorKind::ResourceLimit`.
- **`logical_segments`**: a quote- and comment-aware iterator that splits GAS source into
  logical statements without building a full token vector.
- **Value decoders**: `decode_integer`, `decode_char`, `decode_string`, and
  `decode_local_label_number` turn token lexemes into numeric values or decoded bytes, handling
  GAS radix prefixes (`0x`, `0b`, leading-zero octal) and C-style escape sequences.

## Example

```rust
use stratum_diagnostics::FileId;
use stratum_gas_lexer::{Syntax, TokenKind, decode_integer, lex};

let source = ".byte 0x2a # answer\n";
let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default())?;

assert_eq!(tokens[0].kind, TokenKind::Symbol);
assert_eq!(tokens[0].lexeme(source), ".byte");
assert_eq!(tokens[1].kind, TokenKind::Integer);
assert_eq!(decode_integer(tokens[1].lexeme(source)), Ok(42));
assert_eq!(tokens[2].kind, TokenKind::Newline);
assert_eq!(tokens[3].kind, TokenKind::Eof);
# Ok::<(), stratum_gas_lexer::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

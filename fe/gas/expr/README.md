# `stratum_gas_expr`

GNU Assembler (GAS) compatible expression parser and constant evaluator for the Stratum
assembly frontend.

This crate is the expression layer of the **GAS-compatible frontend**. It consumes the flat
token stream produced by `stratum_gas_lexer` and turns it into a structured expression tree,
faithfully reproducing GAS operator vocabulary, precedence, and associativity as documented in
the GAS manual's "Infix Operators" section.

## What it provides

- **`Expr`**: a GAS-faithful expression AST. Because GAS supports more operators than the
  canonical `stratum_asm::Expr` (comparison and logical operators, the bitwise *or-not*
  operator, the current-location `.`, and per-target relocation operators such as `@plt`), this
  crate defines its own AST rather than reusing the IR type.
- **`parse` / `parse_one` / `Parser`**: a precedence-climbing (Pratt) parser over a token
  slice. It parses a single expression and stops at the first token that cannot continue one (a
  comma, newline, end of input, or an unmatched `)`). `parse_one` additionally reports how many
  tokens were consumed so a statement parser can resume.
- **`eval` / `eval_with_warnings`**: constant folders that return `Some(value)` for
  fully-resolved constants and `None` for unresolved values. `eval_with_warnings` reports GNU's
  recoverable exceptional operations (`EvalWarning`) while retaining GNU's output values:
  division by zero keeps the numerator, remainder by zero and invalid shifts produce zero, and
  a bignum used as a binary operand is replaced with zero. Location-aware variants
  (`eval_with_location`, `try_eval_with_location`) also fold expressions referencing `.`.
- **`lower` / `lower_with_location`**: lowers the representable subset of the AST to
  `stratum_asm::Expr`, returning `None` for constructs the IR cannot represent.

## Operator precedence

From tightest to loosest binding (all binary operators are left-associative), matching the GAS
manual's "Infix Operators":

1. unary `-` `~` (prefix; `!` and `+` are also accepted)
2. `*` `/` `%` `<<` `>>`
3. `|` `&` `^` `!` (`!` here is GAS *bitwise or-not*)
4. `+` `-` `==` `<>` `!=` `<` `>` `>=` `<=` (additive **and** comparison share one level)
5. `&&`
6. `||` (slightly looser than `&&`)

A true comparison yields `-1` and a false one `0` (signed), exactly as GAS does; the logical
`&&`/`||` operators instead yield `1`/`0`. Both logical operands are still visited for
warnings, even when the left operand already determines the result.

## Example

```rust
use stratum_diagnostics::FileId;
use stratum_gas_expr::{eval, parse};
use stratum_gas_lexer::{Syntax, lex};

let file = FileId::from_raw(0);
let source = "(BASE + 4) << 1";
let tokens = lex(source, file, Syntax::gnu_default())
    .expect("valid tokens");
let expr = parse(&tokens, source, file)?;

let value = eval(&expr, &|name| (name == "BASE").then_some(16));
assert_eq!(value, Some(40));
# Ok::<(), stratum_gas_expr::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`), performs no source
indexing, and never panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

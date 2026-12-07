# `stratum_gas_conditionals`

GNU Assembler (GAS) compatible conditional-assembly preprocessor for the Stratum assembly
frontend.

This crate is a standalone pass in the **GAS-compatible frontend layer**. It walks assembly
source line by line, tracks `.if`/`.else`/`.endif` nesting, and emits only the lines that fall
inside active branches, producing filtered source that a later stage can process. It independently
implements GAS-compatible conditional-assembly directive parsing and evaluation semantics.

## What it provides

- **`resolve` / `resolve_with_syntax`**: filters a source string against an `Environment`
  (using `Syntax::gnu_default()` or a target-specific `Syntax`) and returns the active lines
  verbatim, consuming all conditional directive lines.
- **`Resolver`**: stateful segment-by-segment conditional filter used by the composed
  `stratum_gas` pipeline to interleave conditionals with macros, includes, and symbol updates.
- **`Environment`**: the assembly state the conditionals consult — a set of *defined* symbol
  names (for `.ifdef`/`.ifndef`) and a name-to-value map (for the numeric `.if` family). Build
  one with `Environment::new()` plus the chainable `with_defined`/`with_value` constructors, or
  mutate one with `define`/`set_value`. A symbol that has a value is also considered defined.
- **`Warning` / `Error` / `ErrorKind`**: recoverable expression warnings and spanned
  diagnostics for every malformed conditional construct.

## Supported directives

- Numeric block openers, each testing an absolute expression against zero: `.if` (non-zero),
  `.ifne` (`!= 0`), `.ifeq` (`== 0`), `.ifgt` (`> 0`), `.ifge` (`>= 0`), `.iflt` (`< 0`),
  `.ifle` (`<= 0`).
- Definition tests: `.ifdef`, `.ifndef`, and `.ifnotdef`.
- Blank-argument tests: `.ifb` (operand blank) and `.ifnb` (operand non-blank).
- String comparisons: `.ifc`/`.ifnc` (optionally single-quoted, GAS whitespace rules) and
  `.ifeqs`/`.ifnes` (double-quoted C strings).
- Branch control: `.else`, `.elseif EXPR`, and `.endif` (with the `.endc` spelling).

Conditionals nest to any depth. Inside an inactive branch the pass still tracks nested
`.if`/`.endif` so nesting stays balanced, without evaluating inactive expressions.

## Example

```rust
use stratum_gas_conditionals::{Environment, resolve};

let source = "\
.if LEVEL > 1\n\
.byte 2\n\
.else\n\
.byte 1\n\
.endif\n";

let env = Environment::new().with_value("LEVEL", 2);
let active = resolve(source, &env)?;
assert_eq!(active, ".byte 2\n");
# Ok::<(), stratum_gas_conditionals::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

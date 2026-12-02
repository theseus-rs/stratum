# `stratum_gas_directives`

GNU Assembler (GAS) compatible statement parser and directive engine for the Stratum assembly
frontend.

This crate is the **statement-level** stage of the GAS-compatible frontend layer. It sits
above `stratum_gas_lexer` (its token source), `stratum_gas_expr` (expression parsing, constant
folding, and lowering), and `stratum_gas_symbols` (the GAS symbol-table state machine), and it
produces a neutral `stratum_asm::AsmModule`. The resulting pipeline is:

```text
GAS source --(lexer)--> tokens --(this crate)--> AsmModule --> OIR --> Object
```

## What it provides

- **`assemble`**: the primary entry point. It tokenizes source with `syntax_for_target`,
  groups tokens into logical statements, and walks each statement to build an `AsmModule`,
  retain validated CFI/line directives in a `DebugModel`, and collect `Diagnostic`s.
- **`assemble_with` / `assemble_with_defines` / `assemble_with_defines_and_incbin`**:
  variants that attach an `InstructionEncoder`, predefine `--defsym`-style absolute symbols,
  and supply a `BinaryIncludeLoader` for `.incbin`.
- **`AssembleResult`**: the built `module`, retained `cfi` (`DebugModel`), and collected
  `diagnostics`, with `has_errors()`.
- **`InstructionEncoder` / `EncodedInstruction` / `InstructionContext` / `InstructionFixup`**:
  the target-adapter hook that fills in machine-code bytes and instruction-local fixups while
  preserving raw operands losslessly as `Operand::Opaque`.
- **`syntax_for_target`**: selects the per-target `Syntax` lexical policy from an `AsmTarget`.
- **`Error` / `ErrorKind`**: the directive-engine failure vocabulary rendered into spanned
  diagnostics.

## Statements and directives

Each statement is recognized, in order, as:

1. **Labels** — a leading symbol (or a numeric local label such as `1:`) immediately followed
   by `:` defines a label at the current location in the current section. Multiple labels may
   stack on one statement.
2. **Directives** — a leading symbol whose spelling starts with `.`, covering sections
   (`.text`, `.data`, `.bss`, `.section`, `.pushsection`, `.popsection`, `.previous`,
   `.subsection`), data (`.byte`, `.short`, `.word`, `.long`, `.quad`, `.octa`, `.ascii`,
   `.asciz`, `.string`, `.base64`, `.fill`, `.skip`, `.space`, `.zero`, `.sleb128`,
   `.uleb128`), alignment/origin (`.align`, `.balign*`, `.p2align*`, `.org`), symbols
   (`.globl`, `.global`, `.local`, `.weak`, `.set`, `.equ`, `.equiv`, `.eqv`, `.comm`,
   `.lcomm`, `.size`, `.type`, `.hidden`, `.protected`, `.internal`, `.extern`, `.addrsig`,
   `.addrsig_sym`), and miscellaneous directives (`.ident`, `.error`, `.warning`, `.abort`).
3. **Assignments** — `name = expr`, treated like `.set`.
4. **Instructions** — anything else, recorded as an `AsmItem::Instruction` with raw operand
   text preserved as `Operand::Opaque`.

Macros, conditionals, and `.include` files are expanded before this crate runs in the composed
`stratum_gas` pipeline. This crate validates and retains CFI and indexed `.file`/`.loc`
directives so the later address-aware pipeline stage can emit `.eh_frame` and `.debug_line`.

## Example

```rust
use stratum_asm::AsmTarget;
use stratum_gas_directives::assemble;
use stratum_oir::TargetSpec;

let source = "\
    .data\n\
    .globl answer\n\
answer:\n\
    .quad 42\n";

let result = assemble(source, AsmTarget::from_spec(TargetSpec::x86_64()));
assert!(!result.has_errors());
assert!(result.module.sections().count() >= 1);
assert!(result.module.symbols().count() >= 1);
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

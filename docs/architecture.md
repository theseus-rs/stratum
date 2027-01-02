# Stratum architecture

This document explains the design of the Stratum frontend and binary end: why the crates are
split the way they are, and the principles that keep multiple source languages and executable
formats cleanly converging on neutral intermediate representations.

## Goal: dissolve language uniqueness at one seam

Stratum targets the lowering chain
`Source ↔ HIR ↔ MIR (SSA + CFG) ↔ LIR (roles + layout) ↔ ASM ↔ OIR ↔ Binary`. The frontend's job
is to take wildly different source languages and funnel them into a single, language-neutral
**HIR**. Everything downstream of the HIR is deliberately ignorant of the source language.

The key architectural rule: **language uniqueness is completely dissolved at the lowering
layer.** Up to that point each language keeps its own concrete and abstract syntax; after it,
only HIR exists.

```mermaid
flowchart TD
    SrcA["Lang A source"] --> ParseA["Lang A lexer / parser"]
    ParseA --> AstA["Lang A AST / CST (private to frontend)"]
    SrcB["Lang B source"] --> ParseB["Lang B lexer / parser"]
    ParseB --> AstB["Lang B AST / CST (private to frontend)"]
    AstA --> Bridge["bridge (HirBridge — single convergence seam)"]
    AstB --> Bridge
    Bridge --> HIR["shared HIR (universal frontend language)"]
```

## CST / AST vs HIR separation

- **Language AST (private).** The C AST (`stratum_c_ast`) is owned entirely by the C
  frontend. It mirrors C's grammar: declaration specifiers, declarators with derivations,
  statements, and the full C expressions. No other frontend may depend on it, and it never
  leaks past lowering. A different language would define a completely different AST.
- **Shared HIR (public).** `stratum_hir` is the entry point to the core pipeline. It is
  **faithful for the currently modeled high-level shapes**: the C89/C99 core keeps dedicated
  representations for loops, `switch`/`case`, `goto`/labels, casts, `sizeof`, member access,
  the conditional and comma operators, declarations, aggregate initializers, and related
  constructs. Dialect-gated C11/C23 syntax is accepted by the frontend, but not every newer
  construct has a dedicated HIR node yet. HIR stays **high-level** — it keeps named bindings,
  lexical blocks, and high-level types, and it deliberately leaves symbol/type *resolution* to
  a later stage (names appear as `HirNode::Name`).

This separation means the MIR/LIR/ASM/Binary back-ends can be written once, against the HIR,
and remain agnostic about whether code came from an imperative, functional, or
object-oriented source.

## Data-oriented design (index-based arenas)

Both the C AST and the HIR use **flat arenas** rather than pointer-heavy trees. Nodes live in
a contiguous `Vec` inside a context object and reference each other by small, strongly-typed
integer ids (`CNodeId`, `HirNodeId`, both `u32`-backed). Source locations live in a parallel
`spans` array indexed the same way.

Why this matters:

- **Cache locality.** Walking the arena during semantic analysis or lowering streams through
  memory sequentially instead of chasing pointers.
- **Trivial deallocation.** Dropping an entire AST or HIR is dropping a handful of vectors,
  not a recursive traversal of thousands of boxes.
- **Thread-friendliness.** Index-based references are `Copy` and contain no lifetimes, so
  subtrees can be moved across threads if parsing is parallelized per file.

The `stratum_arena` crate provides the reusable primitives: `Id<T>` (a typed index),
`Arena<T>`, and a string `Interner` that maps identifiers to `Copy` `Symbol` handles so name
comparisons are `O(1)`.

## Unified spans with provenance

Every frontend emits the **same** `Span` type: a `FileId` plus a half-open `[start, end)`
byte range. Because the type is identical everywhere, the diagnostics engine renders errors
uniformly regardless of which language produced them.

Crucially, the `SourceMap` models provenance explicitly: every `FileId` is associated with
a `FileOrigin` that says whether it's a physical file, an include expansion, or a macro
expansion. The `SourceMap` supports three operations:

- **Physical files** (`add_root`).
- **An include stack** (`add_include`), so `#include` chains can be reported.
- **Macro-expansion files** (`add_expansion`), so a span produced by macro expansion links
  back to both its expansion site and its definition.

This is why preprocessing can synthesize new token streams while still attributing every
resulting token to a meaningful source location.

## Delayed resolution

Parsers emit **unresolved** names. The C parser does not resolve variable bindings or types;
it only performs the minimal lookahead C grammar genuinely requires, the *typedef
"lexer hack"*, via a scoped name table it maintains itself. Basic symbol collection lives in
`stratum_c_sema`: it records ordinary identifiers, typedefs, functions, variables, parameters,
and enum constants, and reports simple incompatible redeclarations. The HIR itself continues
to carry unresolved `Name` nodes, while `stratum_hir::resolve` / `resolve_with_layout` (`ResolvedHir`)
computes a reusable, side-table semantic resolution (symbols, types, promotions, record/enum
definitions, member indices, `_Generic` selections, and constant integer values) over
`&HirContext` without mutating the HIR arena.

## The C frontend pipeline → crate mapping

The crate split follows the important C translation boundaries so the
lexer/preprocessor/parser separation stays correct:

- **Stage 1**: Work: Line splicing, comments → space, **pp-tokenization**; Crate: `stratum_c_lexer`
- **Stage 2**: Work: Directive execution, macro expansion (`#` / `##`, rescan, hide sets),
  `#include`; Crate: `stratum_c_preprocessor`
- **Stage 3**: Work: pp-token → final token, **adjacent string-literal concatenation**; Crate:
  finalize module in `stratum_c_parser`
- **Stage 4**: Work: Dialect-gated parsing → C AST (typedef table); Crate: `stratum_c_parser`
- **Stage 5**: Work: Symbol/type resolution; Crate: `stratum_c_sema`
- **Stage 6**: Work: Lower resolved AST → HIR (and raise HIR → C source); Crate: `stratum_c_bridge`

The lexer emits **preprocessing tokens**, not final tokens. Adjacent string concatenation and
the pp→final classification happen *after* preprocessing, never in the lexer, exactly as the C
standard requires.

## The bridge convergence model

The bridge is the single seam where a language's structure is translated to and from HIR. The
contract is the `HirBridge` trait:

```rust
pub trait HirBridge {
    type Ast;
    type Error;
    fn lower(&self, ast: &Self::Ast, cx: &mut HirContext) -> Result<HirNodeId, Self::Error>;
    fn raise(&self, cx: &HirContext) -> Result<String, Self::Error>;
}
```

The forward direction (`lower`) is the convergence step; the reverse direction (`raise`)
reconstructs equivalent source from HIR, which is what makes the representation *loss-checked*.
The C frontend fulfils the contract with a zero-sized `CBridge` marker whose `lower` delegates
to a `CLowering` driver that walks the C AST and writes HIR nodes into a `HirContext`. Lowering
is structure-preserving for the C89/C99 core:

- `while`, `do`/`while`, and `for` each lower to the matching HIR loop (`While`, `DoWhile`,
  `For`), with the `for` clauses preserved positionally; no break-guard rewriting occurs.
- `if`/`else` becomes a `Conditional` whose branches are `Block`s, and `switch`/`case`/
  `default`, labels, and `goto` are preserved verbatim.
- Subscripting (`a[i]`), member access (`.`/`->`), casts, `sizeof`, the conditional and comma
  operators, compound assignment, and pre/post increment each map to a dedicated HIR node —
  nothing is desugared away.
- C99 designated initializers and compound literals are preserved as structured initializer
  trees.

Later C constructs that the bridge accepts are also represented explicitly when they carry
distinct source facts: boolean constants, `nullptr`, `_Alignof` / C23 `alignof`, and C11
`_Generic` all lower to dedicated HIR nodes. `_Generic` records the controlling expression,
every association in source order, and the selected association index when the current
type classifier can determine it.

Because the C AST and the `HirContext` own **separate** interners, every identifier is
re-interned through a single helper as it crosses the boundary; C `Symbol`s are never reused
directly in HIR.

### Faithful, loss-checked lowering

Because the HIR has dedicated representation for the C89/C99 core, lowering avoids
"unsupported construct" diagnostics for that surface. The faithfulness is verified by
`source ↔ HIR` **round-trip tests** (in `stratum_c_bridge`): a fixture is lowered to HIR,
raised back to C, and lowered again, and the two HIR dumps must be identical. Newer dialect syntax and deeper language features remain progressive-completion work: `_Complex`,
`_Imaginary`, `_BitInt`, `typeof`, and K&R parameter lists are not modeled yet, while reusable HIR
semantic resolution (`stratum_hir::resolve` / `resolve_with_layout` -> `ResolvedHir`) models symbol
and type resolution, promotions, linkage, variably modified types/VLAs, constant evaluation, and
target layout.

## The mid-level IR layer (`HIR ↔ MIR`)

Downstream of HIR sits `stratum_mir` (`ir/mir/`), a `#![no_std]` + `alloc` target-neutral
mid-level intermediate representation built on index arenas (`MirModule`, `MirFunction`,
`BasicBlock`, `StackSlot`, `GlobalVar`):

- **Representation.** Block-parameter SSA over an explicit CFG with opaque pointers (`ptr`),
  signless integers (`i1..=i128`), IEEE-754 floats (`f32`, `f64`, `f128`), fixed-length SIMD
  vectors (`vec<N x T>`), symbolic aggregates (`struct`, `union`, `array`), wrapping
  arithmetic, explicit stack slots and dynamic `Alloca`/`StackSave`/`StackRestore`, full
  atomics, explicit unwinding (`Invoke`/`Throw`/`Resume`), tail calls (`ReturnCall`), and
  memory operations (`MemCopy`/`MemMove`/`MemSet`) modeled as intrinsics. An optional
  `DataLayout` provides target presets (`lp64`, `llp64`, `ilp32`, `avr16`, etc.) without
  baking ABI lowering into the IR.
- **Verification & canonical text IR.** `verify_module` enforces structural well-formedness,
  type rules, and strict SSA dominance; `dump()` / `parse_module()` provide a lossless
  canonical textual round-trip format preserving spans and debug metadata (`!scope`, `!var`,
  `!bind`, source type hints).
- **Bidirectional bridge (`MirBridge` / `HirMirBridge`).** Lowering consumes
  `stratum_hir::ResolvedHir` to translate HIR into verified MIR; raising recovers structured
  `if`/`else`/`while`/`switch` control flow (with `goto` fallback for irreducible CFGs) back
  into HIR while rejecting MIR-only constructs (`i128`, SIMD, unwinding, `Alloca`) with
  `Error::Unsupported`.
- **Optimization suite.** `PassManager` (`O0`/`O1`/`O2` or custom pass pipelines with
  optional verify-each) implements 12 passes: `sroa`, `mem2reg`, `simplify_cfg`, `sccp`,
  `inst_combine`, `gvn`, `licm`, `dse`, `dce`, `inline`, `tco`, and `loop_unroll`.
- **Reference interpreter & CLI.** `MirInterpreter` is a `#![no_std]` provenance-tracked
  reference interpreter supporting exact `DataLayout` memory layout, bounds/use-after-free
  checks, variadics, atomics, SIMD, unwinding, true `ReturnCall` frame reuse, and pluggable
  `ExternCallHandler` hooks. `stratum_mir_driver` (`mir/driver/`, binary `stratum-mir`)
  exposes `parse`, `verify`, `opt`, `run`, and `raise`, while `stratum-c` supports
  `--emit mir`, `--opt 0|1|2`, and `--layout <preset>`.

## The low-level IR layer (`MIR ↔ LIR → ASM → OIR → Binary`)

Downstream of MIR sits `stratum_lir` (`ir/lir/`), a `#![no_std]` + `alloc` ABI- and
layout-committed low-level IR built on index arenas (`LirModule`, `LirFunction`, `LirBlock`,
`VReg`, `FrameLayout`, `LirGlobal`):

- **Staged representation (`Virtual → Allocated → Framed`).** `LirTarget` covers all **83 ISA
  families** across **103 concrete ABI profiles** (8-, 16-, 32-, and 64-bit little- and
  big-endian architectures, including x86-64/x86-32, AArch64/ARM32, RISC-V 64/32, WebAssembly
  32/64, major RISC/CISC ISAs, all 16 native Rust emulator ISAs, and the remaining catalog
  ISAs). Virtual registers carry machine types (`i8`, `i16`, `i32`, `i64`, `f32`, `f64`, `ptr`),
  register classes (`Gpr`/`Fpr`), ABI register roles (`General`, `Arg`, `Ret`, `Fixed`), and
  explicit `Call` clobber sets. Symbolic MIR aggregates, bit-fields, and field projections are
  committed to concrete `FrameSlot` layouts, byte offsets, and `MemCopy`/`MemMove`/`MemSet`
  operations; SSA block parameters become explicit edge `ParallelCopy` instructions.
- **Verification & canonical text IR.** `verify_module` enforces stage invariants across
  `Virtual`, `Allocated`, and `Framed` modules (types, register classes, call ABI contracts,
  register allocation completeness, and finalized frame offsets). `dump()` / `dump_compact()`
  and `parse_module()` provide lossless textual round-tripping preserving debug scopes,
  variables, and bindings.
- **Bidirectional bridge (`LirBridge` / `MirLirBridge`).** `lower_from_mir` translates
  verified MIR into target-portable `Virtual` LIR for any supported `LirTarget`, covering the full
  MIR surface including `i128` and sub-128 wide integers, IEEE-754 `f128`, fixed-length SIMD
  vectors (with OOB lane-index traps), `frem`, libm rounding/FMA (`floor`/`ceil`/`trunc`/`round`/
  `fma`), 64-bit/128-bit `mul_with_overflow`, relocations inside bit-field struct constants,
  variadic `va_*`, and `Invoke`/`Throw`/`Resume` exception unwinding. `raise_to_mir` lifts any
  stage of LIR back into verified target-neutral MIR for differential verification.
- **Lowering pipeline & reference interpreter.** `peephole_optimize` eliminates redundant
  moves and dead pure instructions; `allocate_registers` runs linear-scan register allocation
  with spilling and parallel-copy cycle resolution; `finalize_frames` computes concrete
  frame-pointer offsets, callee-saved register sets, and 16-byte aligned frame sizes.
  `LirInterpreter` executes `Virtual`, `Allocated`, or `Framed` LIR directly in `#![no_std]`
  with exact byte-addressed memory and pluggable `LirExternHandler` hooks.
- **Native code generation, TLS, unwind/stackmaps, multi-object linking & CLI.** Per-ISA
  instruction-selection modules under `ir/lir/src/isel/` cover all 83 ISA families 1-to-1 with
  `be/asm/*` (dedicated selectors in `x86/{x86_32,x86_64}`, `aarch64`, `arm`, `riscv`, and `wasm`,
  plus per-ISA hardware emitters built on `isel/common/{generic,catalog}.rs` for the 9 major
  RISC/CISC architectures, all 16 native Rust emulator ISAs, and the 53 catalog ISAs). Emission
  supports full-stack thread-local storage (`TData`/`TBss` across ELF `SHF_TLS`/`PT_TLS`, Mach-O
  `__thread_data`/`__thread_bss`, PE `.tls`/`.tlsdir`, and Wasm `$__tls_base`), DWARF `.eh_frame`
  unwind tables, LLVM Stack Map v3 (`.llvm_stackmaps`), relocatable objects (`ELF` `ET_REL`,
  `Mach-O` `MH_OBJECT`, `PE` COFF `.obj`), real WebAssembly Import Sections, bare-metal flat
  images for all 16 native Rust emulators, and multi-object static + external/runtime linking
  (`link_lir_modules`, `link_objects_to_executable`, `emit_linked_executable_bytes`).
  `stratum_lir_driver` (`lir/driver/`, binary `stratum-lir`) exposes `parse`, `verify`, `lower`,
  `alloc`, `run`, `raise`, `emit-asm`, `emit-obj`, and `link`; `stratum-c` supports
  `--emit lir|asm|obj`, `--target <triple>`, and `-o <path>`.

## The binary end: OIR and format codecs

The same convergence-seam philosophy that governs the frontend governs the back end. Just as
every source language converges on one neutral HIR, every executable container converges on
one neutral **Object Intermediate Representation (OIR)**: a data-oriented set of arenas
independent of any particular file format. The core crate is `stratum_oir` in `ir/oir/`.

The neutral `stratum_asm` crate now provides the target-aware but object-format-neutral ASM model:
sections, ordered assembly items, symbols, expressions, instructions, operands, fixups,
target-family facts, source spans, debug provenance, and `AsmBridge` conversion between ASM and OIR.
`stratum_asm_parser` parses and prints the canonical Stratum assembly surface for sections, labels,
data directives, alignment, and no-operand instructions. Per-ISA crates under `be/asm/` own backend
implementation and metadata, while `stratum_asm_targets` remains the aggregate registry facade that
wires every registry ISA family to a backend object. All registry ISA families are treated as fully
supported for byte-lossless instruction round trips. The x86 backend is first-party, preserves exact
16-/32-/64-bit instruction bytes through raw `insn` forms, and provides checked-in structured seed
encoders. The AArch64 backend is first-party, preserves exact decoded instruction bytes for OIR
round trips, and provides common A64 decoders plus raw-word encoders for every 32-bit instruction
pattern. The Alpha backend provides DEC Alpha common-architecture instruction encoders/decoders with
raw 32-bit word round trips for reserved and implementation-specific opcode space. The IA-64 backend
provides Intel Itanium 16-byte bundle round trips for all raw bundle byte patterns. The MIPS backend
provides checked-in core-form encoders/decoders plus raw-word round trips, while SystemZ provides
checked-in core-form encoders/decoders and raw 2-/4-/6-byte instruction round trips. The LoongArch64
backend provides checked-in base integer, memory, atomic, privileged, and basic floating-point forms
with raw 32-bit instruction round trips for extension coverage. The SPARC backend provides a
checked 166-signature V8/V9 integer, branch, memory, floating-point, state-register, and alias union
with raw 32-bit instruction round trips. The WebAssembly backend provides checked-in variable-length
`wasm32` / `wasm64` instruction encoders/decoders for core, bulk-memory, SIMD128, and atomic forms
with raw byte round trips for reserved opcode space. The AVR backend provides checked-in
core/enhanced/reduced-core/XMEGA instruction encoders/decoders with raw 16-/32-bit instruction round
trips for reserved and device-specific opcode space. The BPF backend provides checked-in encoders
and decoders for all 170 RFC 9669 eBPF semantic assignments in `bpfel` / `bpfeb` order, plus raw
64-/128-bit instruction round trips for reserved, malformed, and future opcode space. The MOS 6502
backend provides checked-in documented NMOS opcode encoders/decoders with raw byte round trips for
undocumented opcode space. The MCS-51 backend provides checked-in Intel 8051 core instruction
encoders/decoders with raw byte round trips for the reserved A5 opcode. The MCS-48 backend provides
checked-in Intel 8039/8048-family opcode encoders/decoders with raw byte round trips for undefined
opcode space. The PDP-11 backend provides checked-in documented integer, EIS, FIS, branch, trap,
subroutine, and condition-code encoders/decoders with raw word round trips for unassigned opcode
space. The Z80 backend provides checked-in documented root, CB-prefixed, ED-prefixed, IX/IY indexed,
and indexed bit-operation encoders/decoders with raw byte round trips for undocumented opcode space.
The Xtensa backend provides checked-in Cadence ISA-summary mnemonic coverage with stable no-operand
base encoders and raw 16-/24-/32-bit instruction round trips. The Hexagon backend provides Qualcomm
Hexagon/QDSP6 fixed-form smoke encoders and raw 32-bit instruction word round trips for byte-pattern
coverage.

OIR now models sections, optional segments, richer symbols, relocations, imports, exports, an entry
point, target facts, and debug provenance. `TargetSpec` carries `Architecture`, `Endianness`, and
`PtrWidth`, with presets plus `TargetSpec::from_triple()` for the CI ISA families (`x86`, `x86_64`,
`arm`, `aarch64`, `aarch64_be`, `alpha`, `alphaeb`, `ia64`, `riscv64`, `powerpc`, `powerpc64`,
`powerpc64le`, `parisc`, `parisc64`, `s390x`, `mips`, `mipsel`, `mips64`, `mips64el`, `loongarch64`,
`sparc64`, `wasm32`, `avr`, `mos6502`, `wdc65816`, `i8085`, `mcs48`, `mcs51`, `z80`, and `xtensa`).
`SymbolEntry` records size and `SymbolFlags` (`undefined`, `imported`, `exported`), while
`RelocKind` / `Relocation`, `Segment`, `Import`, and `Export` provide neutral tables for codec
fidelity. OIR does not resolve relocations or perform linking; it records what codecs read and
write.

When a format has facts that do not fit the generic section/symbol/linkage projection,
`ObjectModule` carries explicit format-private facts alongside the generic model. Codecs must
either preserve those facts or reject inconsistent edits; they must not synthesize missing
entry points, erase format section order, or rewrite unsupported constructs into plausible
defaults. The Wasm codec uses this rule to preserve exact standard/custom section payloads
and to distinguish an absent entry point from an explicit start function or `_start` export.

Each object-container format is a private, symmetric codec behind one trait, `OirBridge`,
which mirrors the frontend's `HirBridge` exactly:

```rust
pub trait OirBridge {
    fn read(&self, bytes: &[u8]) -> Result<ObjectModule>;
    fn write(&self, module: &ObjectModule) -> Result<Vec<u8>>;
}
```

`write` is the forward (serialize) direction; `read` is the reverse (parse) direction, which
is what makes each object codec **loss-checked**. Four zero-sized markers — `Elf`, `MachO`,
`Pe`, and `Wasm` — implement the trait. Debug formats are companion codecs: DWARF,
CodeView, and PDB adapt the `DebugInfo` embedded in OIR rather than implementing
`OirBridge` for whole executable containers.

| Crate                   | Role                                                                                  |
|-------------------------|---------------------------------------------------------------------------------------|
| `stratum_asm`           | ASM arenas, `AsmBridge`, target families, expressions, instructions, operands, fixups |
| `stratum_asm_parser`    | Canonical assembly parser/printer for sections, labels, directives, and instructions |
| `stratum_asm_sema`      | Structural and expression validation for canonical `AsmModule` instances              |
| `stratum_asm_driver`    | `stratum-asm` CLI and in-memory parse/assemble/disassemble helpers                    |
| `stratum_asm_*`         | 83 per-ISA backend crates for instruction metadata, encoding, and decoding            |
| `stratum_asm_targets`   | Aggregate registry facade over all 83 per-ISA ASM backend crates                      |
| `stratum_oir`           | OIR arenas, `OirBridge`, `TargetSpec`, relocations, segments, imports/exports, bytes  |
| `stratum_elf`           | ELF32/64 little-/big-endian codec, `e_machine` mapping, headers, symbols, relocations |
| `stratum_macho`         | 32-/64-bit Mach-O codec, load commands, symbols, dyld metadata, ad-hoc signing        |
| `stratum_pe`            | PE32/PE32+ codec, data directories, imports/exports/base relocs, COFF symbols         |
| `stratum_wasm`          | WebAssembly codec for standard sections, custom `name`, and `wasm32-wasi` samples     |
| `stratum_dwarf`         | DWARF v5 `.debug_abbrev`/`.debug_info`/`.debug_line`/`.debug_str`/`.debug_aranges`    |
| `stratum_codeview`      | CodeView `C13` line and symbol subsections for PE provenance                          |
| `stratum_pdb`           | MSF7/PDB streams, PDB identity, types/symbols, and debug metadata adapters            |
| `stratum_object_driver` | Magic-byte format sniffing + read/write orchestration                                 |
| `stratum_emu`           | Core `#![no_std]` `Emulator` trait, trap/error types, and memory primitives           |
| `stratum_emu_*`         | 16 native clean-room ISA emulators (`emu/<isa>`) + external runners (`emu/external`)  |

### Codec fidelity

The ELF native parser covers ELF32/64, little- and big-endian byte order, CI `e_machine` values,
program and section headers, `SHT_SYMTAB`/`SHT_STRTAB`, `SHT_REL`/`SHT_RELA`, and note/dynamic
records while preserving the original bytes. Its neutral OIR bridge is intentionally narrower: it
accepts only metadata in Stratum's documented canonical subset and rejects ABI-specific facts that
OIR cannot preserve. Runnable Linux hello-world fixtures cover `x86_64` and `aarch64`, and
structural round-trip fixtures cover the mapped target families.

The Mach-O codec covers 32-/64-bit `arm64`, `x86_64`, `i386`, and `arm` executables and
relocatable `MH_OBJECT` files; load commands for segments, TLS sections
(`S_THREAD_LOCAL_REGULAR`/`S_THREAD_LOCAL_ZEROFILL`), section relocations, symbol tables, dynamic
symbols, dyld info, dylinker/dylib metadata, build version, main entry, and code signatures;
pure-Rust ad-hoc signing; and runnable signed `arm64` plus `cfg`-gated `x86_64` macOS fixtures.

The PE/COFF codec covers PE32/PE32+ executables and relocatable COFF `.obj` files across `x64`,
`arm64`, `i386`, and `armnt` machine types, data directories (including `IMAGE_DIRECTORY_ENTRY_TLS`
/ `.tlsdir`), import/export/base-reloc tables, COFF relocation and symbol/string tables (including
`/offset` long section names), and runnable Windows fixtures that are `cfg`-gated to matching
runners.

The Wasm codec covers every standard WebAssembly section plus the custom `name` section, and
emits a runnable `wasm32-wasi` hello-world module that executes when `wasmtime` is present.

The DWARF codec emits real `.debug_abbrev`, `.debug_info`, `.debug_line`, `.debug_str`, and
`.debug_aranges` sections with `DW_TAG_compile_unit`, `DW_TAG_subprogram`, `DW_TAG_variable`,
and `DW_TAG_base_type` DIEs. Function provenance now lives in `DW_TAG_subprogram` DIEs; the
old non-standard `.debug_line` `FUNC` trailer is gone. The CodeView codec emits `C13`
`DEBUG_S_STRINGTABLE`, `DEBUG_S_FILECHKSMS`, `DEBUG_S_LINES`, and `DEBUG_S_SYMBOLS`
subsections with `S_GPROC32`/`S_FRAMEPROC`/`S_END` records.

The PDB codec reads and writes deterministic MSF7 containers with fixed PDB, TPI, DBI, and IPI
streams. The fixed DBI stream uses a native-shaped DBI header with global and public stream
references, while Stratum-specific module metadata lives in a named `/stratum/dbi` stream so
native tools do not see a private `SDBI` payload in stream 3. The codec preserves unknown raw
streams and keeps PE RSDS/PDB identity (`path`, GUID, age) in validated OIR debug records.
Native DBI module records, full CodeView type-leaf emission, rich DWARF type modeling, DWARF
expression evaluation, and link-time relocation resolution are explicit non-goals for this
phase.

### Provenance back to HIR/Source

The neutral `DebugInfo` attached to a module records address ranges paired with `Span`s and a
function table, reusing the same `Span`/`FileId` provenance the frontend uses. `stratum_dwarf`
and `stratum_codeview` encode this table to and from real DWARF and CodeView blobs, so an
address range survives the full `Source → … → bytes → … → Source` loop and resolves back to
the originating span.

### Faithful, loss-checked round-tripping

Like the frontend's `source ↔ HIR` round-trip tests, each codec is verified by round-trip
tests: binaries the codecs *produce* are `write → read → write` **byte-idempotent**, and the
canonical `dump()` of a module must survive a parse. Native "Hello, world!" executables are
`cfg`-gated to run only on their matching CI runner (on this `arm64` macOS host, `aarch64`
Mach-O and `wasm32-wasi` actually execute); structural fixtures cover remaining ISA families.
Optional validation is gated on native round-trip readers and host tools such as `otool`,
`codesign`, `wasmtime`, and `wasm-tools`.

## Dependency graph

The crate dependencies form a DAG, enforcing the boundaries above (in particular, the two
language-frontend halves know nothing about each other, the parser does not depend on the
preprocessor, the driver orchestrates them, and every binary codec depends only on the neutral
object model):

```mermaid
flowchart LR
    subgraph Core["Core"]
        utils["stratum_utils"]
        arena["stratum_arena"]
        diag["stratum_diagnostics"]
        ext["hashbrown, rustc-hash"]
        utils --> ext
        arena --> utils
    end

    subgraph IR["Neutral IRs"]
        hir["stratum_hir"]
        mir["stratum_mir"]
        mir_drv["stratum_mir_driver"]
        lir["stratum_lir"]
        lir_drv["stratum_lir_driver"]
        oir["stratum_oir"]
        asm["stratum_asm"]
        hir --> arena
        hir --> diag
        hir --> utils
        mir --> arena
        mir --> diag
        mir --> hir
        mir --> utils
        mir_drv --> mir
        lir --> arena
        lir --> diag
        lir --> mir
        lir --> asm
        lir --> asm_tgt
        lir --> oir
        lir --> elf
        lir --> macho
        lir --> pe
        lir --> wasm
        lir --> obj_drv
        lir --> utils
        lir_drv --> lir
        lir_drv --> mir
        oir --> arena
        oir --> diag
        asm --> arena
        asm --> diag
        asm --> oir
    end

    subgraph CFE["C Frontend"]
        c_lex["stratum_c_lexer"]
        c_pp["stratum_c_preprocessor"]
        c_ast["stratum_c_ast"]
        c_parse["stratum_c_parser"]
        c_sema["stratum_c_sema"]
        c_br["stratum_c_bridge"]
        c_drv["stratum_c_driver"]
        c_lex --> arena
        c_lex --> diag
        c_pp --> arena
        c_pp --> diag
        c_pp --> c_lex
        c_pp --> utils
        c_ast --> arena
        c_ast --> diag
        c_parse --> arena
        c_parse --> diag
        c_parse --> c_ast
        c_parse --> c_lex
        c_parse --> utils
        c_sema --> arena
        c_sema --> diag
        c_sema --> c_ast
        c_sema --> utils
        c_br --> arena
        c_br --> diag
        c_br --> c_ast
        c_br --> hir
        c_drv --> arena
        c_drv --> diag
        c_drv --> c_lex
        c_drv --> c_pp
        c_drv --> c_ast
        c_drv --> c_parse
        c_drv --> c_sema
        c_drv --> c_br
        c_drv --> hir
        c_drv --> mir
        c_drv --> lir
    end

    subgraph ASMFE["Assembly & Backends"]
        asm_parse["stratum_asm_parser"]
        asm_sema["stratum_asm_sema"]
        asm_isa["83 stratum_asm_isa backends"]
        asm_tgt["stratum_asm_targets"]
        asm_drv["stratum_asm_driver"]
        asm_parse --> arena
        asm_parse --> diag
        asm_parse --> asm
        asm_parse --> oir
        asm_sema --> diag
        asm_sema --> asm
        asm_sema --> oir
        asm_isa --> asm
        asm_isa --> oir
        asm_tgt --> asm
        asm_tgt --> oir
        asm_tgt --> asm_isa
        asm_drv --> asm
        asm_drv --> asm_parse
        asm_drv --> asm_sema
        asm_drv --> asm_tgt
        asm_drv --> elf
        asm_drv --> oir
    end

    subgraph BinDbg["Object & Debug Codecs"]
        elf["stratum_elf"]
        macho["stratum_macho"]
        pe["stratum_pe"]
        wasm["stratum_wasm"]
        obj_drv["stratum_object_driver"]
        dwarf["stratum_dwarf"]
        cv["stratum_codeview"]
        pdb["stratum_pdb"]
        elf --> oir
        macho --> oir
        pe --> oir
        wasm --> oir
        obj_drv --> oir
        obj_drv --> elf
        obj_drv --> macho
        obj_drv --> pe
        obj_drv --> wasm
        dwarf --> oir
        dwarf --> diag
        cv --> oir
        cv --> diag
        pdb --> oir
        pdb --> diag
    end

    subgraph Emu["Emulation"]
        emu_core["stratum_emu"]
        emu_isa["16 stratum_emu_isa emulators"]
        emu_ext["stratum_emu_external"]
        emu_core --> oir
        emu_isa --> emu_core
        emu_ext --> oir
    end
```

## Adding another language frontend

The architecture leaves room for new `stratum_<lang>_*` crates. New frontends provide their
own lexer/parser/AST crates, depend only on `stratum_diagnostics` (for spans) and
`stratum_hir` (for the bridge target), and implement `HirBridge`. It would share none of
its AST with other languages, and the entire existing middle/back-end would consume its HIR
without modification.

## GNU Assembler (GAS) compatibility frontend

A second, additive assembly frontend under `fe/gas/*` targets **byte-identical** output versus
GNU `as`. It reuses the neutral `stratum_asm::AsmModule` IR, so it joins the same
`AsmModule → OIR → object` chain as the canonical assembly surface. The pipeline is
`source → lexer → macros → conditionals → directives → layout → emit`, with per-ISA instruction
encoding plugged in through an `InstructionEncoder` hook, and a drop-in `stratum-gas-as` CLI.
Byte-identity is verified against checked-in golden fixtures captured offline from the black-box
assembler oracle (CI runs no assembler). See [`gas-compatibility.md`](gas-compatibility.md) for the crate map,
the currently byte-identical surface, and the roadmap.

## Execution verification and emulation

Every one of the 83 ISA families in [`targets/isa-support.toml`](../targets/isa-support.toml)
is assigned an execution tier in [`emulator-policy.md`](emulator-policy.md): 16 compact
architectures have clean-room `#![no_std]` Rust emulators under `emu/<isa>`, while complex and
modern ISAs use independent black-box external runners (`qemu-user`, `qemu-system`, `wasmtime`,
`simh`, or GNU GDB `sim`) via `stratum_emu_external`.

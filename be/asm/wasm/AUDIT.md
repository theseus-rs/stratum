# WebAssembly machine-code audit

The backend's declared instruction scope was verified solely against official
World Wide Web Consortium (W3C) and W3C WebAssembly Community Group
specifications (Tier 1 `public-specification`, bare binary-format facts only):

- World Wide Web Consortium (W3C) *WebAssembly Core Specification*
  (Candidate Recommendation Draft, 3 December 2026; latest at
  <https://www.w3.org/TR/wasm-core-2/>):
  - Dated URL: <https://www.w3.org/TR/2026/CRD-wasm-core-2-20261203/>
  - HTML SHA-256:
    `913d5fc170e3bb9c5ecb71dffcc5cda16618acdaeca7d483a72aabdcf69aeed2`
- World Wide Web Consortium (W3C) *WebAssembly Core Specification, Version 2.0*
  (Candidate Recommendation Snapshot, 17 December 2024):
  - Dated URL: <https://www.w3.org/TR/2024/CR-wasm-core-2-20241217/>
  - HTML SHA-256:
    `ee9773c8e60be487720dbcddf23f4a8e5600d09cca58b166f03ee6c974591ef7`
- W3C WebAssembly Community Group *WebAssembly 2.0 + Threads*
  (Draft 2023-10-10 / Editor's Draft 30 September 2023):
  - URL: <https://webassembly.github.io/threads/core/bikeshed/>
  - HTML SHA-256:
    `e889fed1c6e82575071722c1436f58d747f9f523497a0fa3eb58acf3e76da8b1`
- W3C WebAssembly Community Group *WebAssembly 2.0 + Tail Calls*
  (Editor's Draft, 1 March 2023):
  - URL: <https://webassembly.github.io/tail-call/core/bikeshed/>
  - HTML SHA-256:
    `794f235646a0c7247cc299f64c385a5cba05945acdf1bbb5244caaf8514519be`
- W3C WebAssembly Community Group *WebAssembly 2.0 + Typed Function References*
  (Editor's Draft, 9 December 2024):
  - URL: <https://webassembly.github.io/function-references/core/bikeshed/>
  - HTML SHA-256:
    `53add6823de864acb8f73b934b56f448fdb229d3662b7c12a0e82aaf53fb505e`

The W3C specifications are copyrighted standards used solely for neutral
binary-format facts (opcodes, prefixes, immediate layouts, value/block/heap
type codes, lane counts, and alignment bounds); their notices are preserved in
`THIRD_PARTY_NOTICES.md`. Stratum's Rust implementation is independently
maintained under `Apache-2.0 OR MIT`.

## Declared scope

`base` means the MVP scalar/control/memory/numeric instruction grammar plus the
following explicitly declared extensions: multi-value block types,
sign-extension, reference types, bulk memory, non-trapping float-to-integer
conversion, tail calls, typed function references, standard 128-bit SIMD, and
WebAssembly 2.0 threads/atomics. Both wasm32 and memory64-style wasm64 offsets
are supported for the default memory.

The inventory has 514 public forms: three raw spellings, 62 primary forms, 128
scalar numeric/sign-extension forms, 18 `0xFC` forms, all 236 standard `0xFD`
SIMD forms, and all 67 standard `0xFE` atomic forms. Tests prove table
uniqueness and the exact reserved gaps, then structured encode/decode every
form at both ends of its fields. Separate tests cover signed-33 type bounds,
u32 indices, literal reserved-zero bytes, wasm32/wasm64 offsets, natural and
atomic alignment, every SIMD lane width, shuffle selectors, and raw fallback
for invalid or out-of-scope encodings.

## Explicit exclusions

The completeness claim does not include exception handling, garbage
collection, relaxed SIMD, multi-memory, memory-control, custom page sizes,
shared-everything threads, custom descriptors, stack switching, wide
arithmetic, or other proposals not listed in `METADATA`. Their bytes are
preserved through raw instructions; for example, the GC `ref.eq` opcode is not
misrepresented as part of reference-types support.

This backend encodes and decodes individual machine instructions. Whole-module
stack typing, section validation, source parsing, directives, relocation
selection, and object-container layout are outside its scope.

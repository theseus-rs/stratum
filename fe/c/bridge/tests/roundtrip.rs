//! Bidirectional `source ↔ HIR` losslessness tests.
//!
//! These tests prove that the faithful HIR retains enough structure to reconstruct
//! equivalent C source. For each fixture we:
//!
//! 1. lower the original source to a [`HirContext`] and capture its canonical dump (`H1`);
//! 2. raise C source back out of that HIR with the library [`raise`] entry point;
//! 3. lower the *raised* source again and capture its dump (`H2`);
//! 4. assert `H1 == H2`.
//!
//! Equality of the two dumps means the round-trip preserved every construct: control-flow
//! shapes, declarations, types, initializers, and operators. The raiser fully parenthesizes
//! expressions (parentheses carry no HIR identity, so this is free) and emits each HIR item
//! independently, which is exactly how the lowering produced them.

use stratum_arena::Interner;
use stratum_c_ast::{
    CAst, CNode, DeclSpecifiers, Declarator, Derivation, InitItem, PostfixOp as CPostfixOp,
    TypeSpecifier,
};
use stratum_c_bridge::{lower, raise};
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_diagnostics::{FileId, SourceMap, Span};
use stratum_hir::{
    BinaryOp, DeclFlags, EnumVariant, Field, HirContext, HirInit, HirNode, HirNodeId, HirType,
    HirTypeId, IntWidth, Param, PostfixOp, Qualifiers, RecordKind, StorageClass,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

/// Lowers `src` to a [`HirContext`], asserting no errors were produced.
fn lower_source(src: &str) -> TestResult<HirContext> {
    let mut map = SourceMap::new();
    let file = map.add_root("roundtrip.c", src)?;
    let mut interner = Interner::new();
    let lexed = lex(src, file, &mut interner)?;
    let finalized = finalize(&lexed.tokens, &mut interner);
    let parsed = parse(&finalized.tokens, interner)?;
    let result = lower(&parsed.ast)?;
    if result.has_errors() {
        return Err(std::io::Error::other(format!(
            "unexpected errors lowering {src:?}: {:#?}",
            result.diagnostics
        ))
        .into());
    }
    Ok(result.hir)
}

/// Asserts that `src` survives a `source -> HIR -> source -> HIR` round-trip unchanged.
fn assert_lossless(src: &str) -> TestResult {
    let first = lower_source(src)?;
    let dump1 = first.dump_root();
    let emitted = raise(&first)?;
    let second = lower_source(&emitted)?;
    let dump2 = second.dump_root();
    if dump1 != dump2 {
        return Err(std::io::Error::other(format!(
            "round-trip changed the HIR.\n--- source ---\n{src}\n--- emitted ---\n{emitted}\n\
             --- dump1 ---\n{dump1}\n--- dump2 ---\n{dump2}"
        ))
        .into());
    }
    Ok(())
}

fn ensure(condition: bool, message: impl Into<String>) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(std::io::Error::other(message.into()).into())
    }
}

fn require_contains(haystack: &str, needle: &str) -> TestResult {
    ensure(
        haystack.contains(needle),
        format!("missing {needle:?} in {haystack}"),
    )
}

fn synthetic_span() -> Span {
    Span::point(FileId::from_raw(0), 0)
}

fn int_specifiers() -> DeclSpecifiers {
    DeclSpecifiers {
        type_specifiers: vec![TypeSpecifier::Int],
        ..DeclSpecifiers::default()
    }
}

#[test]
fn synthetic_initializer_expression_is_rejected_in_roundtrip_binary() -> TestResult {
    let mut ast = CAst::new();
    let f = ast.intern("f")?;
    let one = ast.intern("1")?;
    let one = ast.alloc(CNode::IntLiteral(one), synthetic_span())?;
    let init = ast.alloc(
        CNode::InitList(vec![InitItem {
            designators: Vec::new(),
            value: one,
        }]),
        synthetic_span(),
    )?;
    let empty_init = ast.alloc(CNode::InitList(Vec::new()), synthetic_span())?;
    let post_dec = ast.alloc(
        CNode::Postfix {
            op: CPostfixOp::PostDec,
            operand: one,
        },
        synthetic_span(),
    )?;
    let fallback = ast.alloc(CNode::Break, synthetic_span())?;
    let init_stmt = ast.alloc(CNode::ExprStmt(Some(init)), synthetic_span())?;
    let empty_init_stmt = ast.alloc(CNode::ExprStmt(Some(empty_init)), synthetic_span())?;
    let post_dec_stmt = ast.alloc(CNode::ExprStmt(Some(post_dec)), synthetic_span())?;
    let fallback_stmt = ast.alloc(CNode::ExprStmt(Some(fallback)), synthetic_span())?;
    let body = ast.alloc(
        CNode::Compound(vec![
            init_stmt,
            empty_init_stmt,
            post_dec_stmt,
            fallback_stmt,
        ]),
        synthetic_span(),
    )?;
    let function = ast.alloc(
        CNode::FunctionDef {
            specifiers: int_specifiers(),
            declarator: Declarator {
                name: Some(f),
                derivations: vec![Derivation::Function {
                    params: Vec::new(),
                    variadic: false,
                    has_prototype: true,
                }],
            },
            body,
        },
        synthetic_span(),
    )?;
    let root = ast.alloc(CNode::TranslationUnit(vec![function]), synthetic_span())?;
    ast.set_root(root);

    ensure(
        lower(&ast).is_err(),
        "initializer lists in expression position must not be invented as values",
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct RoundtripTypes {
    int: HirTypeId,
    ushort: HirTypeId,
    qualified_int: HirTypeId,
    qualified_ptr: HirTypeId,
}

fn roundtrip_synthetic_types(hir: &mut HirContext) -> TestResult<RoundtripTypes> {
    let int = hir.alloc_type(HirType::Int {
        signed: true,
        width: IntWidth::W32,
    })?;
    let ushort = hir.alloc_type(HirType::Int {
        signed: false,
        width: IntWidth::W16,
    })?;
    let int_ptr = hir.alloc_type(HirType::Pointer(int))?;
    let qualifiers = Qualifiers {
        is_const: true,
        is_volatile: true,
        is_restrict: true,
        is_atomic: true,
    };
    let qualified_int = hir.alloc_type(HirType::Qualified {
        inner: int,
        qualifiers,
    })?;
    let qualified_ptr = hir.alloc_type(HirType::Qualified {
        inner: int_ptr,
        qualifiers,
    })?;
    Ok(RoundtripTypes {
        int,
        ushort,
        qualified_int,
        qualified_ptr,
    })
}

fn roundtrip_declaration_items(
    hir: &mut HirContext,
    types: RoundtripTypes,
    name: stratum_arena::Symbol,
    label: stratum_arena::Symbol,
    one: HirNodeId,
    sum: HirNodeId,
) -> TestResult<Vec<HirNodeId>> {
    let short_name = hir.intern("Short")?;
    let typedef = hir.alloc(
        HirNode::TypeAlias {
            name: short_name,
            ty: types.ushort,
        },
        synthetic_span(),
    )?;
    let record = hir.alloc(
        HirNode::Record {
            kind: RecordKind::Struct,
            tag: None,
            fields: vec![
                Field {
                    name: Some(name),
                    ty: types.int,
                    bit_width: None,
                },
                Field {
                    name: None,
                    ty: types.int,
                    bit_width: Some(one),
                },
            ],
        },
        synthetic_span(),
    )?;
    let enum_tag = hir.intern("E")?;
    let enumeration = hir.alloc(
        HirNode::Enumeration {
            tag: Some(enum_tag),
            variants: vec![
                EnumVariant {
                    name,
                    value: Some(one),
                },
                EnumVariant {
                    name: label,
                    value: None,
                },
            ],
        },
        synthetic_span(),
    )?;
    let local = hir.alloc(
        HirNode::Var {
            name,
            ty: types.int,
            flags: DeclFlags::default(),
            init: Some(HirInit::Expr(sum)),
        },
        synthetic_span(),
    )?;
    Ok(vec![typedef, record, enumeration, local])
}

fn roundtrip_qualified_locals(
    hir: &mut HirContext,
    types: RoundtripTypes,
) -> TestResult<Vec<HirNodeId>> {
    let qualified_scalar_name = hir.intern("q")?;
    let qualified_scalar_local = hir.alloc(
        HirNode::Var {
            name: qualified_scalar_name,
            ty: types.qualified_int,
            flags: DeclFlags::default(),
            init: None,
        },
        synthetic_span(),
    )?;
    let qualified_pointer_name = hir.intern("qp")?;
    let qualified_pointer_local = hir.alloc(
        HirNode::Var {
            name: qualified_pointer_name,
            ty: types.qualified_ptr,
            flags: DeclFlags::default(),
            init: None,
        },
        synthetic_span(),
    )?;
    Ok(vec![qualified_scalar_local, qualified_pointer_local])
}

fn roundtrip_for_statements(
    hir: &mut HirContext,
    name: stratum_arena::Symbol,
) -> TestResult<Vec<HirNodeId>> {
    let name_expr = hir.alloc(HirNode::Name(name), synthetic_span())?;
    let for_init = hir.alloc(HirNode::ExprStmt(Some(name_expr)), synthetic_span())?;
    let for_step = hir.alloc(
        HirNode::Postfix {
            op: PostfixOp::Inc,
            operand: name_expr,
        },
        synthetic_span(),
    )?;
    let continue_stmt = hir.alloc(HirNode::Continue, synthetic_span())?;
    let for_body = hir.alloc(HirNode::Block(vec![continue_stmt]), synthetic_span())?;
    let populated = hir.alloc(
        HirNode::For {
            init: Some(for_init),
            cond: Some(name_expr),
            step: Some(for_step),
            body: for_body,
        },
        synthetic_span(),
    )?;
    let empty_for_body = hir.alloc(HirNode::Block(Vec::new()), synthetic_span())?;
    let sparse = hir.alloc(
        HirNode::For {
            init: None,
            cond: None,
            step: None,
            body: empty_for_body,
        },
        synthetic_span(),
    )?;
    Ok(vec![populated, sparse])
}

#[test]
fn synthetic_hir_edges_raise_in_roundtrip_binary() -> TestResult {
    let mut missing_root = HirContext::new();
    ensure(
        raise(&missing_root).is_err(),
        "missing root raised successfully",
    )?;
    let bad_root = missing_root.alloc(HirNode::IntLiteral(0), synthetic_span())?;
    missing_root.set_root(bad_root);
    ensure(
        raise(&missing_root).is_err(),
        "non-module root raised successfully",
    )?;

    let mut hir = HirContext::new();
    let types = roundtrip_synthetic_types(&mut hir)?;
    let name = hir.intern("x")?;
    let label = hir.intern("again")?;
    let one = hir.alloc(HirNode::IntLiteral(1), synthetic_span())?;
    let two = hir.alloc(HirNode::IntLiteral(2), synthetic_span())?;
    let sum = hir.alloc(
        HirNode::Binary {
            op: BinaryOp::Add,
            lhs: one,
            rhs: two,
        },
        synthetic_span(),
    )?;
    let mut items = roundtrip_declaration_items(&mut hir, types, name, label, one, sum)?;
    let local = *items
        .get(3)
        .ok_or_else(|| std::io::Error::other("missing synthetic local"))?;
    items.extend(roundtrip_qualified_locals(&mut hir, types)?);
    items.extend(roundtrip_for_statements(&mut hir, name)?);
    let return_none = hir.alloc(HirNode::Return(None), synthetic_span())?;
    let empty_stmt = hir.alloc(HirNode::ExprStmt(None), synthetic_span())?;
    let label_stmt = hir.alloc(
        HirNode::Label {
            name: label,
            body: local,
        },
        synthetic_span(),
    )?;
    let goto_stmt = hir.alloc(HirNode::Goto(label), synthetic_span())?;
    items.extend([return_none, empty_stmt, label_stmt, goto_stmt]);
    let body = hir.alloc(HirNode::Block(items), synthetic_span())?;
    let function = hir.alloc(
        HirNode::Function {
            name,
            params: vec![Param {
                name: None,
                ty: types.int,
            }],
            ret: types.int,
            variadic: true,
            flags: DeclFlags {
                storage: Some(StorageClass::Static),
                thread_local: false,
                constexpr: false,
                inline: true,
                noreturn: true,
            },
            body: Some(body),
        },
        synthetic_span(),
    )?;
    let root = hir.alloc(HirNode::Module(vec![function]), synthetic_span())?;
    hir.set_root(root);

    let out = raise(&hir)?;
    require_contains(&out, "static inline _Noreturn int x(int, ...)")?;
    require_contains(&out, "typedef unsigned short Short;")?;
    require_contains(&out, "enum E { x = 1, again };")?;
    require_contains(&out, "const volatile restrict _Atomic int q;")?;
    require_contains(&out, "*const volatile restrict _Atomic qp")?;
    require_contains(&out, "for (")?;
    Ok(())
}

// --- Declarations and types --------------------------------------------------------------

#[test]
fn scalar_variable_declarations() -> TestResult {
    assert_lossless(
        "int a; unsigned int b; char c; unsigned char d; short e; unsigned short f; \
         long g; unsigned long h; float i; double j; _Bool k;",
    )
}

#[test]
fn qualified_and_pointer_types() -> TestResult {
    assert_lossless(
        "const int a; volatile int b; const volatile int c; int *p; const int *q; \
         int *const r; int **pp; char *const *s;",
    )
}

#[test]
fn array_and_function_pointer_types() -> TestResult {
    assert_lossless("int a[3]; int m[2][4]; int (*fp)(int, int); int (*pa)[5]; char *names[2];")
}

#[test]
fn nested_pointer_array_and_function_declarators() -> TestResult {
    assert_lossless(
        "int *(*g)(int); int (*matrix[3])[4]; int *(*fns[2])(void); \
         char *(*lookup)(const char *key);",
    )
}

#[test]
fn storage_classes_and_inline() -> TestResult {
    assert_lossless(
        "static int a; extern int b; _Thread_local int t; constexpr int c = 1; \
         static inline int f(void) { return 0; }",
    )
}

#[test]
fn block_scope_storage_classes() -> TestResult {
    assert_lossless(
        "int f(void) { auto int a = 1; register int r = 2; static int s = 3; extern int e; \
         return a + r + s; }",
    )
}

#[test]
fn restrict_qualified_pointers() -> TestResult {
    assert_lossless(
        "int *restrict p; const int *restrict q; \
         void f(int *restrict a, const char *restrict b) { ; }",
    )
}

#[test]
fn long_double_and_short_widths() -> TestResult {
    assert_lossless(
        "short s; unsigned short us; long l; unsigned long ul; \
         signed char sc; float fl; double db;",
    )
}

#[test]
fn typedefs() -> TestResult {
    assert_lossless("typedef int Int; typedef int *IntPtr; typedef int Array[4]; Int x;")
}

#[test]
fn function_prototypes_and_definitions() -> TestResult {
    assert_lossless(
        "int f(void); int g(int a, int b); int h(int, char); double k(double x, ...); \
         int main(void) { return 0; }",
    )
}

// --- Aggregates and enums ----------------------------------------------------------------

#[test]
fn struct_and_union_definitions() -> TestResult {
    assert_lossless(
        "struct Point { int x; int y; }; union U { int i; float f; }; \
         struct Point origin;",
    )
}

#[test]
fn struct_with_bitfields() -> TestResult {
    assert_lossless("struct Flags { unsigned int a : 1; unsigned int b : 3; int : 4; };")
}

#[test]
fn enum_definitions() -> TestResult {
    assert_lossless("enum Color { Red, Green, Blue }; enum E { A = 1, B = 5, C }; enum Color c;")
}

#[test]
fn typedef_of_struct() -> TestResult {
    assert_lossless("typedef struct Node { int v; } Node; Node n;")
}

// --- Statements --------------------------------------------------------------------------

#[test]
fn if_else_chains() -> TestResult {
    assert_lossless(
        "int f(int x) { if (x) return 1; if (x > 0) { return 2; } else { return 3; } return 0; }",
    )
}

#[test]
fn while_and_do_while_loops() -> TestResult {
    assert_lossless(
        "int f(int n) { while (n > 0) { n = n - 1; } do { n = n + 1; } while (n < 10); return n; }",
    )
}

#[test]
fn for_loops_with_all_clause_combinations() -> TestResult {
    assert_lossless(
        "int f(void) { int s = 0; for (int i = 0; i < 10; i++) s = s + i; \
         for (;;) break; for (int j = 0;;) { j++; break; } return s; }",
    )
}

#[test]
fn switch_with_cases_and_default() -> TestResult {
    assert_lossless(
        "int f(int x) { switch (x) { case 0: return 1; case 1: case 2: return 2; \
         default: return 3; } }",
    )
}

#[test]
fn labels_goto_break_continue() -> TestResult {
    assert_lossless(
        "int f(int n) { int i = 0; loop: if (i < n) { i++; goto loop; } \
         while (1) { if (i) break; else continue; } return i; }",
    )
}

#[test]
fn local_declarations_and_empty_statements() -> TestResult {
    assert_lossless("int f(void) { int a = 1; const int b = 2; int *p = &a; ; ; return a + b; }")
}

// --- Expressions -------------------------------------------------------------------------

#[test]
fn arithmetic_and_logical_operators() -> TestResult {
    assert_lossless(
        "int f(int a, int b) { return a + b - a * b / 2 % 3 + (a << 1) - (b >> 2) \
         + (a & b) + (a | b) + (a ^ b); }",
    )
}

#[test]
fn comparison_and_boolean_operators() -> TestResult {
    assert_lossless(
        "int f(int a, int b) { return (a < b) + (a <= b) + (a > b) + (a >= b) \
         + (a == b) + (a != b) + (a && b) + (a || b) + !a; }",
    )
}

#[test]
fn unary_and_increment_operators() -> TestResult {
    assert_lossless(
        "int f(int a) { int b = -a; b = +a; b = ~a; b = !a; ++b; --b; b++; b--; \
         int *p = &a; int c = *p; return b + c; }",
    )
}

#[test]
fn assignment_and_compound_assignment() -> TestResult {
    assert_lossless(
        "int f(int a) { a = 1; a += 2; a -= 3; a *= 4; a /= 5; a %= 6; a <<= 1; \
         a >>= 1; a &= 7; a |= 8; a ^= 9; return a; }",
    )
}

#[test]
fn ternary_comma_and_calls() -> TestResult {
    assert_lossless(
        "int g(int x) { return x; } \
         int f(int a) { int b = a > 0 ? a : -a; b = (a++, a + 1); return g(b) + g(a); }",
    )
}

#[test]
fn member_access_and_subscript() -> TestResult {
    assert_lossless(
        "struct P { int x; int y; }; \
         int f(struct P *p, struct P q, int *a) { return p->x + q.y + a[2] + p->y; }",
    )
}

#[test]
fn casts_and_sizeof() -> TestResult {
    assert_lossless(
        "int f(double d) { int a = (int) d; unsigned long s = sizeof(int); \
         unsigned long t = sizeof d; return a + (int) s + (int) t; }",
    )
}

#[test]
fn literals_of_every_kind() -> TestResult {
    assert_lossless(
        "int f(void) { int a = 42; int b = 0x1F; int c = 010; double d = 3.14; \
         char e = 'A'; char nl = '\\n'; const char *s = \"hello\"; return a + b + c; }",
    )
}

#[test]
fn string_concatenation() -> TestResult {
    assert_lossless("const char *s = \"foo\" \"bar\" \"baz\";")
}

// --- initializers (C99) ------------------------------------------------------------------

#[test]
fn scalar_and_aggregate_initializers() -> TestResult {
    assert_lossless("int a = 5; int v[3] = { 1, 2, 3 }; struct P { int x; int y; } p = { 1, 2 };")
}

#[test]
fn designated_initializers() -> TestResult {
    assert_lossless(
        "struct P { int x; int y; }; \
         struct P p = { .x = 1, .y = 2 }; int v[4] = { [0] = 1, [3] = 9 };",
    )
}

#[test]
fn nested_and_compound_literals() -> TestResult {
    assert_lossless(
        "struct P { int x; int y; }; \
         int grid[2][2] = { { 1, 2 }, { 3, 4 } }; \
         int f(void) { struct P q = (struct P){ .x = 7, .y = 8 }; return q.x; }",
    )
}

#[test]
fn rich_bridge_surface_round_trips() -> TestResult {
    assert_lossless(
        "typedef int Int; \
         struct P { int x; int y; }; union U { int i; float f; }; enum E { A = 1, B, C = 5 }; \
         static inline int g(int x) { return x; } \
         int f(struct P *p, struct P q, int *a, double d) { \
             int b = true; void *np = nullptr; int arr[4] = { [0] = 1, [3] = 9 }; \
             struct P r = (struct P){ .x = 7, .y = 8 }; \
             b = +b; b = ~b; b = !b; ++b; --b; b++; b--; \
             b = b * 2 / 3 % 4 + (b << 1) - (b >> 1); \
             b = (b < 1) + (b <= 2) + (b > 3) + (b >= 4) + (b == 5) + (b != 6); \
             b = (b & 7) ^ (b | 8); b = (b && 1) || 0; \
             b += 1; b -= 1; b *= 2; b /= 2; b %= 2; b <<= 1; b >>= 1; b &= 7; b |= 8; b ^= 9; \
             if (b) { b = p->x + q.y + a[2] + r.x + arr[3]; } else { b = (int)d; } \
             switch (b) { case 0: break; default: goto done; } \
             for (int i = 0; i < 3; i++) { continue; } \
             while (b) { b--; } do { b++; } while (b < 10); \
         done: return g(b ? b : 1) + (b++, b) + sizeof(int) + sizeof b \
             + alignof b + _Alignof(int) + _Generic(b, int: b, default: 0) + (int)np; \
         }",
    )
}

#[test]
fn integer_literal_types_survive_c_roundtrip() -> TestResult {
    for src in [
        "int f(void) { return 1U < -1; }",
        "int f(void) { return 0xffffffff == -1; }",
        "int f(void) { return _Generic(1U, unsigned: 1, int: 2, default: 0); }",
        "int f(void) { return _Generic(0xffffffff, int: 42, unsigned: 99, default: 0); }",
        "int f(void) { return _Generic(1L, long: 1, default: 2); }",
        "int f(void) { return _Generic(1UL, unsigned long: 1, default: 2); }",
        "int f(void) { return _Generic(1LL, long: 1, default: 2); }",
        "int f(void) { return _Generic(1ULL, unsigned long: 1, default: 2); }",
        "int f(void) { return _Generic(1L + 0xffffffff, long: 1, default: 2); }",
    ] {
        let first = lower_source(src)?;
        let emitted = raise(&first)?;
        let second = lower_source(&emitted)?;
        ensure(
            first.dump_root() == second.dump_root(),
            format!("literal round-trip changed HIR for `{src}` -> `{emitted}`"),
        )?;
        let res1 = stratum_hir::resolve(&first)?;
        let res2 = stratum_hir::resolve(&second)?;
        ensure(!res1.has_errors() && !res2.has_errors(), "resolve errors")?;
    }
    // Verify 1LL keeps its LL suffix under ILP32 so width does not shrink from 64 to 32 bits.
    let src_ilp32 = "int f(void) { return (int)sizeof(1LL); }";
    let mut map = SourceMap::new();
    let file = map.add_root("ilp32.c", src_ilp32)?;
    let mut interner = Interner::new();
    let lexed = lex(src_ilp32, file, &mut interner)?;
    let fin = finalize(&lexed.tokens, &mut interner);
    let parsed = parse(&fin.tokens, interner)?;
    let lowered = stratum_c_bridge::lower_with_data_model(
        &parsed.ast,
        stratum_c_bridge::CDataModel::ilp32(),
    )?;
    let raised_ilp32 = raise(&lowered.hir)?;
    require_contains(&raised_ilp32, "1LL")?;

    // Verify numeric high-byte string escapes round-trip preserving exact raw bytes.
    assert_lossless("char *s = \"\\xff\" \"a\";")?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies _Atomic(long), UTF-8 string literals, and C11 vs C23 empty parameter lists round-tripping"
)]
fn review_batch5_atomic_utf8_and_unprototyped_roundtrip() -> TestResult {
    // #1: `_Atomic(long)` preserves both atomicity and Long rank equivalently to `_Atomic long`.
    let hir_paren = lower_source(
        "int main(void) { _Atomic(long) x = 1; x++; return _Generic(x, long: 1, default: 2); }",
    )?;
    let hir_qual = lower_source(
        "int main(void) { _Atomic long x = 1; x++; return _Generic(x, long: 1, default: 2); }",
    )?;
    ensure(
        hir_paren.dump_root() == hir_qual.dump_root(),
        format!(
            "`_Atomic(long)` and `_Atomic long` must produce identical HIR:\nparen:\n{}\nqual:\n{}",
            hir_paren.dump_root(),
            hir_qual.dump_root()
        ),
    )?;

    // #5: Ordinary UTF-8 narrow string literals preserve exact UTF-8 bytes across raise + re-parse.
    for (src, want_bytes) in [
        (
            "int main(void) { return (int)sizeof(\"é\"); }",
            b"\xc3\xa9".as_slice(),
        ),
        (
            "int main(void) { return (int)sizeof(\"€\"); }",
            b"\xe2\x82\xac".as_slice(),
        ),
    ] {
        let h1 = lower_source(src)?;
        let raised = raise(&h1)?;
        let h2 = lower_source(&raised)?;
        let raised2 = raise(&h2)?;
        ensure(
            raised == raised2,
            format!("UTF-8 raise must be idempotent: `{raised}` vs `{raised2}`"),
        )?;
        let layout = Some(stratum_hir::ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: IntWidth::W32,
        });
        let r1 = stratum_hir::resolve_with_layout(&h1, layout)?;
        let r2 = stratum_hir::resolve_with_layout(&h2, layout)?;
        ensure(!r1.has_errors() && !r2.has_errors(), "resolve errors")?;
        let extract_str_bytes = |hir: &HirContext| -> Option<Vec<u8>> {
            for idx in 0..hir.node_count() {
                let id = stratum_arena::Id::from_raw(u32::try_from(idx).unwrap_or(0));
                if let HirNode::StringLiteral(sym) = *hir.node(id) {
                    return Some(hir.resolve_string_literal_bytes(id, sym).to_vec());
                }
            }
            None
        };
        ensure(
            extract_str_bytes(&h1).as_deref() == Some(want_bytes),
            format!("initial bytes mismatch for `{src}`"),
        )?;
        ensure(
            extract_str_bytes(&h2).as_deref() == Some(want_bytes),
            format!("re-parsed bytes mismatch for `{src}` -> `{raised}`"),
        )?;
        let want_len = u64::try_from(want_bytes.len() + 1).unwrap_or(0);
        for (label, hir, res) in [("initial", &h1, &r1), ("re-parsed", &h2, &r2)] {
            let mut found = false;
            for idx in 0..hir.node_count() {
                let id = stratum_arena::Id::from_raw(u32::try_from(idx).unwrap_or(0));
                if let HirNode::StringLiteral(_) = *hir.node(id)
                    && let Some(ty) = res.node_type(id)
                    && matches!(
                        res.ty(res.unqualified(ty)),
                        stratum_hir::ResolvedType::Array {
                            length: Some(len),
                            ..
                        } if *len == want_len
                    )
                {
                    found = true;
                    break;
                }
            }
            ensure(
                found,
                format!("{label} sizeof string literal != {want_len} for `{src}` -> `{raised}`"),
            )?;
        }
    }

    // #15: Unspecified parameter list `()` stays distinct from `(void)` in C11, while C23 treats
    // `()` as an empty `(void)` prototype.
    {
        let src = "int f(); int g(void);";
        let mut map = SourceMap::new();
        let file = map.add_root("c11.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        let lowered = lower(&parsed.ast)?;
        let raised_c11 = raise(&lowered.hir)?;
        require_contains(&raised_c11, "int f();")?;
        require_contains(&raised_c11, "int g(void);")?;
    }
    let h_c23 = lower_source("int f(); int g(void);")?;
    let raised_c23 = raise(&h_c23)?;
    require_contains(&raised_c23, "int f(void);")?;
    Ok(())
}

#[test]
fn review2_c_bridge_regressions() -> TestResult {
    // #4: `long double` keeps its source rank across lowering and raising.
    let ld_hir = lower_source(
        "long double g = 1.0L; \
         int main(void) { return _Generic(1.0L, double: 1, long double: 2, default: 3); }",
    )?;
    let ld_raised = raise(&ld_hir)?;
    require_contains(&ld_raised, "long double")?;
    let ld_re = lower_source(&ld_raised)?;
    ensure(
        raise(&ld_re)? == ld_raised,
        format!("long double round-trip not idempotent: `{ld_raised}`"),
    )?;

    // #5: Association qualifiers are retained during frontend `_Generic` matching.
    let q_hir = lower_source(
        "int main(void) { \
            const int x = 1; \
            return _Generic(1, const int: 1, default: 2) \
                 + _Generic(1, _Atomic(int): 1, default: 2) \
                 + _Generic(&x, int *: 1, const int *: 2, default: 3); \
         }",
    )?;
    let q_dump = q_hir.dump_root();
    ensure(
        q_dump.matches("generic-selection selected 1").count() == 3,
        format!("expected all 3 qualified _Generic selections to pick index 1:\n{q_dump}"),
    )?;

    // #6: Mixed arithmetic conditional and complex controlling expressions without `default`
    // do not fail in the frontend.
    for src in [
        "int f(int x) { return _Generic(x ? 1 : 1U, int: 1, unsigned: 2); }",
        "int f(int x) { return _Generic(x ? (void *)0 : &x, int *: 1, void *: 2); }",
        "int g(void); int f(void) { return _Generic(g(), int: 1, double: 2); }",
    ] {
        let _ = lower_source(src)?;
    }

    // #10: `_Thread_local` combined with `extern` or `static` round-trips cleanly.
    let tls_hir = lower_source(
        "extern _Thread_local int a; static _Thread_local int b = 5; _Thread_local int c = 6;",
    )?;
    let tls_raised = raise(&tls_hir)?;
    require_contains(&tls_raised, "extern _Thread_local int a;")?;
    require_contains(&tls_raised, "static _Thread_local int b = 5;")?;
    require_contains(&tls_raised, "_Thread_local int c = 6;")?;
    let tls_re = lower_source(&tls_raised)?;
    ensure(
        raise(&tls_re)? == tls_raised,
        format!("TLS round-trip not idempotent: `{tls_raised}`"),
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 C bridge lowering, raising, and _Generic regressions (R-22..R-26)"
)]
fn review_batch8_bridge_and_raising_regressions() -> TestResult {
    // R-24: `const _Atomic(int *) p;` must flatten qualifiers onto the pointer rather than
    // shifting `_Atomic` onto the pointee during raising, while `_Atomic(int *const) p;` is
    // rejected per ISO C11/C23 §6.7.2.4p3 (qualified type-name inside `_Atomic(...)`).
    let atom_hir = lower_source("const _Atomic(int *) p;")?;
    let atom_raised = raise(&atom_hir)?;
    ensure(
        atom_raised.contains("*const _Atomic") && !atom_raised.starts_with("_Atomic int"),
        format!("expected pointer-qualified atomic, got: `{atom_raised}`"),
    )?;
    let atom_re = lower_source(&atom_raised)?;
    ensure(
        raise(&atom_re)? == atom_raised,
        format!("atomic qualified pointer round-trip not idempotent: `{atom_raised}`"),
    )?;
    ensure(
        lower_source("_Atomic(int *const) p;").is_err(),
        "qualified type-name inside `_Atomic(int *const)` must be rejected per C11 §6.7.2.4p3",
    )?;

    // R-25: Combined `static constexpr` and `constexpr static` preserve both specifiers.
    let ce_hir = lower_source("static constexpr int N = 4; constexpr static int M = 5;")?;
    let ce_raised = raise(&ce_hir)?;
    require_contains(&ce_raised, "static constexpr int N = 4;")?;
    require_contains(&ce_raised, "static constexpr int M = 5;")?;
    let ce_re = lower_source(&ce_raised)?;
    ensure(
        raise(&ce_re)? == ce_raised,
        format!("static constexpr round-trip not idempotent: `{ce_raised}`"),
    )?;

    let lp64 = stratum_hir::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-22: Comma-separated nested struct/enum fields emit one definition, and tagged non-member
    // inner structs do not add an unnamed field.
    let nested_hir = lower_source(
        "struct O1 { struct Inner { int x; } a, b; }; \
         struct O2 { struct { int x; } a, b; }; \
         struct O3 { enum { A = 1 } a, b; }; \
         struct O4 { struct Helper { int x; }; int y; };",
    )?;
    let nested_res = stratum_hir::resolve_with_layout(&nested_hir, Some(lp64))?;
    ensure(
        !nested_res.has_errors(),
        format!(
            "nested aggregate fields must resolve cleanly: {:?}",
            nested_res.diagnostics()
        ),
    )?;

    // R-23: Inline aggregate definitions in sizeof, compound literals, _Atomic, and params.
    let inline_hir = lower_source(
        "struct { char c; } prev; \
         typedef _Atomic(struct { int x; }) AS; \
         void fp(struct P { int x; } p) { (void)p.x; } \
         int main(void) { \
             return (int)sizeof(struct { int a; int b; }) \
                  + (int)sizeof(struct S { int a; int b; }) \
                  + ((struct { int x; int y; }){ 1, 2 }).y; \
         }",
    )?;
    let inline_res = stratum_hir::resolve_with_layout(&inline_hir, Some(lp64))?;
    ensure(
        !inline_res.has_errors(),
        format!(
            "inline aggregates must resolve cleanly: {:?}",
            inline_res.diagnostics()
        ),
    )?;

    // R-26: Frontend `_Generic` handles adjusted array params, distinct anonymous tags, enums,
    // incomplete/inferred array lengths, and unprototyped C11 functions cleanly.
    let gen_hir = lower_source(
        "typedef struct { int x; } A; \
         typedef struct { double y; } B; \
         enum E { EV = 1 }; \
         int f_arr(int a[4]) { return _Generic(&a, int **: 1, int (*)[4]: 2); } \
         int f_anon(A a) { return _Generic(a, B: 1, A: 2, default: 3); } \
         int f_enum(enum E e) { return _Generic(+e, int: 1) + _Generic(e, int: 1); } \
         int f_str(void) { int a[] = { 1, 2, 3 }; return _Generic(&\"hi\", char (*)[3]: 1) + _Generic(&a, int (*)[3]: 1); } \
         int f_inc(int (*p)[3]) { return _Generic(p, int (*)[]: 1); }",
    )?;
    let gen_res = stratum_hir::resolve_with_layout(&gen_hir, Some(lp64))?;
    ensure(
        !gen_res.has_errors(),
        format!(
            "_Generic programs must resolve cleanly: {:?}",
            gen_res.diagnostics()
        ),
    )?;
    // Unprototyped C11 function under Dialect::C11.
    {
        let c11_src = "int g(); int f_unproto(void) { return _Generic(&g, int (*)(int): 1); }";
        let mut map = SourceMap::new();
        let file = map.add_root("c11.c", c11_src)?;
        let mut interner = Interner::new();
        let lexed = lex(c11_src, file, &mut interner)?;
        let finalized = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C11,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &finalized.tokens,
            interner,
            stratum_c_lexer::Dialect::C11,
        )?;
        let lowered = lower(&parsed.ast)?;
        ensure(
            !lowered.has_errors(),
            format!(
                "C11 unprototyped _Generic errors: {:?}",
                lowered.diagnostics
            ),
        )?;
        let res = stratum_hir::resolve_with_layout(&lowered.hir, Some(lp64))?;
        ensure(
            !res.has_errors(),
            format!(
                "C11 unprototyped _Generic sema errors: {:?}",
                res.diagnostics()
            ),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-6, R-7, R-8, R-9 C bridge lowering and raising regressions"
)]
fn review_batch9_c_bridge_regressions() -> TestResult {
    let lp64 = stratum_hir::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-6: `_Generic` on `?:` with narrow integer arms promotes to `int`.
    let cond_hir = lower_source(
        "int f(int c, short a, short b) { \
             return _Generic(c ? a : b, int: 1) + _Generic(c ? a : b, int: 10, short: 20); \
         }",
    )?;
    let cond_res = stratum_hir::resolve_with_layout(&cond_hir, Some(lp64))?;
    ensure(
        !cond_res.has_errors(),
        format!(
            "R-6 ternary narrow integer _Generic failed: {:?}",
            cond_res.diagnostics()
        ),
    )?;
    let cond_dump = cond_hir.dump_root();
    ensure(
        cond_dump.matches("generic-selection selected 0").count() == 2,
        format!("R-6 expected both _Generic selections to pick `int` (index 0):\n{cond_dump}"),
    )?;

    // R-7: Shadowing typedef or struct tag in inner scope must not corrupt outer `_Generic` types.
    let shadow_hir = lower_source(
        "typedef int T; \
         int f_td(T a) { typedef double T; return _Generic(a, int: 1); } \
         int f_td2(void) { typedef T U; typedef double T; U x = 0; return _Generic(x, int: 1); } \
         struct S { int x; }; \
         int f_tag(struct S outer) { \
             struct S { double y; }; \
             return _Generic(outer, struct S: 1, default: 2); \
         }",
    )?;
    let shadow_res = stratum_hir::resolve_with_layout(&shadow_hir, Some(lp64))?;
    ensure(
        !shadow_res.has_errors(),
        format!(
            "R-7 shadowed typedef/tag _Generic failed: {:?}",
            shadow_res.diagnostics()
        ),
    )?;
    // Verify `f_tag` resolved `_Generic(outer, struct S: 1, default: 2)` to `default` (index 1).
    let mut found_tag_generic = false;
    if let Some(root) = shadow_hir.root()
        && let HirNode::Module(items) = shadow_hir.node(root)
    {
        for &item in items {
            if let HirNode::Function {
                name,
                body: Some(body),
                ..
            } = shadow_hir.node(item)
                && shadow_hir.resolve(*name).ok() == Some("f_tag")
                && let HirNode::Block(stmts) = shadow_hir.node(*body)
            {
                for &stmt in stmts {
                    if let HirNode::Return(Some(expr)) = shadow_hir.node(stmt) {
                        ensure(
                            shadow_res.generic_selection(*expr) == Some(1),
                            format!(
                                "R-7 expected f_tag _Generic to select default (1), got {:?}",
                                shadow_res.generic_selection(*expr)
                            ),
                        )?;
                        found_tag_generic = true;
                    }
                }
            }
        }
    }
    ensure(found_tag_generic, "R-7 did not find f_tag _Generic node")?;

    // R-8: Hoisted inline definitions inside struct fields and function return types preserve source order.
    let order_hir = lower_source(
        "struct Outer { \
             int a[sizeof(struct A { int x; })]; \
             struct B { struct A inner; } b; \
         }; \
         _Atomic(struct S { int a; }) fn_order(struct T { struct S s; } t) { return t.s; }",
    )?;
    let order_res = stratum_hir::resolve_with_layout(&order_hir, Some(lp64))?;
    ensure(
        !order_res.has_errors(),
        format!(
            "R-8 hoisted inline record ordering failed: {:?}",
            order_res.diagnostics()
        ),
    )?;

    // R-9: Anonymous struct/union members raise as tagless inline members and survive round-trip.
    let anon_src = "struct Outer { union { int x; float y; }; int z; }; \
         int f(struct Outer o) { return o.x + o.z; }";
    let anon_hir = lower_source(anon_src)?;
    let anon_raised = raise(&anon_hir)?;
    ensure(
        anon_raised.contains("union { int x; float y; };") && !anon_raised.contains("__c_anon"),
        format!("R-9 expected inline anonymous union member, got: `{anon_raised}`"),
    )?;
    let anon_re = lower_source(&anon_raised)?;
    let anon_re_res = stratum_hir::resolve_with_layout(&anon_re, Some(lp64))?;
    ensure(
        !anon_re_res.has_errors(),
        format!(
            "R-9 re-lowered anonymous member failed sema: {:?}\nraised: {anon_raised}",
            anon_re_res.diagnostics()
        ),
    )?;
    ensure(
        raise(&anon_re)? == anon_raised,
        format!("R-9 anonymous member round-trip not idempotent:\n{anon_raised}"),
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 4 bridge lowering and raising regressions for function scope sharing, func-type anon records, hoisted non-member decls, and 64-bit wchar"
)]
fn review_batch2_round4_bridge_regressions() -> TestResult {
    let lp64 = stratum_hir::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-2: Function parameter scope is shared with the outermost function body (ISO C11 §6.2.1p4),
    // and nested enums inside parameter records keep unmangled enumerator names.
    {
        let valid_shared = "int f(struct S *p) { struct S { int x; }; return p->x; }";
        let h_ok = lower_source(valid_shared)?;
        let r_ok = stratum_hir::resolve_with_layout(&h_ok, Some(lp64))?;
        ensure(
            !r_ok.has_errors(),
            format!(
                "R-2 valid parameter/body shared tag failed sema: {:?}",
                r_ok.diagnostics()
            ),
        )?;

        // Inner nested compound statement still introduces a child scope for shadowing.
        let valid_shadow =
            "int f(struct S { int a; } s) { { struct S { double b; }; } return s.a; }";
        let h_sh = lower_source(valid_shadow)?;
        let r_sh = stratum_hir::resolve_with_layout(&h_sh, Some(lp64))?;
        ensure(
            !r_sh.has_errors(),
            format!(
                "R-2 inner block shadowing failed sema: {:?}",
                r_sh.diagnostics()
            ),
        )?;

        for bad_src in [
            "int f(int x) { int y = (int)sizeof(enum { x = 20 }) + x; return y; }",
            "int f(struct S { int a; } s) { return (int)sizeof(struct S { double b; }); }",
            "int f(struct S { enum { A = 1 } e; } s) { int A = 2; return A; }",
        ] {
            let h_bad = lower_source(bad_src)?;
            let r_bad = stratum_hir::resolve_with_layout(&h_bad, Some(lp64))?;
            ensure(
                r_bad.has_errors(),
                format!("R-2 same-scope redeclaration must fail HIR sema: `{bad_src}`"),
            )?;
        }
    }

    // R-3: Anonymous struct/union members inside function-type parameter structs and prototype
    // scope isolation survive raising and re-lowering without turning into empty structs.
    {
        let fp_anon = "typedef void (*F)(struct A { union { int x; float y; }; } a);";
        let h1 = lower_source(fp_anon)?;
        let raised1 = raise(&h1)?;
        ensure(
            raised1.contains("union { int x; float y; };") && !raised1.contains("__c_anon"),
            format!("R-3 expected inline tagless union in func-type param, got: `{raised1}`"),
        )?;
        let h2 = lower_source(&raised1)?;
        let r2 = stratum_hir::resolve_with_layout(&h2, Some(lp64))?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-3 re-lowered func-type anon union failed sema: {:?}\nraised: {raised1}",
                r2.diagnostics()
            ),
        )?;
        let raised2 = raise(&h2)?;
        ensure(
            raised2.contains("union { int x; float y; };") && !raised2.contains("__c_anon"),
            format!(
                "R-3 re-raised func-type anon union must preserve inline union member, got:\n{raised2}"
            ),
        )?;
        // Verify the re-lowered `struct __c_tag_0_A` is NOT empty and retains its anonymous union.
        let mut saw_nonempty_outer = false;
        for (_, rec) in r2.records() {
            if rec.kind == RecordKind::Struct && !rec.fields.is_empty() {
                saw_nonempty_outer = true;
            }
        }
        ensure(
            saw_nonempty_outer,
            format!("R-3 re-lowered func-type parameter struct must not be empty:\n{raised1}"),
        )?;

        // Return type must resolve in outer scope without being shadowed by parameter tags.
        let ret_iso = "struct A { union { int x; float y; }; }; \
                       struct A f(struct A { int z; } p);";
        let h_iso = lower_source(ret_iso)?;
        let r_iso = raise(&h_iso)?;
        ensure(
            r_iso.contains("struct A { union { int x; float y; }; };"),
            format!("R-3 return type scope leaked from parameter: `{r_iso}`"),
        )?;
        let h_iso2 = lower_source(&r_iso)?;
        let sema_iso2 = stratum_hir::resolve_with_layout(&h_iso2, Some(lp64))?;
        ensure(
            !sema_iso2.has_errors(),
            format!(
                "R-3 re-lowered ret_iso failed sema: {:?}",
                sema_iso2.diagnostics()
            ),
        )?;
    }

    // R-4: Unconsumed hoisted non-member definitions (enum / struct / union / forward decl) inside
    // hoisted records are preserved on C->HIR->C round-trip.
    {
        for src in [
            "int f(void) { int n = (int)sizeof(struct A { enum { K = 42 }; int x; }) + K; return n; }",
            "int f(struct A { enum { K = 42 }; int x; } a) { return a.x + K; }",
            "int f(void) { int n = (int)sizeof(struct A { struct Helper { int y; }; int x; }); struct Helper h = { 1 }; return n + h.y; }",
            "int f(void) { int n = (int)sizeof(struct A { struct C { enum { M = 10 }; int c; } first; enum { K = M }; int y[K]; }) + K; return n; }",
            "typedef void (*F)(struct A { enum { K = 42 }; int x; } a);",
            "int f(void) { int n = (int)sizeof(struct A { struct Helper { int y; }; struct Helper h; int x; }); return n; }",
        ] {
            let h1 = lower_source(src)?;
            let r1 = stratum_hir::resolve_with_layout(&h1, Some(lp64))?;
            ensure(
                !r1.has_errors(),
                format!(
                    "R-4 initial lowering failed sema for `{src}`: {:?}",
                    r1.diagnostics()
                ),
            )?;
            let raised = raise(&h1)?;
            let h2 = lower_source(&raised)?;
            let r2 = stratum_hir::resolve_with_layout(&h2, Some(lp64))?;
            ensure(
                !r2.has_errors(),
                format!(
                    "R-4 raised C failed sema for `{src}`:\nraised: `{raised}`\ndiags: {:?}",
                    r2.diagnostics()
                ),
            )?;
        }
    }

    // R-5: 64-bit `wchar_t` in `CDataModel` must not panic or reject `L'A'` during lowering.
    {
        let mut wide64_dm = stratum_c_bridge::CDataModel::lp64();
        wide64_dm.int_width = IntWidth::W64;
        let mut map = SourceMap::new();
        let file = map.add_root("w64.c", "int x = L'A';")?;
        let mut interner = Interner::new();
        let lexed = lex("int x = L'A';", file, &mut interner)?;
        let finalized = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&finalized.tokens, interner)?;
        let res = stratum_c_bridge::lower_with_data_model(&parsed.ast, wide64_dm)?;
        ensure(
            !res.has_errors(),
            format!("R-5 64-bit wchar_t lowering failed: {:?}", res.diagnostics),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch2_round5_bridge_regressions() -> TestResult {
    // R-5: `typedef`-typed function declarations (including chained typedefs) lower to
    // `HirNode::Function` and round-trip cleanly.
    for src in [
        "typedef int F(int); F foo; int foo(int x) { return x + 1; }",
        "typedef int F(int); typedef F G; G foo; int main(void) { return foo(41); }",
        "typedef int VF(int, ...); VF vf;",
        "typedef int UF(); UF uf;",
    ] {
        let h1 = lower_source(src)?;
        let r1 = stratum_hir::resolve(&h1)?;
        ensure(
            !r1.has_errors(),
            format!("R-5 sema errors for `{src}`: {:?}", r1.diagnostics()),
        )?;
        let raised = raise(&h1)?;
        let h2 = lower_source(&raised)?;
        let r2 = stratum_hir::resolve(&h2)?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-5 raised C failed sema for `{src}`:\nraised:\n{raised}\ndiags: {:?}",
                r2.diagnostics()
            ),
        )?;
    }

    // R-6: Anonymous `struct`/`union`/`enum` declarations with single or multiple declarators
    // must raise to syntactically valid, semantically equivalent C.
    for src in [
        "struct { int x; } a = { 1 };",
        "struct { int x; } a; int f(void) { return a.x; }",
        "typedef struct { int x; } S; S v = { 7 };",
        "enum { A = 1, B = 2 } e = A; int g(void) { return e + B; }",
        "union { int a; double b; } u = { 3 };",
        "struct { int x; } a = { 1 }, b = { 2 }; int f(void) { a = b; return a.x; }",
        "typedef struct { int x; } S, *SP; int f(S *p) { SP q = p; return q->x; }",
        "enum { E1 = 1, E2 = 2 } e1 = E1, e2 = E2;",
        "int f(void) { struct { int x; } local = { 5 }; return local.x; }",
        "int f(void) { int s = 0; for (struct { int x; } it = { 0 }; it.x < 3; it.x++) s += it.x; return s; }",
        "struct { int x; } a = { 1 }; struct { int y; } b = { 2 }; int f(void) { return a.x + b.y; }",
    ] {
        let h1 = lower_source(src)?;
        let r1 = stratum_hir::resolve(&h1)?;
        ensure(
            !r1.has_errors(),
            format!(
                "R-6 original sema failed for `{src}`: {:?}",
                r1.diagnostics()
            ),
        )?;
        let raised = raise(&h1)?;
        let h2 = lower_source(&raised)?;
        let r2 = stratum_hir::resolve(&h2)?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-6 raised C failed re-parse/sema for `{src}`:\nraised:\n{raised}\ndiags: {:?}",
                r2.diagnostics()
            ),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch3_round4_bridge_regressions() -> TestResult {
    // R-12: Function prototype declarations (direct and via function typedef) must reject
    // initializers directly during C-to-HIR lowering.
    // R-13: `typedef` storage class on a function definition must be rejected directly during
    // C-to-HIR lowering.
    for bad in [
        "int f(void) = 0;",
        "int f(void) = undeclared_garbage;",
        "typedef int F(void); F f = 0;",
        "typedef int f(void) { return 42; }",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r12_r13.c", bad)?;
        let mut interner = Interner::new();
        let lexed = lex(bad, file, &mut interner)?;
        let fin = finalize(&lexed.tokens, &mut interner);
        let parsed = parse(&fin.tokens, interner)?;
        ensure(
            !parsed.has_errors(),
            format!(
                "unexpected parse error for `{bad}`: {:?}",
                parsed.diagnostics
            ),
        )?;
        let lowered = lower(&parsed.ast)?;
        ensure(
            lowered.has_errors(),
            format!("expected C lowering error for `{bad}`"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 2 C raising regressions R-1 (multi-declarator coalescing) and R-2 (LLP64 wide strings)"
)]
fn review_batch5_round2_bridge_raise_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_hir::{IntWidth, ResolveLayout, resolve_with_layout};

    let layout_64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    let lower_with = |src: &str, dialect: Dialect, dm: CDataModel| -> Result<HirContext, String> {
        let mut map = SourceMap::new();
        let file = map.add_root("r_b5_r2.c", src).map_err(|e| e.to_string())?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner).map_err(|e| e.to_string())?;
        let fin = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        let parsed =
            parse_with_dialect(&fin.tokens, interner, dialect).map_err(|e| e.to_string())?;
        if parsed.has_errors() {
            return Err(format!(
                "parse errors for `{src}`: {:?}",
                parsed.diagnostics
            ));
        }
        let lowered = lower_with_data_model(&parsed.ast, dm).map_err(|e| e.to_string())?;
        if lowered.has_errors() {
            return Err(format!(
                "lowering errors for `{src}`: {:?}",
                lowered.diagnostics
            ));
        }
        Ok(lowered.hir)
    };

    // R-1: Multi-declarator declarations where an earlier declarator shadows the specifier
    // typedef must coalesce cleanly on `C -> HIR -> C -> HIR` round-trips without changing types
    // or failing to parse.
    for (dialect, src) in [
        (
            Dialect::C11,
            "typedef int T; int f(void) { typedef T *T, U; _Static_assert(sizeof(U) == 4, \"U\"); _Static_assert(sizeof(T) == 8, \"T\"); return (int)sizeof(U); }",
        ),
        (
            Dialect::C11,
            "typedef int T; int f(void) { T T = 1, x = 2; return T + x; }",
        ),
        (
            Dialect::C11,
            "typedef int T; int f(void) { int s = 0; for (T T = 0, x = 2; T < x; T++) s += T; return s; }",
        ),
        (
            Dialect::C11,
            "typedef int F(int); int g(void) { F F, h; return 0; }",
        ),
        (
            Dialect::C11,
            "typedef int F(int); int g(void) { F F, *p; return 0; }",
        ),
        (
            Dialect::C11,
            "typedef int F(int); int g(void) { F *F, h; return 0; }",
        ),
        (
            Dialect::C23,
            "typedef int T; int f(void) { L: T T = 1, x = 2; return T + x; }",
        ),
    ] {
        let h1 = lower_with(src, dialect, CDataModel::lp64())?;
        let r1 = resolve_with_layout(&h1, Some(layout_64))?;
        ensure(
            !r1.has_errors(),
            format!(
                "R-1 original sema failed for `{src}`: {:?}",
                r1.diagnostics()
            ),
        )?;
        let raised = raise(&h1)?;
        let h2 = lower_with(&raised, dialect, CDataModel::lp64())?;
        let r2 = resolve_with_layout(&h2, Some(layout_64))?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-1 raised C failed re-parse/sema for `{src}`:\nraised:\n{raised}\ndiags: {:?}",
                r2.diagnostics()
            ),
        )?;
    }

    // R-2: Wide string literals with unescaped non-BMP Unicode scalars under 16-bit `wchar_t`
    // (LLP64) must round-trip as unescaped characters so re-lowering preserves `!is_escape`,
    // while escaped out-of-range `\x1f600` remains rejected.
    {
        let src = "unsigned short s[] = L\"😀\"; _Static_assert(sizeof(s) == 6, \"surrogate pair + NUL\");";
        let h1 = lower_with(src, Dialect::C11, CDataModel::llp64())?;
        let r1 = resolve_with_layout(&h1, Some(layout_64))?;
        ensure(
            !r1.has_errors(),
            format!("R-2 original LLP64 sema failed: {:?}", r1.diagnostics()),
        )?;
        let raised = raise(&h1)?;
        ensure(
            raised.contains("L\"😀\""),
            format!("R-2 expected unescaped wide string in raised C, got:\n{raised}"),
        )?;
        let h2 = lower_with(&raised, Dialect::C11, CDataModel::llp64())?;
        let r2 = resolve_with_layout(&h2, Some(layout_64))?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-2 raised LLP64 C failed re-parse/sema:\nraised:\n{raised}\ndiags: {:?}",
                r2.diagnostics()
            ),
        )?;

        let bad_esc = "unsigned short s[] = L\"\\x1f600\";";
        let h_bad = lower_with(bad_esc, Dialect::C11, CDataModel::llp64())?;
        let r_bad1 = resolve_with_layout(&h_bad, Some(layout_64))?;
        ensure(
            r_bad1.has_errors(),
            "R-2 escaped L\"\\x1f600\" must fail LLP64 sema",
        )?;
        let raised_bad = raise(&h_bad)?;
        let h_bad2 = lower_with(&raised_bad, Dialect::C11, CDataModel::llp64())?;
        let r_bad2 = resolve_with_layout(&h_bad2, Some(layout_64))?;
        ensure(
            r_bad2.has_errors(),
            format!("R-2 raised escaped wide string must still fail LLP64 sema:\n{raised_bad}"),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch5_round3_bridge_regressions() -> TestResult {
    use stratum_c_ast::{CAst, CNode, DeclSpecifiers, TypeSpecifier};
    use stratum_c_bridge::{CDataModel, lower_with_data_model, raise};
    use stratum_c_lexer::{Dialect, lex};
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_diagnostics::{FileId, SourceMap, Span};
    use stratum_hir::{IntWidth, ResolveLayout, resolve_with_layout};

    let layout_64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    let lower_c23 = |src: &str| -> TestResult<HirContext> {
        let mut map = SourceMap::new();
        let file = map.add_root("b5r3.c", src)?;
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner)?;
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        ensure(
            finalized.diagnostics.is_empty(),
            format!("finalize errors: {:?}", finalized.diagnostics),
        )?;
        let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse errors: {:?}", parsed.diagnostics),
        )?;
        let lowered = lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
        ensure(
            !lowered.has_errors(),
            format!("lower errors: {:?}", lowered.diagnostics),
        )?;
        Ok(lowered.hir)
    };

    // R-4: Multi-declarator coalescing stays contiguous when a later declarator hoists an inline
    // aggregate/enum definition so round-tripping preserves shadowing and element types.
    for src in [
        "typedef int T; void f(void) { typedef T *T, U[sizeof(struct S { int y; })]; _Static_assert(sizeof(U) == sizeof(int) * sizeof(struct S), \"U elem must be int\"); }",
        "typedef int T; int f(void) { T T = 1, x[sizeof(struct S { int y; })]; return T + (int)sizeof(x); }",
        "typedef int T; void f(void) { T T = 1, (*fp(int))[sizeof(struct S { int y; })]; (void)T; (void)fp; }",
        "typedef int T; int f(void) { T a[sizeof(struct S { int y; })], b[sizeof(struct S)]; return (int)(sizeof(a) + sizeof(b)); }",
    ] {
        let h1 = lower_c23(src)?;
        let r1 = resolve_with_layout(&h1, Some(layout_64))?;
        ensure(
            !r1.has_errors(),
            format!(
                "R-4 original sema failed for `{src}`: {:?}",
                r1.diagnostics()
            ),
        )?;
        let raised = raise(&h1)?;
        let h2 = lower_c23(&raised)?;
        let r2 = resolve_with_layout(&h2, Some(layout_64))?;
        ensure(
            !r2.has_errors(),
            format!(
                "R-4 raised C failed re-parse/sema:\noriginal:\n{src}\nraised:\n{raised}\ndiags: {:?}",
                r2.diagnostics()
            ),
        )?;
    }

    // R-7: Direct AST lowering rejects declaratorless non-tag declarations and unsupported type
    // specifiers even when `declarators.is_empty()`.
    for specs in [
        vec![TypeSpecifier::Int],
        vec![TypeSpecifier::Double, TypeSpecifier::Complex],
        vec![TypeSpecifier::Double, TypeSpecifier::Imaginary],
    ] {
        let mut ast = CAst::new();
        let s = Span::point(FileId::from_raw(0), 0);
        let decl = ast.alloc(
            CNode::Declaration {
                specifiers: DeclSpecifiers {
                    type_specifiers: specs,
                    ..DeclSpecifiers::default()
                },
                declarators: Vec::new(),
            },
            s,
        )?;
        let tu = ast.alloc(CNode::TranslationUnit(vec![decl]), s)?;
        ast.set_root(tu);
        let lowered = lower(&ast)?;
        ensure(
            lowered.has_errors(),
            "R-7 direct AST lowering must diagnose declaratorless non-tag / unsupported specifiers",
        )?;
    }

    Ok(())
}

fn resolve_c23_lp64(src: &str) -> TestResult<stratum_hir::ResolvedHir> {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};
    use stratum_c_lexer::{Dialect, lex};
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_diagnostics::SourceMap;
    use stratum_hir::{IntWidth, ResolveLayout, resolve_with_layout};

    let layout_64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let mut map = SourceMap::new();
    let file = map.add_root("b5r4.c", src)?;
    let mut interner = Interner::new();
    let lexed = lex(src, file, &mut interner)?;
    let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
    ensure(
        finalized.diagnostics.is_empty(),
        format!("finalize errors for `{src}`: {:?}", finalized.diagnostics),
    )?;
    let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C23)?;
    ensure(
        parsed.diagnostics.is_empty(),
        format!("parse errors for `{src}`: {:?}", parsed.diagnostics),
    )?;
    let lowered = lower_with_data_model(&parsed.ast, CDataModel::lp64())?;
    ensure(
        !lowered.has_errors(),
        format!("lower errors for `{src}`: {:?}", lowered.diagnostics),
    )?;
    Ok(resolve_with_layout(&lowered.hir, Some(layout_64))?)
}

#[test]
fn review_batch5_round4_c23_string_init_regressions() -> TestResult {
    // R-3: Excess-length string literal initializers across C23 syntax forms.
    for bad_constexpr in [
        "constexpr char s[3] = \"abcd\";",
        "constexpr char s[3] = { \"abcd\" };",
        "constexpr struct S { char s[2]; } x = { \"hello\" };",
        "constexpr struct S { char s[2]; } x = { .s = \"hello\" };",
        "constexpr char a[2][3] = { \"abcd\", \"ef\" };",
        "constexpr char a[2][3] = { [0] = \"abcd\" };",
        "typedef int wchar_t; constexpr wchar_t w[2] = L\"abc\";",
        "constexpr char s[0] = \"a\";",
    ] {
        let r = resolve_c23_lp64(bad_constexpr)?;
        ensure(
            r.has_errors(),
            format!(
                "R-3 expected error for `{bad_constexpr}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }
    for warn_non_constexpr in [
        "char s[3] = \"abcd\";",
        "char s[3] = { \"abcd\" };",
        "struct S { char s[2]; } x = { \"hello\" };",
        "struct S { char s[2]; } x = { .s = \"hello\" };",
        "char a[2][3] = { \"abcd\", \"ef\" };",
        "typedef int wchar_t; wchar_t w[2] = L\"abc\";",
        "char s[0] = \"a\";",
    ] {
        let r = resolve_c23_lp64(warn_non_constexpr)?;
        ensure(
            !r.has_errors() && !r.diagnostics().is_empty(),
            format!(
                "R-3 expected warning (no error) for `{warn_non_constexpr}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }
    for exact_fit_ok in [
        "char s[4] = \"abcd\";",
        "constexpr char s[4] = \"abcd\";",
        "constexpr char s[4] = { \"abcd\" };",
        "constexpr struct S { char s[5]; } x = { \"hello\" };",
        "typedef int wchar_t; constexpr wchar_t w[3] = L\"abc\";",
        "char s[0] = \"\";",
    ] {
        let r = resolve_c23_lp64(exact_fit_ok)?;
        ensure(
            !r.has_errors() && r.diagnostics().is_empty(),
            format!(
                "R-3 expected 0 diagnostics for `{exact_fit_ok}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }
    Ok(())
}

#[test]
fn review_batch5_round4_c23_nullptr_ternary_regressions() -> TestResult {
    // R-4: C23 `nullptr_t` in ternary expressions.
    for bad_nullptr in [
        "void f(int c) { (void)(c ? nullptr : 1); }",
        "void f(int c) { (void)(c ? 1 : nullptr); }",
        "void f(int c) { int x = (c ? nullptr : 0); (void)x; }",
        "void f(int c) { int x = (c ? 0 : nullptr); (void)x; }",
        "void f(int c) { (void)(int)(c ? nullptr : 0); }",
        "void f(int c) { (void)(int)(c ? 0 : nullptr); }",
        "void f(int c, int *p) { (void)((c ? nullptr : 0) < p); }",
        "void f(int c, int c2) { (void)(c ? (c2 ? nullptr : 0) : 1); }",
    ] {
        let r = resolve_c23_lp64(bad_nullptr)?;
        ensure(
            r.has_errors(),
            format!(
                "R-4 expected error for `{bad_nullptr}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }
    for ok_nullptr in [
        "int f(int c, int c2, int *p) { return *(c ? (c2 ? nullptr : 0) : p); }",
        "int f(int c, int c2, long *lp) { return _Generic(c ? (c2 ? nullptr : 0) : lp, long *: 1, void *: 2); }",
        "int f(int c) { return (int)(c ? nullptr : (void *)0); }",
        "int f(int c) { return *(c ? nullptr : (int *)0); }",
        "bool f(int c) { return (c ? nullptr : 0); }",
        "int *f(int c) { return (c ? nullptr : 0); }",
    ] {
        let r = resolve_c23_lp64(ok_nullptr)?;
        ensure(
            !r.has_errors(),
            format!(
                "R-4 expected ok for `{ok_nullptr}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 5 frontend/bridge/HIR regressions R-1 through R-5"
)]
fn review_batch5_round5_frontend_and_hir_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};
    use stratum_c_lexer::{Dialect, lex};
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_hir::{IntWidth, ResolveLayout, resolve, resolve_with_layout};

    let parse_and_lower = |src: &str, dialect: Dialect, dm: CDataModel| -> TestResult<_> {
        let mut interner = Interner::new();
        let lexed = lex(src, FileId::from_raw(0), &mut interner)?;
        let fin = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        ensure(
            fin.diagnostics.is_empty(),
            format!("finalize failed for `{src}`: {:?}", fin.diagnostics),
        )?;
        let parsed = parse_with_dialect(&fin.tokens, interner, dialect)?;
        ensure(
            parsed.diagnostics.is_empty(),
            format!("parse failed for `{src}`: {:?}", parsed.diagnostics),
        )?;
        Ok(lower_with_data_model(&parsed.ast, dm)?)
    };

    let lp64_layout = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-1: C23 `nullptr` / `nullptr_t` must never match `void *` in `_Generic`.
    for bad_generic in [
        "int f(void) { return _Generic(nullptr, void *: 1); }",
        "int f(int c) { return _Generic(c ? nullptr : nullptr, void *: 1); }",
        "int f(int c) { return _Generic(c ? nullptr : 0, void *: 1); }",
        "int f(int c) { return _Generic(c ? nullptr : (1 - 1), void *: 1); }",
    ] {
        let lowered = parse_and_lower(bad_generic, Dialect::C23, CDataModel::lp64())?;
        let resolved = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            lowered.has_errors() || resolved.has_errors(),
            format!("R-1 expected `_Generic` no-match error for `{bad_generic}`"),
        )?;
    }
    for (src, expect_default) in [
        (
            "int f(void) { return _Generic(nullptr, void *: 1, default: 2); }",
            true,
        ),
        (
            "int f(int c) { return _Generic(c ? nullptr : nullptr, void *: 1, default: 2); }",
            true,
        ),
        (
            "int f(int c) { return _Generic(c ? nullptr : 0, void *: 1, default: 2); }",
            true,
        ),
        (
            "int f(int c) { return _Generic(c ? nullptr : (1 - 1), void *: 1, default: 2); }",
            true,
        ),
        (
            "int f(int c) { return _Generic(c ? nullptr : (void *)0, void *: 1, default: 2); }",
            false,
        ),
    ] {
        let lowered = parse_and_lower(src, Dialect::C23, CDataModel::lp64())?;
        ensure(
            !lowered.has_errors(),
            format!(
                "R-1 unexpected bridge errors for `{src}`: {:?}",
                lowered.diagnostics
            ),
        )?;
        let resolved = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-1 unexpected HIR errors for `{src}`: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let expected_idx = usize::from(expect_default);
        let mut found = false;
        for raw in 0..u32::try_from(lowered.hir.node_count()).unwrap_or(0) {
            let nid = HirNodeId::from_raw(raw);
            if matches!(lowered.hir.node(nid), HirNode::GenericSelection { .. }) {
                found = true;
                ensure(
                    resolved.generic_selection(nid) == Some(expected_idx),
                    format!(
                        "R-1 `{src}` selected {:?}, expected Some({expected_idx})",
                        resolved.generic_selection(nid)
                    ),
                )?;
            }
        }
        ensure(found, format!("R-1 missing GenericSelection in `{src}`"))?;
    }

    // R-2: Unary `*` must reject `nullptr` / `nullptr_t` even under `&*` or unevaluated `_Generic`.
    for bad_deref in [
        "void f(void) { void *p = &*nullptr; (void)p; }",
        "int f(void) { return (int)(&*nullptr); }",
        "int f(void) { return _Generic(*nullptr, default: 1); }",
        "void f(int c) { void *p = &*(c ? nullptr : 0); (void)p; }",
        "void f(void) { void *p = &*(1, nullptr); (void)p; }",
    ] {
        let r = resolve_c23_lp64(bad_deref)?;
        ensure(
            r.has_errors(),
            format!("R-2 expected dereference error for `{bad_deref}`"),
        )?;
    }
    for ok_deref in [
        "void *f(void) { return &*(void *)nullptr; }",
        "int *f(void) { return &*(int *)nullptr; }",
    ] {
        let r = resolve_c23_lp64(ok_deref)?;
        ensure(
            !r.has_errors(),
            format!(
                "R-2 expected ok for `{ok_deref}`, got {:?}",
                r.diagnostics()
            ),
        )?;
    }

    // R-3: C23 `u8"..."` has type `unsigned char[N]`, while C11/C17 `u8"..."` has type `char[N]`.
    {
        let u8_src = "\
            int f(void) { return _Generic(u8\"hi\", unsigned char *: 1, char *: 2); }
            char a[] = u8\"hi\";
            signed char b[] = u8\"hi\";
            unsigned char c[] = u8\"hi\";
        ";
        let c23_lowered = parse_and_lower(u8_src, Dialect::C23, CDataModel::lp64())?;
        ensure(!c23_lowered.has_errors(), "R-3 C23 u8 lowering failed")?;
        let c23_res = resolve_with_layout(&c23_lowered.hir, Some(lp64_layout))?;
        ensure(!c23_res.has_errors(), "R-3 C23 u8 resolve failed")?;

        let mut c11_dm = CDataModel::lp64();
        c11_dm.utf8_string_unsigned = false;
        let c11_lowered = parse_and_lower(u8_src, Dialect::C11, c11_dm)?;
        ensure(!c11_lowered.has_errors(), "R-3 C11 u8 lowering failed")?;
        let c11_res = resolve_with_layout(&c11_lowered.hir, Some(lp64_layout))?;
        ensure(!c11_res.has_errors(), "R-3 C11 u8 resolve failed")?;

        for (label, hir, res, expected_idx) in [
            ("C23", &c23_lowered.hir, &c23_res, 0_usize),
            ("C11", &c11_lowered.hir, &c11_res, 1_usize),
        ] {
            let mut found = false;
            for raw in 0..u32::try_from(hir.node_count()).unwrap_or(0) {
                let nid = HirNodeId::from_raw(raw);
                if matches!(hir.node(nid), HirNode::GenericSelection { .. }) {
                    found = true;
                    ensure(
                        res.generic_selection(nid) == Some(expected_idx),
                        format!(
                            "R-3 {label} u8 _Generic selected {:?}, expected Some({expected_idx})",
                            res.generic_selection(nid)
                        ),
                    )?;
                }
            }
            ensure(found, format!("R-3 {label} missing GenericSelection"))?;
        }
    }

    // R-4: Layout-free `StaticAddr` must not over-prove non-nullness across pointer casts or
    // incomplete/empty static records.
    for bad_const_addr in [
        "char g; struct Big { int pad[100]; int x; }; constexpr bool b = (&((struct Big *)&g)->x != nullptr);",
        "char g; constexpr bool b = (&(*(int (*)[100])&g)[50] != nullptr);",
        "struct Inc; extern struct Inc g; struct Big { int pad[100]; int x; }; constexpr bool b = (&((struct Big *)&g)->x != nullptr);",
        "struct Empty {}; struct Empty g; struct Big { int pad[100]; int x; }; constexpr bool b = (&((struct Big *)&g)->x != nullptr);",
        "char g; struct Big { int pad[100]; int x; }; constexpr void *vp = &g; constexpr struct Big *bp = vp; constexpr bool b = (&bp->x != nullptr);",
    ] {
        let lowered = parse_and_lower(bad_const_addr, Dialect::C23, CDataModel::lp64())?;
        let r_free = resolve(&lowered.hir)?;
        let r_lp64 = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            r_free.has_errors() && r_lp64.has_errors(),
            format!(
                "R-4 expected both layout-free and LP64 errors for `{bad_const_addr}` (free={:?}, lp64={:?})",
                r_free.diagnostics(),
                r_lp64.diagnostics()
            ),
        )?;
    }
    for ok_const_addr in [
        "struct S { int a; int b; }; struct S g; constexpr bool b1 = (&g.b != nullptr); constexpr bool b2 = ((void *)&g.b != nullptr); constexpr bool b3 = (&((const struct S *)&g)->b != nullptr);",
        "struct Inc; extern struct Inc g; constexpr bool b = (&g != nullptr);",
        "char g; struct Big { int pad[100]; int x; }; constexpr bool b = ((struct Big *)&g != nullptr);",
    ] {
        let lowered = parse_and_lower(ok_const_addr, Dialect::C23, CDataModel::lp64())?;
        let r_free = resolve(&lowered.hir)?;
        let r_lp64 = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !r_free.has_errors() && !r_lp64.has_errors(),
            format!(
                "R-4 expected valid `{ok_const_addr}` under both modes (free={:?}, lp64={:?})",
                r_free.diagnostics(),
                r_lp64.diagnostics()
            ),
        )?;
    }

    // R-5: Bare `*NULL` on array or function pointers must be rejected in constant expressions and
    // static initializers, while cancelled `&*(T *)0` remains valid.
    for bad_null_deref in [
        "static int *p = *((int (*)[4])0);",
        "constexpr int *p = *((int (*)[4])0);",
        "static int (*fp)(void) = *((int (*)(void))0);",
        "constexpr bool b = (*((int (*)[4])0) == nullptr);",
        "constexpr bool b = (*((int (*)(void))0) == nullptr);",
        "static int *p = *((int (*)[4])nullptr);",
    ] {
        let lowered = parse_and_lower(bad_null_deref, Dialect::C23, CDataModel::lp64())?;
        let r_free = resolve(&lowered.hir)?;
        let r_lp64 = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            r_free.has_errors() && r_lp64.has_errors(),
            format!(
                "R-5 expected error for bare `*NULL`: `{bad_null_deref}` (free={:?}, lp64={:?})",
                r_free.diagnostics(),
                r_lp64.diagnostics()
            ),
        )?;
    }
    for ok_addr in [
        "static int *p = &*(int *)0;",
        "static int (*ap)[4] = &*((int (*)[4])0);",
        "static int (*fp)(void) = &*((int (*)(void))0);",
        "static int g[4]; static int *p = *(&g); constexpr bool b = (*(&g) != nullptr);",
        "int foo(void); static int (*fp)(void) = *(&foo); constexpr bool b = (*(&foo) != nullptr);",
        "static int g[4]; constexpr int *p = (0 ? *((int (*)[4])0) : &g[0]);",
    ] {
        let lowered = parse_and_lower(ok_addr, Dialect::C23, CDataModel::lp64())?;
        let r_lp64 = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !r_lp64.has_errors(),
            format!(
                "R-5 expected valid `{ok_addr}`, got {:?}",
                r_lp64.diagnostics()
            ),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch6_round2_anon_decl_group_followed_by_single_use_anon_roundtrips() -> TestResult {
    let cases = [
        (
            "file-scope struct",
            "\
                struct { int a; } x = { 1 }, y = { 2 };
                struct { double b; } z = { 3.0 };
                int f(void) { return x.a + y.a + (int)z.b; }
            ",
            "struct { double b; } z = { 3.0 };",
        ),
        (
            "file-scope union",
            "\
                union { int a; char c; } u1 = { 1 }, u2 = { 2 };
                union { double b; } u3 = { 3.0 };
                int f(void) { return u1.a + u2.a + (int)u3.b; }
            ",
            "union { double b; } u3 = { 3.0 };",
        ),
        (
            "file-scope enum",
            "\
                enum { A = 1 } e1 = A, e2 = A;
                enum { B = 2 } e3 = B;
                int f(void) { return e1 + e2 + e3; }
            ",
            "enum { B = 2 } e3 = B;",
        ),
        (
            "file-scope typedef struct followed by single-use struct",
            "\
                typedef struct { int a; } T1, T2;
                struct { double b; } z = { 3.0 };
                int f(T1 x, T2 y) { return x.a + y.a + (int)z.b; }
            ",
            "struct { double b; } z = { 3.0 };",
        ),
        (
            "block-scope struct, union, and enum",
            "\
                int f(void) {
                    struct { int a; } x = { 1 }, y = { 2 };
                    struct { double b; } z = { 3.0 };
                    union { int p; char q; } u1 = { 4 }, u2 = { 5 };
                    union { double d; } u3 = { 6.0 };
                    enum { A = 1 } e1 = A, e2 = A;
                    enum { B = 2 } e3 = B;
                    return x.a + y.a + (int)z.b + u1.p + u2.p + (int)u3.d + e1 + e2 + e3;
                }
            ",
            "enum { B = 2 } e3 = B;",
        ),
    ];

    for (label, src, expected_inline) in cases {
        let hir1 = lower_source(src)?;
        let res1 = stratum_hir::resolve(&hir1)?;
        ensure(
            !res1.has_errors(),
            format!(
                "R-1 ({label}) pass-1 HIR resolve failed: {:?}",
                res1.diagnostics()
            ),
        )?;

        let raised1 = raise(&hir1)?;
        ensure(
            raised1.matches(expected_inline).count() == 1,
            format!(
                "R-1 ({label}) expected `{expected_inline}` exactly once in raised C:\n{raised1}"
            ),
        )?;
        ensure(
            !raised1.contains("struct { double b; } x")
                && !raised1.contains("union { double b; } u1")
                && !raised1.contains("enum { B = 2 } e1"),
            format!("R-1 ({label}) corrupted multi-declarator specifier:\n{raised1}"),
        )?;

        let hir2 = lower_source(&raised1)?;
        let res2 = stratum_hir::resolve(&hir2)?;
        ensure(
            !res2.has_errors(),
            format!(
                "R-1 ({label}) re-lowered HIR resolve failed: {:?}\nraised:\n{raised1}",
                res2.diagnostics()
            ),
        )?;
        let raised2 = raise(&hir2)?;
        ensure(
            raised2 == raised1,
            format!(
                "R-1 ({label}) raising not idempotent.\n--- raised1 ---\n{raised1}\n--- raised2 ---\n{raised2}"
            ),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch6_round4_r4_unicode_strings_and_static_assert_roundtrip() -> TestResult {
    let cases = [
        ("narrow UTF-8", "const char *s = \"café\";", "\"café\""),
        ("u8 non-BMP", "const char *s = u8\"a😀b\";", "u8\"a😀b\""),
        (
            "u16 non-BMP",
            "const unsigned short *s = u\"a😀b\";",
            "u\"a😀b\"",
        ),
        (
            "u16 BMP non-ASCII",
            "const unsigned short *s = u\"café\";",
            "u\"café\"",
        ),
        (
            "u32 non-BMP",
            "const unsigned int *s = U\"a😀b\";",
            "U\"a😀b\"",
        ),
        ("wide non-BMP", "const int *s = L\"a😀b\";", "L\"a😀b\""),
        (
            "static_assert UTF-8 message",
            "_Static_assert(1, \"café\");",
            "_Static_assert(1, \"café\");",
        ),
    ];

    for (label, src, expected_substr) in cases {
        let hir1 = lower_source(src)?;
        let raised1 = raise(&hir1)?;
        ensure(
            raised1.contains(expected_substr),
            format!("R-4 ({label}) raised C must contain `{expected_substr}`, got:\n{raised1}"),
        )?;
        let hir2 = lower_source(&raised1)?;
        let raised2 = raise(&hir2)?;
        ensure(
            hir1.dump_root() == hir2.dump_root(),
            format!(
                "R-4 ({label}) C->HIR->C->HIR dump mismatch:\n--- hir1 ---\n{}\n--- hir2 ---\n{}\n--- raised1 ---\n{raised1}",
                hir1.dump_root(),
                hir2.dump_root()
            ),
        )?;
        ensure(
            raised1 == raised2,
            format!("R-4 ({label}) raising not idempotent:\n{raised1}\nvs\n{raised2}"),
        )?;
    }

    // Verify `_Static_assert` message resolves to exact UTF-8 text `"café"` after round-trip.
    let sa_hir1 = lower_source("_Static_assert(1, \"café\");")?;
    let sa_raised = raise(&sa_hir1)?;
    let sa_hir2 = lower_source(&sa_raised)?;
    let mut found_msg = None;
    for idx in 0..sa_hir2.node_count() {
        let id = stratum_arena::Id::from_raw(u32::try_from(idx).unwrap_or(0));
        if let HirNode::StaticAssert {
            message: Some(sym), ..
        } = *sa_hir2.node(id)
        {
            found_msg = Some(sa_hir2.resolve(sym)?.to_string());
        }
    }
    ensure(
        found_msg.as_deref() == Some("café"),
        format!("R-4 _Static_assert message corrupted: {found_msg:?}"),
    )?;

    // Lone UTF-16 surrogate escape must also round-trip losslessly without dropping neighbors.
    assert_lossless("const unsigned short *s = u\"a\\xd800z\";")?;

    Ok(())
}

#[test]
fn review_batch6_round5_r4_declaratorless_anon_record_roundtrip() -> TestResult {
    let cases = [
        // File scope: all five R-4 counterexamples plus union & non-member-only variants.
        (
            "file: anon struct with nested anon enum",
            "struct { enum { K = 42 }; int x; }; int main(void) { return K; }",
        ),
        (
            "file: anon struct with nested tagged struct def",
            "struct { struct Inner { int a; }; int x; }; int f(struct Inner s) { return s.a; }",
        ),
        (
            "file: anon struct with nested forward tag",
            "struct { struct Fwd; int x; }; struct Fwd *p;",
        ),
        (
            "file: anon struct with inline enum field",
            "struct { enum { K = 42 } e; }; int main(void) { return K; }",
        ),
        (
            "file: nested anon struct carrying anon enum",
            "struct { struct { enum { K = 42 }; int y; }; int x; }; int main(void) { return K; }",
        ),
        (
            "file: anon union with nested anon enum",
            "union { enum { U = 7 }; int x; }; int main(void) { return U; }",
        ),
        (
            "file: anon struct with only non-member enum",
            "struct { enum { Z = 9 }; }; int main(void) { return Z; }",
        ),
        // Block scope: all five R-4 counterexamples.
        (
            "block: anon struct with nested anon enum",
            "int main(void) { struct { enum { K = 42 }; int x; }; return K; }",
        ),
        (
            "block: anon struct with nested tagged struct def",
            "int main(void) { struct { struct Inner { int a; }; int x; }; struct Inner s = { 3 }; return s.a; }",
        ),
        (
            "block: anon struct with nested forward tag",
            "int main(void) { struct { struct Fwd; int x; }; struct Fwd *p = 0; return p == 0; }",
        ),
        (
            "block: anon struct with inline enum field",
            "int main(void) { struct { enum { K = 42 } e; }; return K; }",
        ),
        (
            "block: nested anon struct carrying anon enum",
            "int main(void) { struct { struct { enum { K = 42 }; int y; }; int x; }; return K; }",
        ),
    ];

    for (label, src) in cases {
        let hir1 = lower_source(src)?;
        let res1 = stratum_hir::resolve(&hir1)?;
        ensure(
            !res1.has_errors(),
            format!(
                "R-4 ({label}) initial HIR resolve failed: {:?}",
                res1.diagnostics()
            ),
        )?;

        let raised1 = raise(&hir1)?;
        let hir2 = lower_source(&raised1)?;
        let res2 = stratum_hir::resolve(&hir2)?;
        ensure(
            !res2.has_errors(),
            format!(
                "R-4 ({label}) round-tripped HIR resolve failed:\n--- raised1 ---\n{raised1}\n--- diags ---\n{:?}",
                res2.diagnostics()
            ),
        )?;

        let raised2 = raise(&hir2)?;
        ensure(
            raised1 == raised2,
            format!(
                "R-4 ({label}) raising not idempotent:\n--- raised1 ---\n{raised1}\n--- raised2 ---\n{raised2}"
            ),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 round-2 C->HIR regressions for R-1 (_Generic inline decls), R-2 (nested function defs), R-3 (constexpr constraints), and R-4 (register array decay/address-of)"
)]
fn review_batch8_round2_r1_to_r4_c_to_hir_regressions() -> TestResult {
    use stratum_c_bridge::{CDataModel, lower_with_data_model};
    use stratum_c_lexer::Dialect;
    use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
    use stratum_hir::{ResolveLayout, resolve, resolve_with_layout};

    let parse_and_lower =
        |src: &str, dialect: Dialect| -> TestResult<stratum_c_bridge::LowerResult> {
            let mut map = SourceMap::new();
            let file = map.add_root("b8r2.c", src)?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)?;
            let fin = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
            ensure(
                fin.diagnostics.is_empty(),
                format!("finalize errors for `{src}`: {:?}", fin.diagnostics),
            )?;
            let parsed = parse_with_dialect(&fin.tokens, interner, dialect)?;
            ensure(
                parsed.diagnostics.is_empty(),
                format!("parse errors for `{src}`: {:?}", parsed.diagnostics),
            )?;
            Ok(lower_with_data_model(&parsed.ast, CDataModel::lp64())?)
        };

    let lp64_layout = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-1: `_Generic` whose controlling expression (or association) hoists inline definitions /
    // enumerators must not finalize against pre-lowering scopes.
    let r1_cases: &[(&str, &str, usize)] = &[
        (
            "shadowing enumerator only matching int",
            "double X = 1.0; int f(void) { return _Generic((sizeof(enum { X = 2 }), X), int: 1); }",
            0,
        ),
        (
            "shadowing enumerator with both int and double associations",
            "double X = 1.0; int f(void) { return _Generic((sizeof(enum { X = 2 }), X), double: 2, int: 1); }",
            1,
        ),
        (
            "outer X used before inline enum shadows X",
            "double X = 1.0; int f(void) { return _Generic(X + sizeof(enum { X = 2 }), int: 1, double: 2); }",
            1,
        ),
        (
            "inline struct shadows outer struct tag before association",
            "struct S { int a; }; int f(void) { struct S x = { 0 }; return _Generic((sizeof(struct S { double b; }), x), struct S: 1, default: 2); }",
            1,
        ),
    ];
    for &(label, src, expected_idx) in r1_cases {
        let lowered = parse_and_lower(src, Dialect::C23)?;
        ensure(
            !lowered.has_errors(),
            format!("R-1 ({label}) bridge failed: {:?}", lowered.diagnostics),
        )?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !res.has_errors(),
            format!("R-1 ({label}) HIR resolve failed: {:?}", res.diagnostics()),
        )?;
        let mut found = false;
        for raw in 0..u32::try_from(lowered.hir.node_count()).unwrap_or(0) {
            let nid = HirNodeId::from_raw(raw);
            if let HirNode::GenericSelection { selected, .. } = lowered.hir.node(nid) {
                found = true;
                ensure(
                    selected.is_none() && lowered.hir.is_generic_tentative(nid),
                    format!(
                        "R-1 ({label}) expected tentative GenericSelection with selected=None, got selected={selected:?}, tentative={}",
                        lowered.hir.is_generic_tentative(nid)
                    ),
                )?;
                ensure(
                    res.generic_selection(nid) == Some(expected_idx),
                    format!(
                        "R-1 ({label}) resolved selection {:?}, expected Some({expected_idx})",
                        res.generic_selection(nid)
                    ),
                )?;
            }
        }
        ensure(found, format!("R-1 ({label}) missing GenericSelection"))?;
    }

    // R-1 negative case: unmatched after inline enumerator shadowing must fail in HIR resolve.
    {
        let bad_r1 = "double X = 1.0; int f(void) { return _Generic((sizeof(enum { X = 2 }), X), double: 2); }";
        let lowered = parse_and_lower(bad_r1, Dialect::C23)?;
        ensure(
            !lowered.has_errors(),
            format!(
                "R-1 negative bridge should defer to HIR: {:?}",
                lowered.diagnostics
            ),
        )?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            res.has_errors(),
            "R-1 unmatched _Generic after shadowing enumerator must fail HIR resolve",
        )?;
    }

    // R-3: C23 `constexpr` prohibitions on variably modified, volatile, restrict, and _Atomic.
    for bad_ce in [
        "void f(int n) { constexpr int (*p)[n] = nullptr; }",
        "void f(int n) { constexpr int a[n] = { 0 }; }",
        "constexpr volatile int x = 1; int a[x];",
        "constexpr _Atomic int y = 2;",
        "constexpr int *restrict p = nullptr;",
        "constexpr int *volatile p = nullptr;",
        "struct S { volatile int v; _Atomic int a; }; constexpr struct S s = { 1, 2 };",
        "struct I { int *restrict p; }; struct O { struct I in; }; constexpr struct O o = { { nullptr } };",
        "union U { _Atomic int a; int b; }; constexpr union U u = { .b = 1 };",
        "constexpr volatile int arr[2] = { 1, 2 };",
    ] {
        let lowered = parse_and_lower(bad_ce, Dialect::C23)?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            res.has_errors(),
            format!("R-3 invalid constexpr must fail sema: `{bad_ce}`"),
        )?;
    }
    for ok_ce in [
        "constexpr volatile int *p = nullptr;",
        "constexpr const int *p = nullptr;",
        "struct Good { int x; volatile int *p; }; constexpr struct Good g = { 1, nullptr };",
        "void f(void) { constexpr int a[sizeof(int)] = { 0 }; }",
    ] {
        let lowered = parse_and_lower(ok_ce, Dialect::C23)?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !res.has_errors(),
            format!(
                "R-3 valid constexpr must pass sema: `{ok_ce}`, got {:?}",
                res.diagnostics()
            ),
        )?;
    }
    // Layout-free block-scope `constexpr` with unresolved `sizeof` bound must be rejected.
    {
        let lowered = parse_and_lower(
            "void f(void) { constexpr int (*p)[sizeof(int)] = nullptr; }",
            Dialect::C23,
        )?;
        let res = resolve(&lowered.hir)?;
        ensure(
            res.has_errors(),
            "R-3 layout-free block-scope constexpr with unresolved sizeof bound must fail sema",
        )?;
    }

    // R-4: `register` address-of prohibition via array subscripting and implicit array decay.
    for bad_reg in [
        "void f(void) { register int a[4]; int *p = &a[0]; }",
        "void f(void) { register int a[4]; int *p = &0[a]; }",
        "void f(void) { register struct S { int arr[4]; } s; int *p = &s.arr[0]; }",
        "void f(void) { register int a[4]; int *p = a; }",
        "void f(void) { register struct S { int arr[4]; } s; int *p = s.arr; }",
        "void f(void) { register int a[4]; int x = a[0]; }",
        "void f(void) { register int a[4]; int n = (int)sizeof(&a[0]); }",
        "void f(void) { register int a[4]; if (a) {} }",
    ] {
        let lowered = parse_and_lower(bad_reg, Dialect::C23)?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            res.has_errors(),
            format!("R-4 invalid register array use must fail sema: `{bad_reg}`"),
        )?;
    }
    for ok_reg in [
        "void f(void) { register int a[4]; int n = (int)sizeof(a); }",
        "void f(void) { register int a[4]; int n = (int)sizeof(a[0]); }",
        "void f(void) { register int a[4]; int n = (int)_Alignof(a); }",
        "void f(void) { register int a[4]; int x = _Generic(a, int *: 1, default: 2); }",
        "void f(register int a[4]) { int *p = a; int *q = &a[0]; }",
        "void f(int *src) { register int *p = src; int *q = &p[0]; int x = p[0]; }",
    ] {
        let lowered = parse_and_lower(ok_reg, Dialect::C23)?;
        let res = resolve_with_layout(&lowered.hir, Some(lp64_layout))?;
        ensure(
            !res.has_errors(),
            format!(
                "R-4 valid register use must pass sema: `{ok_reg}`, got {:?}",
                res.diagnostics()
            ),
        )?;
    }

    Ok(())
}

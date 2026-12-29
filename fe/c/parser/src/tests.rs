//! Unit tests for token finalisation and the parser.

use crate::alloc_prelude::*;
use crate::{finalize_with_dialect, parse_with_dialect};
use stratum_arena::Interner;
use stratum_c_ast::CAst;
use stratum_c_lexer::{Dialect, lex};
use stratum_diagnostics::SourceMap;

/// Parses `src` end-to-end and returns the resulting AST.
fn parse_src(src: &str) -> CAst {
    parse_src_with_dialect(src, Dialect::DEFAULT)
}

fn parse_src_with_dialect(src: &str, dialect: Dialect) -> CAst {
    let mut map = SourceMap::new();
    let file = map.add_root("t.c", src);
    let mut interner = Interner::new();
    let lexed = lex(src, file.unwrap(), &mut interner).unwrap();
    assert!(!lexed.has_errors(), "lex errors");
    let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
    assert!(finalized.diagnostics.is_empty(), "finalize errors");
    let result = parse_with_dialect(&finalized.tokens, interner, dialect).unwrap();
    assert!(
        !result.has_errors(),
        "parse errors: {:?}",
        result.diagnostics
    );
    result.ast
}

/// Parses `src` and renders its AST via the shared dumper for assertions.
fn dump_root(src: &str) -> String {
    parse_src(src).dump_root()
}

#[test]
fn empty_function() {
    assert_eq!(dump_root("int main(void) {}"), "(tu (fn main (block )))");
}

#[test]
fn return_statement() {
    assert_eq!(
        dump_root("int f() { return 0; }"),
        "(tu (fn f (block (return 0))))"
    );
}

#[test]
fn arithmetic_precedence() {
    assert_eq!(
        dump_root("int f() { return 1 + 2 * 3; }"),
        "(tu (fn f (block (return (Add 1 (Mul 2 3))))))"
    );
}

#[test]
fn assignment_is_right_associative() {
    assert_eq!(
        dump_root("int f() { a = b = c; }"),
        "(tu (fn f (block (expr (Assign a (Assign b c))))))"
    );
}

#[test]
fn local_declaration_with_init() {
    assert_eq!(
        dump_root("int f() { int x = 5; }"),
        "(tu (fn f (block (decl x=5))))"
    );
}

#[test]
fn if_else_statement() {
    assert_eq!(
        dump_root("int f() { if (a) return 1; else return 2; }"),
        "(tu (fn f (block (if a (return 1) (return 2)))))"
    );
}

#[test]
fn while_loop() {
    assert_eq!(
        dump_root("int f() { while (a) b; }"),
        "(tu (fn f (block (while a (expr b)))))"
    );
}

#[test]
fn for_loop() {
    assert_eq!(
        dump_root("int f() { for (i = 0; i < n; i++) body; }"),
        "(tu (fn f (block (for (Assign i 0) (Lt i n) (PostInc i) (expr body)))))"
    );
}

#[test]
fn function_call_and_members() {
    assert_eq!(
        dump_root("int f() { g(a, b->c); }"),
        "(tu (fn f (block (expr (call g a (mem-> b c))))))"
    );
}

#[test]
fn unary_and_postfix() {
    assert_eq!(
        dump_root("int f() { return -x + y++; }"),
        "(tu (fn f (block (return (Add (Neg x) (PostInc y))))))"
    );
}

#[test]
fn global_declaration() {
    assert_eq!(dump_root("int x = 3;"), "(tu (decl x=3))");
}

#[test]
fn global_declaration_with_multiple_declarators() {
    assert_eq!(dump_root("int x, y;"), "(tu (decl x y))");
}

#[test]
fn typedef_then_use() {
    // After `typedef int myint;`, `myint` must parse as a type, not an identifier.
    assert_eq!(
        dump_root("typedef int myint; myint x;"),
        "(tu (decl myint) (decl x))"
    );
}

#[test]
fn cast_expression() {
    assert_eq!(
        dump_root("int f() { return (int)x; }"),
        "(tu (fn f (block (return (cast x)))))"
    );
}

#[test]
fn sizeof_type_and_expr() {
    assert_eq!(
        dump_root("int f() { return sizeof(int) + sizeof x; }"),
        "(tu (fn f (block (return (Add (sizeof-type) (sizeof x))))))"
    );
}

#[test]
fn struct_declaration() {
    let ast = parse_src("struct Point { int x; int y; };");
    assert!(ast.root().is_some());
}

#[test]
fn pointer_and_array_declarators() {
    assert_eq!(
        dump_root("int *p; char buf[10];"),
        "(tu (decl p) (decl buf))"
    );
}

#[test]
fn comma_and_conditional() {
    assert_eq!(
        dump_root("int f() { return a ? b : c, d; }"),
        "(tu (fn f (block (return (comma (?: a b c) d)))))"
    );
}

#[test]
fn initializer_list() {
    assert_eq!(
        dump_root("int a[3] = { 1, 2, 3 };"),
        "(tu (decl a=(init 1 2 3)))"
    );
}

#[test]
fn nested_initializer_list() {
    assert_eq!(
        dump_root("int m[2][2] = { { 1, 2 }, { 3, 4 } };"),
        "(tu (decl m=(init (init 1 2) (init 3 4))))"
    );
}

#[test]
fn field_designated_initializer() {
    assert_eq!(
        dump_root("struct P { int x; int y; }; struct P p = { .y = 2, .x = 1 };"),
        "(tu (decl ) (decl p=(init .y=2 .x=1)))"
    );
}

#[test]
fn array_designated_initializer() {
    assert_eq!(
        dump_root("int a[4] = { [2] = 9, [0] = 1 };"),
        "(tu (decl a=(init [2]=9 [0]=1)))"
    );
}

#[test]
fn compound_literal_expression() {
    assert_eq!(
        dump_root("void f(void) { q = (struct P){ 7 }; }"),
        "(tu (fn f (block (expr (Assign q (compound-lit (init 7)))))))"
    );
}

#[test]
fn missing_semicolon_reports_error() {
    let mut map = SourceMap::new();
    let src = "int f() { return 0 }";
    let file = map.add_root("t.c", src);
    let mut interner = Interner::new();
    let lexed = lex(src, file.unwrap(), &mut interner).unwrap();
    let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::DEFAULT);
    let result = parse_with_dialect(&finalized.tokens, interner, Dialect::DEFAULT).unwrap();
    assert!(result.has_errors());
}

#[test]
fn rich_c23_surface_parses_in_unit_test_binary() {
    let src = r#"
        typedef int Int;
        struct P { int x; int y; };
        union U { int i; float f; };
        enum E { A = 1, B, C = 5 };
        _Static_assert(1, "ok");
        static_assert(1);
        _Noreturn void no_return(void);
        thread_local _BitInt(17) bits;
        const volatile _Atomic int qualified;
        _Complex double complex_value;
        alignas(16) int expr_aligned;
        alignas(int) int typed_align;
        typeof(bits) bit_copy;
        typeof_unqual(int *) ptr;
        int (*nested_fp)(Int, ...);
        _Decimal32 d32;
        _Decimal64 d64;
        _Decimal128 d128;
        struct Bits {
            _Static_assert(1, "field ok");
            unsigned x : 3, y;
        };

        int g(int x) { return x; }

        int f(struct P *p, struct P q, int *a, double d) {
            [[maybe_unused]] int b = true;
            _Static_assert(1, "block ok");
            int c = false;
            char ch = '\n';
            char *s = "hi";
            float fl = 1.25;
            void *np = nullptr;
            int arr[4] = { [0] = 1, [3] = 9 };
            struct P r = (struct P){ .x = 7, .y = 8 };
            b = +b;
            b = ~b;
            b = !b;
            ++b;
            --b;
            b++;
            b--;
            b = b * 2 / 3 % 4 + (b << 1) - (b >> 1);
            b = (b < 1) + (b <= 2) + (b > 3) + (b >= 4) + (b == 5) + (b != 6);
            b = (b & 7) ^ (b | 8);
            b = (b && 1) || 0;
            b += 1;
            b -= 1;
            b *= 2;
            b /= 2;
            b %= 2;
            b <<= 1;
            b >>= 1;
            b &= 7;
            b |= 8;
            b ^= 9;
            if (b) {
                b = p->x + q.y + a[2] + r.x + arr[3];
            } else {
                b = (int)d;
            }
            switch (b) {
            case 0:
                break;
            default:
                goto done;
            }
            for (int i = 0; i < 3; i++) {
                continue;
            }
            while (b) {
                b--;
            }
            do {
                b++;
            } while (b < 10);
        label_decl:
            int declared_after_label;
        label_assert:
            _Static_assert(1, "label ok");
        label_empty:
            ;
            for (; ; ) {
                break;
            }
        done:
            return g(b ? b : 1) + (b++, b) + _Generic(b, int: b, default: 0)
                + sizeof(int) + sizeof b + alignof b + _Alignof(int)
                + s[0] + ch + c + declared_after_label + (int)fl;
        }
    "#;

    let ast = parse_src_with_dialect(src, Dialect::C23);
    assert!(ast.dump_root().contains("(fn f"));
}

#[test]
fn covers_typedef_field_local_void_ptr_abstract_fn_sizeof_alignof_expr_and_c17_label() {
    let src = "
        typedef int T;
        struct WithTypedef { T field; };
        void take_void_ptr(void *p);
        void take_abstract_fn(int (int));
        int f(int x) {
            T local = x;
            return sizeof(local) + alignof(local);
        }
    ";
    let ast = parse_src_with_dialect(src, Dialect::C23);
    assert!(ast.dump_root().contains("(fn f"));

    let c17_ast = parse_src_with_dialect("void g(void) { done: ; }", Dialect::C17);
    assert!(c17_ast.dump_root().contains("(label done"));

    for truncated in ["struct S { int x;", "enum E { A,", "int a[] = { 1,"] {
        let mut map = SourceMap::new();
        let file = map.add_root("eof.c", truncated).unwrap();
        let mut interner = Interner::new();
        let lexed = lex(truncated, file, &mut interner).unwrap();
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C23).unwrap();
        assert!(parsed.has_errors(), "expected error for `{truncated}`");
    }
}

#[test]
fn selection_and_iteration_scopes_and_for_error_recovery() {
    // R-3: Enumerators introduced inside `if`/`while`/`do-while`/`switch`/`for` controlling
    // expressions or non-compound substatements must not leak into enclosing scopes and shadow
    // outer typedefs.
    for src in [
        "typedef int T; int f(void) { if (sizeof(enum { T = 7 }) == 4) { return (int)((T) - 1); } T x = 42; return x; }",
        "typedef int T; int f(void) { while (sizeof(enum { T = 7 }) == 0) { return (int)(T); } T x = 42; return x; }",
        "typedef int T; int f(void) { do { } while (sizeof(enum { T = 7 }) == 0); T x = 42; return x; }",
        "typedef int T; int f(void) { switch (sizeof(enum { T = 7 })) { default: break; } T x = 42; return x; }",
        "typedef int T; int f(void) { if (1) (void)sizeof(enum { T = 7 }); else { T y = 1; (void)y; } T x = 42; return x; }",
        "typedef int T; int f(void) { do (void)sizeof(enum { T = 7 }); while ((T)0); T x = 42; return x; }",
    ] {
        let ast = parse_src_with_dialect(src, Dialect::C11);
        assert!(ast.dump_root().contains("(fn f"), "failed to parse `{src}`");
    }

    // R-3: Syntax error inside `for (...)` must pop its scope frame cleanly during error recovery
    // so subsequent functions and declarations at file scope remain in the global scope.
    let err_src = "
        typedef int T;
        void bad(void) {
            for (int T = ; ) { }
        }
        T after_bad(T v) {
            T ok = v;
            return ok;
        }
    ";
    let mut map = SourceMap::new();
    let file = map.add_root("for_err.c", err_src).unwrap();
    let mut interner = Interner::new();
    let lexed = lex(err_src, file, &mut interner).unwrap();
    let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C11);
    let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C11).unwrap();
    assert!(parsed.has_errors(), "malformed `for` must report error");
    assert!(
        parsed.ast.dump_root().contains("(fn after_bad"),
        "scope must not leak after `for` syntax error: {}",
        parsed.ast.dump_root()
    );
}

#[test]
fn review_batch3_round4_parser_regressions() {
    // R-14: Empty specifiers in parameter lists, type names, and struct/union member lists must
    // produce parse errors instead of fabricating implicit `int`.
    for bad in [
        "int f(int a, );",
        "int f(,);",
        "int f(void) { return _Generic(1, : 42); }",
        "_Atomic() x;",
        "struct S { ; };",
        "union U { ; };",
    ] {
        let mut map = SourceMap::new();
        let file = map.add_root("r14.c", bad).unwrap();
        let mut interner = Interner::new();
        let lexed = lex(bad, file, &mut interner).unwrap();
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C11);
        let parsed = parse_with_dialect(&finalized.tokens, interner, Dialect::C11).unwrap();
        assert!(
            parsed.has_errors(),
            "R-14 malformed empty specifiers must produce parse error: `{bad}` (got ast: {})",
            parsed.ast.dump_root()
        );
    }

    // R-15: Prefix `++`/`--` on C99 compound literals (including postfix member/index
    // continuations) must parse cleanly.
    let r15_src = "
        struct S { int x; int a[2]; };
        int f(void) {
            int a = ++(int){ 41 };
            int b = --(int){ 43 };
            int c = ++(struct S){ 41, { 1, 2 } }.x;
            int d = ++(struct S){ 0, { 9, 10 } }.a[1];
            return a + b + c + d;
        }
    ";
    let ast = parse_src_with_dialect(r15_src, Dialect::C99);
    let dump = ast.dump_root();
    assert!(
        dump.contains("(fn f") && dump.contains("compound-lit"),
        "R-15 prefix inc/dec on compound literals failed to parse cleanly: {dump}"
    );
}

#[test]
fn review_batch4_round1_r6_missing_type_specifiers() {
    let parse_has_errors = |src: &str, dialect: Dialect| -> bool {
        let mut map = SourceMap::new();
        let file = map.add_root("r6.c", src).unwrap();
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner).unwrap();
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        let parsed = parse_with_dialect(&finalized.tokens, interner, dialect).unwrap();
        parsed.has_errors()
    };

    // Missing type specifiers must be rejected across C99–C23.
    let bad_c99_plus = [
        "int f(void) { return (int)sizeof(const); }",
        "int f(void) { return (const)1; }",
        "int f(void) { return _Generic(1, const: 1, default: 2); }",
        "struct S { const x; };",
        "struct S { _Alignas(8) x; };",
        "int f(const x) { return x; }",
        "int f(register x) { return x; }",
        "static x = 1;",
        "const x = 1;",
        "typedef T;",
        "f(void) { return 42; }",
        "foo;",
        ";",
        "void g(void) { static x = 1; }",
        "void g(void) { const x = 1; }",
        "void g(void) { for (register i = 0; i < 1; i++) {} }",
    ];
    for src in bad_c99_plus {
        assert!(
            parse_has_errors(src, Dialect::C23),
            "R-6 C23 must reject missing type specifier: `{src}`"
        );
    }
    for src in [
        "int f(void) { return (int)sizeof(const); }",
        "int f(void) { return (const)1; }",
        "struct S { const x; };",
        "int f(const x) { return x; }",
        "static x = 1;",
        "f(void) { return 42; }",
        "foo;",
    ] {
        assert!(
            parse_has_errors(src, Dialect::C99),
            "R-6 C99 must reject missing type specifier: `{src}`"
        );
    }

    // Even in C89, type names and bare non-K&R-function declarations with no specifiers fail.
    for src in [
        "int f(void) { return (int)sizeof(const); }",
        "int f(void) { return (const)1; }",
        "foo;",
        ";",
        "static;",
    ] {
        assert!(
            parse_has_errors(src, Dialect::C89),
            "R-6 C89 must reject `{src}`"
        );
    }

    // Classic C89 implicit-int declarations, prototypes, and K&R function definitions still parse in C89.
    for src in [
        "f(void);",
        "*f(void);",
        "static f(void);",
        "f(void) { return 42; }",
        "static x = 1;",
        "int g(register x) { return x; }",
        "struct S { const x; };",
        "int h(void) { static y = 2; register z = 3; return y + z; }",
    ] {
        assert!(
            !parse_has_errors(src, Dialect::C89),
            "R-1 C89 should parse implicit-int `{src}`"
        );
    }

    // C99+ must still reject implicit-int prototypes.
    for dialect in [Dialect::C99, Dialect::C11, Dialect::C23] {
        assert!(
            parse_has_errors("f(void);", dialect),
            "R-1 {dialect:?} must reject implicit-int prototype `f(void);`"
        );
    }
}

#[test]
fn review_batch4_round2_r2_struct_union_member_grammar() {
    let parse_has_errors = |src: &str, dialect: Dialect| -> bool {
        let mut map = SourceMap::new();
        let file = map.add_root("r2.c", src).unwrap();
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner).unwrap();
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        let parsed = parse_with_dialect(&finalized.tokens, interner, dialect).unwrap();
        parsed.has_errors()
    };

    for bad in [
        "struct S { int a,; };",
        "struct S { int *; };",
        "struct S { int [4]; };",
        "struct S { int; };",
        "struct S { struct Inner { int x; }, b; };",
        "struct S { struct { int x; }, b; };",
        "struct S { int * : 1; };",
        "struct S { struct; };",
        "struct S { union; };",
        "struct S { enum; };",
        "struct S { const; };",
    ] {
        assert!(
            parse_has_errors(bad, Dialect::C23),
            "R-2 C23 must reject invalid struct member `{bad}`"
        );
        assert!(
            parse_has_errors(bad, Dialect::C89),
            "R-2 C89 must reject invalid struct member `{bad}`"
        );
    }

    for good in [
        "struct S { struct { int x; }; union { int a; float b; }; };",
        "struct S { int : 0; unsigned : 3, c : 5; };",
        "struct S { struct Inner { int y; }; struct Fwd; enum E { A }; enum { B }; int z; };",
        "struct S { int (a); int (*fp)(void); };",
    ] {
        assert!(
            !parse_has_errors(good, Dialect::C23),
            "R-2 C23 must accept valid struct declaration `{good}`"
        );
    }
}

#[test]
fn review_batch6_round5_r5_c23_balanced_attribute_skippers() {
    let parse_check = |src: &str| {
        let mut map = SourceMap::new();
        let file = map.add_root("r5.c", src).unwrap();
        let mut interner = Interner::new();
        let lexed = lex(src, file, &mut interner).unwrap();
        let finalized = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        parse_with_dialect(&finalized.tokens, interner, Dialect::C23).unwrap()
    };

    for good in [
        "[[vendor::attr(a[b[0]])]] int x;",
        "void f(void) { [[vendor::attr(a[b[0]])]] int y; }",
        "void f(void) { int y = 0; [[vendor::attr(a[b[0]])]] y = 1; }",
        "[[vendor::attr([[0] + 1])]] int x;",
        "[[vendor::attr({a[0], b[1]})]] int x;",
        "[[outer([[inner]])]] int x;",
        "int [[vendor::attr(a[b[0]])]] *p;",
    ] {
        let parsed = parse_check(good);
        assert!(
            !parsed.has_errors(),
            "R-5 C23 attribute skipper should accept `{good}`, got: {:?}",
            parsed.diagnostics
        );
    }

    // Verify block-scope `[[vendor::attr(a[b[0]])]] int y;` actually parsed as a declaration.
    let parsed_decl = parse_check("void f(void) { [[vendor::attr(a[b[0]])]] int y; }");
    let dumped = parsed_decl.ast.dump_root();
    assert_eq!(
        dumped, "(tu (fn f (block (decl y))))",
        "R-5 expected block-scope attributed declaration to parse as (decl y)"
    );

    for bad in [
        "[[vendor::attr([)]] int x;",
        "[[vendor::attr(a[b[0])]] int x;",
        "[[vendor::attr({a)]] int x;",
        "[[foo ) ]] int x;",
        "[[foo } ]] int x;",
        "[[foo ] bar]] int x;",
        "[[vendor::attr([)]]] int x;",
        "[[vendor::attr({[})]]] int x;",
    ] {
        let parsed = parse_check(bad);
        assert!(
            parsed.has_errors(),
            "R-5 unbalanced attribute tokens should error for `{bad}`"
        );
    }

    // Batch 9 Round 4 R-2: C23 attributes in pointer declarators before qualifiers / chained `*`.
    for good_ptr in [
        "int * [[maybe_unused]] const p;",
        "int * [[maybe_unused]] * p;",
        "int * const [[maybe_unused]] volatile * [[maybe_unused]] p;",
        "int ([[maybe_unused]] *p);",
        "unsigned long n = sizeof(int * [[maybe_unused]] const);",
    ] {
        let parsed = parse_check(good_ptr);
        assert!(
            !parsed.has_errors(),
            "R-2 C23 pointer attribute declaration should parse `{good_ptr}`, got: {:?}",
            parsed.diagnostics
        );
    }
}

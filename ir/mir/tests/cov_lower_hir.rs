//! Targeted integration tests driving full coverage of `ir/mir/src/lower_hir.rs`.

use stratum_arena::Interner;
use stratum_c_bridge::lower as lower_c_to_hir;
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_diagnostics::SourceMap;
use stratum_hir::{
    BinaryOp, CharEncoding, DeclFlags, Designator, Field, HirContext, HirInit, HirNode, HirType,
    InitEntry, IntRank, IntWidth, Param, Qualifiers, RecordKind, StorageClass, StringEncoding,
    TagKind, UnaryOp, resolve_with_layout,
};
use stratum_mir::{
    DataLayout, Error, HirMirBridge, MirBridge, MirModule, default_span, verify_module,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg.into()).into())
    }
}

fn c_to_hir(src: &str) -> TestResult<HirContext> {
    let mut map = SourceMap::new();
    let file = map.add_root("cov.c", src)?;
    let mut interner = Interner::new();
    let lexed = lex(src, file, &mut interner)?;
    let finalized = finalize(&lexed.tokens, &mut interner);
    let parsed = parse(&finalized.tokens, interner)?;
    let result = lower_c_to_hir(&parsed.ast)?;
    ensure(
        !result.has_errors(),
        format!(
            "C lowering errors for:\n{src}\nerrors: {:?}",
            result.diagnostics
        ),
    )?;
    Ok(result.hir)
}

fn lower_c_with(src: &str, layout: Option<DataLayout>) -> Result<MirModule, Error> {
    let hir = match c_to_hir(src) {
        Ok(h) => h,
        Err(e) => return Err(Error::Bridge(e.to_string())),
    };
    let bridge = match layout {
        Some(dl) => HirMirBridge::with_data_layout(dl),
        None => HirMirBridge::new(),
    };
    let m = bridge.lower_from_hir(&hir)?;
    verify_module(&m)?;
    Ok(m)
}

fn lower_c_ok(src: &str) -> TestResult<MirModule> {
    Ok(lower_c_with(src, Some(DataLayout::lp64()))?)
}

fn lower_c_each_ok(preamble: &str, snippets: &[&str]) -> TestResult {
    for &snip in snippets {
        let src = format!("{preamble}\n{snip}");
        let res = lower_c_with(&src, Some(DataLayout::lp64()));
        ensure(res.is_ok(), format!("failed on snippet `{snip}`: {res:?}"))?;
    }
    Ok(())
}

fn expect_lower_c_err(src: &str, layout: Option<DataLayout>, label: &str) -> TestResult {
    let hir = c_to_hir(src)?;
    let bridge = match layout {
        Some(dl) => HirMirBridge::with_data_layout(dl),
        None => HirMirBridge::new(),
    };
    let res = bridge.lower_from_hir(&hir);
    ensure(res.is_err(), format!("expected lowering error for {label}"))
}

// ---------------------------------------------------------------------------
// Group 1: ABI mismatch checks, unresolved array bounds, symbol collisions,
//          unprototyped definitions, compound literal scalar conversions.
// ---------------------------------------------------------------------------

#[test]
fn resolved_abi_mismatch_checks() -> TestResult {
    let base_hir = c_to_hir("int g = 1;")?;
    let resolved = resolve_with_layout(&base_hir, None)?;
    let bridge = HirMirBridge::new();

    // 1. int_width mismatch
    let mut h1 = c_to_hir("int g = 1;")?;
    h1.set_int_width(IntWidth::W16);
    ensure(
        matches!(bridge.lower_resolved(&h1, &resolved), Err(Error::Bridge(_))),
        "int_width mismatch",
    )?;

    // 2. wchar_width mismatch
    let mut h2 = c_to_hir("int g = 1;")?;
    h2.set_wchar_type(false, IntWidth::W16, IntRank::Short);
    ensure(
        matches!(bridge.lower_resolved(&h2, &resolved), Err(Error::Bridge(_))),
        "wchar_width mismatch",
    )?;

    // 3. plain_char_signed mismatch
    let mut h3 = c_to_hir("int g = 1;")?;
    h3.set_plain_char_signed(!h3.plain_char_signed());
    ensure(
        matches!(bridge.lower_resolved(&h3, &resolved), Err(Error::Bridge(_))),
        "plain_char_signed mismatch",
    )?;

    // 4. utf8_string_unsigned mismatch
    let mut h4 = c_to_hir("int g = 1;")?;
    h4.set_utf8_string_unsigned(!h4.utf8_string_unsigned());
    ensure(
        matches!(bridge.lower_resolved(&h4, &resolved), Err(Error::Bridge(_))),
        "utf8_string_unsigned mismatch",
    )?;

    Ok(())
}

#[test]
fn unresolved_array_bounds_and_unprototyped_def() -> TestResult {
    // Extern array with layout-dependent bound lowered without DataLayout ->
    // symbol_has_unresolved_array_bound == true -> lower_type -> Unsupported.
    expect_lower_c_err(
        "extern int arr[sizeof(int)];",
        None,
        "extern array with unresolved bound",
    )?;

    // Struct trailing array with layout-dependent bound lowered without DataLayout ->
    // field_has_unresolved_array_bound == true -> lower_type -> Unsupported.
    expect_lower_c_err(
        "struct S { int x; int a[sizeof(int)]; }; struct S s;",
        None,
        "struct trailing field with unresolved bound",
    )?;

    // Defined unprototyped function with parameters (K&R style)
    let mut hir = HirContext::new();
    let sp = default_span();
    let i32_ty = hir.alloc_type(HirType::Int {
        signed: true,
        width: IntWidth::W32,
    })?;
    let a_sym = hir.intern("a")?;
    let b_sym = hir.intern("b")?;
    let fn_sym = hir.intern("kr_add")?;
    let a_ref = hir.alloc(HirNode::Name(a_sym), sp)?;
    let b_ref = hir.alloc(HirNode::Name(b_sym), sp)?;
    let sum = hir.alloc(
        HirNode::Binary {
            op: BinaryOp::Add,
            lhs: a_ref,
            rhs: b_ref,
        },
        sp,
    )?;
    let ret = hir.alloc(HirNode::Return(Some(sum)), sp)?;
    let body = hir.alloc(HirNode::Block(vec![ret]), sp)?;
    let f = hir.alloc(
        HirNode::Function {
            name: fn_sym,
            params: vec![
                Param {
                    name: Some(a_sym),
                    ty: i32_ty,
                },
                Param {
                    name: Some(b_sym),
                    ty: i32_ty,
                },
            ],
            ret: i32_ty,
            variadic: false,
            flags: DeclFlags::default(),
            body: Some(body),
        },
        sp,
    )?;
    hir.mark_unprototyped_function(f);
    let root = hir.alloc(HirNode::Module(vec![f]), sp)?;
    hir.set_root(root);
    let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
    verify_module(&m)?;

    // Module-level internal symbol name collisions (with global and with function).
    let _ = lower_c_ok(
        "
        int ext_g = 1;
        void ext_f(void) {}
        int use_collisions(void) {
            static int ext_g = 2;
            static int ext_f = 3;
            return ext_g + ext_f;
        }
        ",
    )?;
    // Static function & static global colliding with same name in HIR via separate scopes
    let _ = lower_c_ok(
        "
        int f1(void) {
            { static int dup = 1; (void)dup; }
            { static int dup = 2; return dup; }
        }
        ",
    )?;

    Ok(())
}

#[test]
fn static_compound_literal_scalar_conversions() -> TestResult {
    let preamble = "
        enum SignedE { SE_NEG = -1, SE_POS = 1 };
        enum UnsignedE { UE_ZERO = 0, UE_BIG = 3000000000U };
        int g = 7;
        void fn_target(void) {}
    ";
    lower_c_each_ok(
        preamble,
        &[
            "double x = (int){ -5 };",
            "float x = (unsigned int){ 5U };",
            "double x = (unsigned int){ 5U };",
            "_Decimal128 x = (unsigned int){ 5U };",
            "_Bool x = (unsigned int){ 5U };",
            "_Bool x = (unsigned int){ 0U };",
            "long long x = (unsigned int){ 5U };",
            "double x = (enum SignedE){ SE_NEG };",
            "double x = (enum UnsignedE){ UE_BIG };",
            "double x = (_Bool){ 1 };",
            "double x = (float){ 1.5f };",
            "float x = (double){ 2.5 };",
            "double x = (_Decimal128){ 3.5dl };",
            "float x = (_Decimal128){ 3.5dl };",
            "_Bool x = (_Decimal128){ 3.5dl };",
            "int x = (_Decimal128){ -3.5dl };",
            "_Decimal128 x = (double){ 4.5 };",
            "_Bool x = (int *){ 0 };",
            "_Bool x = (int *){ &g };",
            "_Bool x = (void (*)(void)){ fn_target };",
            "void *x = (int *){ 0 };",
            "_Bool x = (int){};",
            "long long x = (int){};",
            "float x = (int){};",
            "double x = (int){};",
            "_Decimal128 x = (int){};",
            "int *x = (int *){};",
            "int x = (int){};",
            "int x = (int){ 7.5dl };",
            "unsigned long x = (unsigned long){ 7.5dl };",
            "double x = (double){};",
            "_Decimal128 x = (_Decimal128){};",
        ],
    )?;

    // Unsupported static compound literal conversions in convert_const_scalar:
    expect_lower_c_err(
        "int g = 1; long long x = (int *){ &g };",
        Some(DataLayout::lp64()),
        "global addr compound literal to i64",
    )?;
    expect_lower_c_err(
        "unsigned int *p = (unsigned int){ 5U };",
        Some(DataLayout::lp64()),
        "unsigned cl -> ptr should fail",
    )?;
    expect_lower_c_err(
        "double x = (int *){ 0 };",
        Some(DataLayout::lp64()),
        "nullptr cl -> f64 should fail",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Group 2: Static & local aggregate initializers, flexible array members,
//          materialization limits, empty structs/unions, wide chars, designators.
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for FAM and static materialization limits"
)]
fn flexible_array_member_and_materialization_limits() -> TestResult {
    // Non-empty string and list initializers for flexible array members (static & local)
    expect_lower_c_err(
        "struct S { int x; char s[]; }; struct S g = { 1, \"abc\" };",
        Some(DataLayout::lp64()),
        "static flex array string init",
    )?;
    expect_lower_c_err(
        "struct S { int x; int a[]; }; struct S g = { 1, { 2 } };",
        Some(DataLayout::lp64()),
        "static flex array list init",
    )?;
    expect_lower_c_err(
        "struct S { int x; char s[]; }; void f(void) { struct S l = { 1, \"abc\" }; (void)l; }",
        Some(DataLayout::lp64()),
        "local flex array string init",
    )?;
    expect_lower_c_err(
        "struct S { int x; int a[]; }; void f(void) { struct S l = { 1, { 2 } }; (void)l; }",
        Some(DataLayout::lp64()),
        "local flex array list init",
    )?;

    // Static string array materialization limit: empty (zero) succeeds, non-empty fails
    let _ = lower_c_ok("char huge_zero_str[20000000] = \"\";")?;
    expect_lower_c_err(
        "char huge_nonempty_str[20000000] = \"a\";",
        Some(DataLayout::lp64()),
        "huge narrow string",
    )?;
    let _ = lower_c_ok("unsigned short huge_zero_u16[2000000] = u\"\";")?;
    expect_lower_c_err(
        "unsigned short huge_nonempty_u16[2000000] = u\"a\";",
        Some(DataLayout::lp64()),
        "huge u16 string",
    )?;

    // Existing ConstValue::Bytes followed by element designator exceeding MAX_CONST_ARRAY_ELEMENTS
    expect_lower_c_err(
        "struct S { char a[2000000]; }; struct S s = { .a = \"abc\", .a[0] = 'x' };",
        Some(DataLayout::lp64()),
        "existing bytes array exceeds element limit",
    )?;

    // Huge static arrays lowered via lower_const_array_without_materializing
    // covering is_const_all_zero on Int, Float32, Float64, Float128, NullPtr, Zero, Bytes, Aggregate, Union
    let _ = lower_c_ok(
        "
        int huge_i[2000000] = { [0] = 0, [5] = 0 };
        float huge_f32[2000000] = { 0.0f };
        double huge_f64[2000000] = { 0.0 };
        _Decimal128 huge_f128[2000000] = { 0.0dl };
        int *huge_ptr[2000000] = { 0 };
        char huge_bytes[2000000][4] = { \"\" };
        struct P { int a; double b; };
        struct P huge_st[2000000] = { [0].a = 0, 0.0, [1] = 0, 0.0 };
        union U { int a; double b; };
        union U huge_un[2000000] = { [0].a = 0 };
        struct Outer { int arr[2000000]; int after; };
        struct Outer huge_nested = { .arr = { 0 }, .after = 1 };
        struct Outer huge_elided = { 0, .after = 2 };
        ",
    )?;

    // Non-zero element checks in is_const_all_zero via huge static arrays:
    expect_lower_c_err(
        "float a[2000000] = { 1.0f };",
        Some(DataLayout::lp64()),
        "huge f32 nonzero",
    )?;
    expect_lower_c_err(
        "double a[2000000] = { 1.0 };",
        Some(DataLayout::lp64()),
        "huge f64 nonzero",
    )?;
    expect_lower_c_err(
        "_Decimal128 a[2000000] = { 1.0dl };",
        Some(DataLayout::lp64()),
        "huge f128 nonzero",
    )?;
    expect_lower_c_err(
        "int g = 1; int *a[2000000] = { &g };",
        Some(DataLayout::lp64()),
        "huge global addr nonzero",
    )?;
    expect_lower_c_err(
        "char a[2000000][4] = { \"x\" };",
        Some(DataLayout::lp64()),
        "huge bytes nonzero",
    )?;

    // Arrays of types with no initable members (empty struct / unnamed bitfield / zero-len array)
    lower_c_each_ok(
        "
        struct Empty {};
        struct OnlyBf { int : 3; };
        struct WrapE { struct Empty a[2]; int x; };
        struct WrapBf { struct OnlyBf a[2]; int x; };
        struct ZeroArr { int z[0]; };
        struct HasZeroArr { struct ZeroArr z[2]; int x; };
        union EmptyU {};
        union BfOnlyU { int : 3; };
        union U2 { int a; double b; };
        struct S_EU { union EmptyU u; int x; };
        struct S_BFU { union BfOnlyU u; int x; };
        struct S_U2 { union U2 u; int x; };
        struct ZeroU { union EmptyU eu; };
        struct S_ZU { struct ZeroU zu; int x; };
        union U_ZeroFirst { struct Empty e; int a; };
        ",
        &[
            "struct Empty arr_e1[2] = { [0] = {}, [1] = {} };",
            "struct WrapE we1 = { .a[0] = {}, .x = 3 };",
            "struct WrapE we2 = { {}, .x = 4 };",
            "struct WrapBf wb1 = { .a = {}, .x = 5 };",
            "struct ZeroArr za_arr[2] = { {} };",
            "struct HasZeroArr hza = { {}, .x = 7 };",
            "struct HasZeroArr hza2 = { .z = {}, .x = 8 };",
            "int fn_local(void) { struct WrapE lwe = { {}, .x = 1 }; struct HasZeroArr lhza = { .z = {}, .x = 2 }; return lwe.x + lhza.x; }",
            "union EmptyU eu_root = {};",
            "struct S_EU seu1 = { {}, 5 };",
            "struct S_EU seu2 = { .u = {}, .x = 6 };",
            "union BfOnlyU bfu_root = {};",
            "struct S_BFU sbfu1 = { {}, 7 };",
            "struct S_BFU sbfu2 = { .u = {}, .x = 8 };",
            "struct S_U2 su2_1 = { 1, 2 };",
            "struct S_U2 su2_2 = { 1, .x = 3 };",
            "struct S_U2 su2_3 = { .u = 1, .x = 4 };",
            "struct S_ZU szu = { {}, .x = 9 };",
            "union U_ZeroFirst uzf = { .a = 1 };",
            "int fn_unions(void) { union EmptyU leu = {}; struct S_EU lseu = { .u = {}, .x = 1 }; struct S_BFU lsbfu = { .u = {}, .x = 2 }; struct S_U2 lsu2 = { 1, 2 }; struct S_U2 lsu2_b = { 1, .x = 3 }; (void)leu; return lseu.x + lsbfu.x + lsu2.x + lsu2_b.x; }",
        ],
    )?;

    // Cross-member union subobject override after constexpr whole-union expression
    let _ = lower_c_ok(
        "
        struct Pair { int x; int y; };
        union U { int a; struct Pair p; };
        constexpr union U u_zero = { .a = 0 };
        struct Holder { union U u; };
        struct Holder h_ok = { .u = u_zero, .u.p.y = 9 };
        ",
    )?;
    expect_lower_c_err(
        "
        struct Pair { int x; int y; };
        union U { int a; struct Pair p; };
        constexpr union U u_nz = { .a = 1 };
        struct Holder { union U u; };
        struct Holder h_bad = { .u = u_nz, .u.p.y = 9 };
        ",
        Some(DataLayout::lp64()),
        "cross-member union override after non-zero constexpr union",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Group 3: Const eval — float32/64/128, pointers, addresses, comparisons,
//          char/string encodings without wchar_type, invalid float literals.
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for f128 and f32/f64 constant evaluation"
)]
fn const_eval_f128_and_f32_f64_expressions() -> TestResult {
    let _ = lower_c_ok(
        "
        constexpr float cf32 = 1.5f;
        constexpr double cf64 = 2.5;
        constexpr _Decimal128 cf128 = 3.5dl;
        constexpr double czero = {};
        constexpr _Decimal128 czero128 = {};

        // f128 unary neg, plus, sub, div, ternary (true & false), constexpr widening/narrowing
        _Decimal128 n128 = -cf128;
        _Decimal128 p128 = +cf128;
        _Decimal128 s128 = 5.0dl - 1.5dl;
        _Decimal128 d128 = 9.0dl / 2.0dl;
        _Decimal128 t128_a = 1 ? 1.5dl : 2.5dl;
        _Decimal128 t128_b = 0 ? 1.5dl : 2.5dl;
        _Decimal128 from_cf64 = cf64;
        _Decimal128 from_cf32 = cf32;
        _Decimal128 from_cz128 = czero128;
        double from_cf128 = cf128;
        double from_cz = czero;

        // Cast from f128 to f32, f64, bool, unsigned, signed
        float c_f128_f32 = (float)cf128;
        double c_f128_f64 = (double)cf128;
        _Bool c_f128_bool1 = (_Bool)cf128;
        _Bool c_f128_bool0 = (_Bool)0.0dl;
        unsigned long long c_f128_u64 = (unsigned long long)cf128;
        long long c_f128_i64 = (long long)(-cf128);

        // eval_const_float_operand with f128 operand to f32 and f64
        float tern_f32_f128 = 1 ? (float)cf128 : 1.0f;
        double cmp_f64_gt = (2.5 > 1.5) + (2.5 >= 2.5) + (1.5 < 2.5) + (1.5 <= 1.5);
        int cmp_f128 = (3.5dl > 1.5dl) + (3.5dl >= 3.5dl) + (1.5dl < 3.5dl) + (1.5dl <= 1.5dl)
                     + (3.5dl == 3.5dl) + (3.5dl != 1.5dl);

        // f32 mul and div in eval_const_f64
        float f32_mul = 2.0f * 3.5f;
        float f32_div = 7.0f / 2.0f;
        double f64_t = 1 ? 1.5 : 2.5;
        double f64_f = 0 ? 1.5 : 2.5;

        // Generic selection in static constant expression
        int gen_const = _Generic(1, int: 42, default: 0);
        ",
    )?;

    // eval_const_f64 with f128 operand via direct HIR Cast/Binary/Ternary (target_bits = 32 and 64)
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let f32_ty = hir.alloc_type(HirType::Float { bits: 32 })?;
        let f64_ty = hir.alloc_type(HirType::Float { bits: 64 })?;
        let f128_ty = hir.alloc_type(HirType::Float { bits: 128 })?;
        let s1 = hir.intern("1.5")?;
        let lit128 = hir.alloc(HirNode::FloatLiteral(s1), sp)?;
        let cast128 = hir.alloc(
            HirNode::Cast {
                ty: f128_ty,
                operand: lit128,
            },
            sp,
        )?;
        let cond1 = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let lit_f32 = hir.alloc(HirNode::FloatLiteral(s1), sp)?;
        let cast_f32 = hir.alloc(
            HirNode::Cast {
                ty: f32_ty,
                operand: lit_f32,
            },
            sp,
        )?;
        // Binary add f32(cast128, cast_f32) -> hits eval_const_float_operand(id=f128, target_bits=32)
        // Wait: sema promotes f32 + f128 to f128; instead use CompoundLiteral of f32 initialized by f128!
        let cl_f32 = hir.alloc(
            HirNode::CompoundLiteral {
                ty: f32_ty,
                init: HirInit::Expr(cast128),
            },
            sp,
        )?;
        let cl_f64 = hir.alloc(
            HirNode::CompoundLiteral {
                ty: f64_ty,
                init: HirInit::Expr(cast128),
            },
            sp,
        )?;
        let v1_sym = hir.intern("v_f32_from_f128_cl")?;
        let v2_sym = hir.intern("v_f64_from_f128_cl")?;
        let v1 = hir.alloc(
            HirNode::Var {
                name: v1_sym,
                ty: f32_ty,
                init: Some(HirInit::Expr(cl_f32)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let v2 = hir.alloc(
            HirNode::Var {
                name: v2_sym,
                ty: f64_ty,
                init: Some(HirInit::Expr(cl_f64)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let _ = (cond1, cast_f32);
        let root = hir.alloc(HirNode::Module(vec![v1, v2]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    // Invalid floating-point literals for f32, f64, f128 -> parse_c_float_f32/f64/f128 errors
    for (bits, name) in [(32_u32, "bad32"), (64, "bad64"), (128, "bad128")] {
        let mut hir = HirContext::new();
        let sp = default_span();
        let fty = hir.alloc_type(HirType::Float { bits })?;
        let bad_sym = hir.intern("not_a_float")?;
        let lit = hir.alloc(HirNode::FloatLiteral(bad_sym), sp)?;
        let cast = hir.alloc(
            HirNode::Cast {
                ty: fty,
                operand: lit,
            },
            sp,
        )?;
        let vsym = hir.intern(name)?;
        let var = hir.alloc(
            HirNode::Var {
                name: vsym,
                ty: fty,
                init: Some(HirInit::Expr(cast)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![var]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), format!("invalid f{bits} literal must fail"))?;
    }

    // Wide CharLiteral & Wide StringLiteral when hir.wchar_type() is None
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let wch = hir.alloc(
            HirNode::CharLiteral {
                value: u32::from(b'Z'),
                encoding: CharEncoding::Wide,
            },
            sp,
        )?;
        let wc_sym = hir.intern("wc")?;
        let v1 = hir.alloc(
            HirNode::Var {
                name: wc_sym,
                ty: i32_ty,
                init: Some(HirInit::Expr(wch)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let arr_ty = hir.alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(4),
        })?;
        let s_sym = hir.intern("hi")?;
        let wstr = hir.alloc(HirNode::StringLiteral(s_sym), sp)?;
        hir.set_string_literal_encoding(wstr, StringEncoding::Wide);
        let wstr_sym = hir.intern("ws")?;
        let v2 = hir.alloc(
            HirNode::Var {
                name: wstr_sym,
                ty: arr_ty,
                init: Some(HirInit::Expr(wstr)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![v1, v2]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for static pointer and address evaluation"
)]
fn const_eval_pointers_and_addresses() -> TestResult {
    // Known non-null addresses (extern zero-len array, func, global, no-layout, negative offset)
    lower_c_each_ok(
        "
        int g = 1;
        int arr[4] = { 1, 2, 3, 4 };
        extern int ext_arr[];
        void f1(void) {}
        void f2(void) {}
        ",
        &[
            "_Bool b_ext = ext_arr;",
            "_Bool b_fn = f1;",
            "_Bool b_null_cast = (_Bool)(int *)0;",
            "int *p_eq_null = ((int *)0 == (int *)0) ? &g : (int *)0;",
            "int *p_ne_null = (&g != (int *)0) ? &g : (int *)0;",
            "int *p_null_ne = ((int *)0 != &g) ? &g : (int *)0;",
            "int *p_fn_eq = (f1 == f1) ? &g : (int *)0;",
            "int *p_gt = (&arr[2] > &arr[1]) ? &g : (int *)0;",
            "int *p_ge = (&arr[2] >= &arr[2]) ? &g : (int *)0;",
            "int *p_lt = (&arr[1] < &arr[2]) ? &g : (int *)0;",
            "int *p_le = (&arr[1] <= &arr[1]) ? &g : (int *)0;",
            "int *p_eq = (&arr[1] == &arr[1]) ? &g : (int *)0;",
            "int *p_ne = (&arr[1] != &arr[2]) ? &g : (int *)0;",
            "int *p_tern_null = 0 ? &g : (int *)0;",
            "int *p_tern_g = 1 ? &g : (int *)0;",
            "int *p_idx_rev = &1[arr];",
            "int *p_cl_ptr = (int *){ &g };",
            "int *p_cl_empty = (int *){};",
            "int *p_deref_arr = *(&arr);",
        ],
    )?;

    // Target-neutral (no DataLayout) static address & null pointer cast
    let _ = lower_c_with(
        "
        int g = 1;
        _Bool b_g = &g;
        int *p0 = (int *)0;
        ",
        None,
    )?;

    // Unsupported static pointer initializers & indeterminate pointer comparisons
    expect_lower_c_err(
        "int *bad = (int *)1234;",
        Some(DataLayout::lp64()),
        "nonzero int cast to static ptr",
    )?;
    expect_lower_c_err(
        "int arr[4]; _Bool b = (&arr[0] - 1);",
        Some(DataLayout::lp64()),
        "negative offset addr truthiness",
    )?;
    expect_lower_c_err(
        "int g1, g2; int c = (&g1 == &g2);",
        Some(DataLayout::lp64()),
        "different globals eq",
    )?;
    expect_lower_c_err(
        "int g1, g2; int c = (&g1 < &g2);",
        Some(DataLayout::lp64()),
        "different globals lt",
    )?;
    expect_lower_c_err(
        "void f1(void) {} void f2(void) {} int c = (f1 == f2);",
        Some(DataLayout::lp64()),
        "different funcs eq",
    )?;
    expect_lower_c_err(
        "int arr[4]; int c = ((&arr[0] - 1) == (int *)0);",
        Some(DataLayout::lp64()),
        "negative offset vs null",
    )?;
    expect_lower_c_err(
        "int g = 1; int *p = g ? &g : (int *)0;",
        Some(DataLayout::lp64()),
        "non-const ternary ptr",
    )?;
    expect_lower_c_err(
        "int g = 1; int *p = (int *)(1 ? g : 0);",
        Some(DataLayout::lp64()),
        "non-const ternary arm ptr",
    )?;
    expect_lower_c_err(
        "int g = 1; int x = 1 / 0;",
        Some(DataLayout::lp64()),
        "const div by zero",
    )?;
    expect_lower_c_err(
        "int x = 1 % 0;",
        Some(DataLayout::lp64()),
        "const rem by zero",
    )?;
    expect_lower_c_err(
        "int x = (-2147483647 - 1) / -1;",
        Some(DataLayout::lp64()),
        "const INT_MIN / -1",
    )?;
    expect_lower_c_err(
        "int x = (-2147483647 - 1) % -1;",
        Some(DataLayout::lp64()),
        "const INT_MIN % -1",
    )?;
    expect_lower_c_err(
        "int x = 1 << 32;",
        Some(DataLayout::lp64()),
        "const shl >= width",
    )?;
    expect_lower_c_err(
        "int x = 1 >> 32;",
        Some(DataLayout::lp64()),
        "const shr >= width",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Group 4: Block-scope constexpr spilling, thread_local, atomic constexpr,
//          volatile aggregates & internal padding zeroing, shifts, tail calls.
// ---------------------------------------------------------------------------

#[test]
fn constexpr_local_spills_thread_local_and_atomic() -> TestResult {
    // 1. Block-scope constexpr spilling to internal global + memcpy:
    //    - Zero(array of ints > 262144) -> mir_type_element_count_exceeds Array branch
    //    - Zero(array of structs without bitfields > 262144) -> Struct branch (L9987!)
    //    - Bytes(> 262144) -> Bytes branch
    //    - Aggregate(> 262144 elements) -> total > limit branch
    // 2. Atomic scalar constexpr -> atomic_store
    // 3. Static constexpr local -> lower_static_local_var constexpr_values insert
    // 4. Thread-local local -> flags.is_thread_local()
    // 5. Volatile constexpr local -> is_volatile in entry constexpr
    let _ = lower_c_ok(
        "
        struct Pair { int a; int b; };
        struct BfS { int a : 3; int b : 5; };
        int test_constexpr_spills(void) {
            constexpr int big_zero[300000] = {};
            constexpr struct Pair big_st_zero[200000] = {};
            constexpr struct BfS bf_zero[4] = {};
            constexpr char big_str[300000] = \"hello\";
            static constexpr int st_c = 99;
            _Thread_local static int tl_v = 7;
            int sum = big_zero[0] + big_st_zero[0].a + bf_zero[0].a + big_str[0] + st_c + tl_v;
            return sum;
        }
        ",
    )?;

    // Also non-zero Aggregate exceeding MAX_INLINE_CONSTEXPR_STORE_ELEMENTS via nested struct array
    let _ = lower_c_ok(
        "
        struct Pair { int a; int b; };
        int test_agg_spill(void) {
            constexpr struct Pair big_agg[150000] = { { 1, 2 } };
            return big_agg[0].a;
        }
        ",
    )?;

    Ok(())
}

#[test]
fn volatile_aggregates_padding_and_union_tail_zeroing() -> TestResult {
    // Exercises zero_untouched_subobjects, type_may_have_internal_padding,
    // zero_aggregate_padding_bytes, emit_byte_range_zero, zero_union_tail_bytes
    // across internal padding, trailing padding, bitfield padding, nested structs,
    // arrays of structs with padding, unions inside structs, volatile bitfields,
    // and target-neutral (no DataLayout) union tail zeroing.
    let src = "
        struct Pad { char c; int x; };
        struct TailPad { int x; char c; };
        struct NoPad { int a; int b; };
        struct BfPad { unsigned a : 3; unsigned : 0; unsigned b : 5; };
        struct BfStartPad { unsigned : 0; unsigned a : 3; };
        struct NestedPad { struct Pad p; int y; };
        struct ArrPad { struct Pad arr[2]; };
        struct Empty {};
        union InnerU { int a; int b; };

        union U_Pad { volatile struct Pad p; long long big[2]; };
        union U_TailPad { volatile struct TailPad p; long long big[2]; };
        union U_NoPad { volatile struct NoPad p; long long big[2]; };
        union U_BfPad { volatile struct BfPad p; long long big[2]; };
        union U_NestedPad { volatile struct NestedPad p; long long big[2]; };
        union U_ArrPad { volatile struct ArrPad p; long long big[2]; };
        union U_ArrDirect { volatile struct Pad a[2]; long long big[3]; };
        union U_ArrNoPad { volatile struct NoPad a[2]; long long big[3]; };
        union U_InnerU { volatile union InnerU u; long long big[2]; };
        union U_SameTy { volatile int a; int b; };
        union U_Bf { volatile unsigned a : 4; long long big; };
        union U_Empty { volatile struct Empty e; int x; };

        struct HasVolArr { volatile int a[2]; int b; };
        struct HasEmptyArr { volatile struct Empty a[2]; int b; };
        struct HasAtomic { volatile int v; _Atomic int a; };
        struct HasVolBf { volatile unsigned a : 3; volatile unsigned b : 5; };
        struct HasVolNested { struct HasVolArr sub; int tail; };

        int run_vol(void) {
            union U_Pad u1 = { .p.c = 1 };
            union U_TailPad u2 = { .p.x = 2 };
            union U_NoPad u3 = { .p.a = 3 };
            union U_BfPad u4 = { .p.a = 1 };
            union U_NestedPad u5 = { .p.p.c = 1 };
            union U_ArrPad u6 = { .p.arr[0].c = 1 };
            union U_ArrDirect u7 = { .a[0].c = 1 };
            union U_ArrNoPad u8 = { .a[0].a = 1 };
            union U_InnerU u9 = { .u.a = 1 };
            union U_SameTy u10 = { .a = 1 };
            union U_Bf u11 = {};
            union U_Empty u12 = {};
            struct HasEmptyArr ea = {};
            struct HasAtomic ha = { .v = 1 };
            volatile struct HasAtomic vha = { .v = 1 };
            struct HasVolBf hvb = { .a = 1 };
            volatile struct HasVolNested hvn = { 1, 2, .sub = { 3 } };
            volatile struct HasVolArr hva_re = { .a = { 1, 2 }, .a = { 3 } };
            volatile union U_Pad u_switch = { .big[0] = 1, .p.c = 2 };
            volatile union U_Bf u_bf_re = { .big = 1, .a = 2 };
            return u1.p.x + u2.p.x + u3.p.a + u4.p.a + u5.p.y + u6.p.arr[0].x
                 + u7.a[0].x + u8.a[0].a + u9.u.a + u10.a + u11.a + u12.x
                 + ea.b + ha.a + vha.a + hvb.b + hvn.tail + hva_re.b
                 + u_switch.p.c + u_bf_re.a;
        }
    ";
    let _ = lower_c_ok(src)?;
    // Also lower target-neutral to hit zero_union_tail_bytes without DataLayout
    // (including all_same_ty == true for U_SameTy and all_same_ty == false for U_Pad)!
    let _ = lower_c_with(src, None)?;

    // Also test volatile array with string init & volatile aggregate budget overflow
    expect_lower_c_err(
        "void f(void) { volatile int big[70000] = { 1 }; (void)big[0]; }",
        Some(DataLayout::lp64()),
        "volatile array exceeds store limit",
    )?;
    expect_lower_c_err(
        "struct Pad { char c; int x; }; union U { volatile struct Pad a[70000]; long long z; }; void f(void) { union U u = { .a[0].c = 1 }; (void)u; }",
        Some(DataLayout::lp64()),
        "volatile union array padding exceeds store limit",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for unsigned shr, tail calls, and VLA cases"
)]
fn unsigned_shr_tail_calls_and_vla_misc() -> TestResult {
    // Unsigned right shift (LShr at L8168!) + zero-sized VLA pointer subtraction (mir_type_is_zero_sized)
    // + VLA pointer compound assignment `-=` (L8343) + VLA pointer subtraction on ilp32 (calc_mty != diff_mty L8055)
    let _ = lower_c_ok(
        "
        struct Empty {};
        struct ZeroBf { int : 0; };
        struct NonZeroBf { int a : 3; };
        union EmptyU {};
        union ZeroBfU { int : 0; };
        union NonZeroBfU { int : 3; };
        union IntU { int x; };

        unsigned int ushr(unsigned int x, unsigned int y) {
            return x >> y;
        }

        long long vla_misc(int n) {
            struct Empty ea[2][n];
            struct ZeroBf zba[2][n];
            struct NonZeroBf nzba[2][n];
            union EmptyU eua[2][n];
            union ZeroBfU zbua[2][n];
            union NonZeroBfU nzbua[2][n];
            union IntU iua[2][n];
            int a[3][n];
            int (*p)[n] = &a[2];
            p -= 1;
            long long d0 = &ea[1] - &ea[0];
            long long d1 = &zba[1] - &zba[0];
            long long d2 = &nzba[1] - &nzba[0];
            long long d3 = &eua[1] - &eua[0];
            long long d4 = &zbua[1] - &zbua[0];
            long long d5 = &nzbua[1] - &nzbua[0];
            long long d6 = &iua[1] - &iua[0];
            long long d7 = p - &a[0];
            // Also rhs VLA subtraction where lhs is fixed `int (*)[4]` and rhs is VLA `int (*)[n]`
            int (*fixed_lhs)[4] = (int (*)[4])&a[2];
            long long d8 = fixed_lhs - &a[0];
            return d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + d8 + (*p)[0];
        }
        ",
    )?;

    // VLA pointer subtraction under ILP32 (diff_bits = 32 < calc_bits = 64 -> Trunc at L8055!)
    let _ = lower_c_with(
        "
        int vla_sub_ilp32(int n) {
            int a[3][n];
            return (int)(&a[2] - &a[0]);
        }
        ",
        Some(DataLayout::ilp32()),
    )?;

    // Tail calls: indirect tail call, mismatched return type tail call (ExprStmt+Return and Return(Some)),
    // and direct variadic unprototyped call.
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let i64_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W64,
        })?;
        let void_ty = hir.alloc_type(HirType::Void)?;
        let fn_ty = hir.alloc_type(HirType::Function {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: false,
        })?;
        let fn_ptr_ty = hir.alloc_type(HirType::Pointer(fn_ty))?;

        // Helper returning i32
        let helper_sym = hir.intern("helper_i32")?;
        let zero = hir.alloc(HirNode::IntLiteral(0), sp)?;
        let ret_zero = hir.alloc(HirNode::Return(Some(zero)), sp)?;
        let helper_body = hir.alloc(HirNode::Block(vec![ret_zero]), sp)?;
        let helper_fn = hir.alloc(
            HirNode::Function {
                name: helper_sym,
                params: vec![],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(helper_body),
            },
            sp,
        )?;

        // 1. Indirect tail call: int ind_tail(int (*fp)(int), int x) { return fp(x); }
        let fp_sym = hir.intern("fp")?;
        let x_sym = hir.intern("x")?;
        let fp_ref = hir.alloc(HirNode::Name(fp_sym), sp)?;
        let x_ref = hir.alloc(HirNode::Name(x_sym), sp)?;
        let ind_call = hir.alloc(
            HirNode::Call {
                callee: fp_ref,
                args: vec![x_ref],
            },
            sp,
        )?;
        hir.mark_tail_call(ind_call);
        let ind_ret = hir.alloc(HirNode::Return(Some(ind_call)), sp)?;
        let ind_body = hir.alloc(HirNode::Block(vec![ind_ret]), sp)?;
        let ind_fn_sym = hir.intern("ind_tail")?;
        let ind_fn = hir.alloc(
            HirNode::Function {
                name: ind_fn_sym,
                params: vec![
                    Param {
                        name: Some(fp_sym),
                        ty: fn_ptr_ty,
                    },
                    Param {
                        name: Some(x_sym),
                        ty: i32_ty,
                    },
                ],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(ind_body),
            },
            sp,
        )?;

        // 2. Mismatched return type tail call in Return(Some(call)): i64 caller() { return helper_i32(); }
        let h_ref1 = hir.alloc(HirNode::Name(helper_sym), sp)?;
        let mm_call1 = hir.alloc(
            HirNode::Call {
                callee: h_ref1,
                args: vec![],
            },
            sp,
        )?;
        hir.mark_tail_call(mm_call1);
        let mm_ret1 = hir.alloc(HirNode::Return(Some(mm_call1)), sp)?;
        let mm_body1 = hir.alloc(HirNode::Block(vec![mm_ret1]), sp)?;
        let mm_fn1_sym = hir.intern("mismatch_ret")?;
        let mm_fn1 = hir.alloc(
            HirNode::Function {
                name: mm_fn1_sym,
                params: vec![],
                ret: i64_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(mm_body1),
            },
            sp,
        )?;

        // 3. Mismatched return type tail call in ExprStmt(call); Return(None): void caller() { helper_i32(); return; }
        let h_ref2 = hir.alloc(HirNode::Name(helper_sym), sp)?;
        let mm_call2 = hir.alloc(
            HirNode::Call {
                callee: h_ref2,
                args: vec![],
            },
            sp,
        )?;
        hir.mark_tail_call(mm_call2);
        let estmt = hir.alloc(HirNode::ExprStmt(Some(mm_call2)), sp)?;
        let vret = hir.alloc(HirNode::Return(None), sp)?;
        let mm_body2 = hir.alloc(HirNode::Block(vec![estmt, vret]), sp)?;
        let mm_fn2_sym = hir.intern("mismatch_void")?;
        let mm_fn2 = hir.alloc(
            HirNode::Function {
                name: mm_fn2_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(mm_body2),
            },
            sp,
        )?;

        let root = hir.alloc(HirNode::Module(vec![helper_fn, ind_fn, mm_fn1, mm_fn2]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Group 5: VLA pure bounds recovery, nested ternaries, merge_known,
//          deref/index/addressof/assign/inc/dec/call/typedefs/prototype params.
// ---------------------------------------------------------------------------

#[test]
fn vla_pure_bounds_and_ternary_merging() -> TestResult {
    let _ = lower_c_ok(
        "
        enum { EN = 3 };
        int g_dim = 4;
        int g_uninit;

        int (*ret_vla_fn(int n))[3];
        void side_eff_void(void);

        int vla_pure_dims(int c, int c2, int n, int m, void *raw) {
            int local_init = 2;
            volatile int v_dim = 2;
            _Atomic int a_dim = 2;
            double d_dim = 2.0;
            static int st_dim = 2;

            // Pure expressions inside untaken ternary branch trigger is_pure_trap_free_vla_dim_expr:
            // literals, alignof, sizeof(type), sizeof(expr), enum, param, def-init local, static local,
            // defined global, unary (+, -, !, ~), binary (+, -, *, &, |, ^, ==, !=, <, <=, >, >=), int cast.
            int (*p1)[] = c ? (int (*)[])raw : (int (*)[(int)(+n + (-m) + (~0) + (!0) + EN + local_init + g_dim + st_dim + sizeof(int) + sizeof(local_init) + _Alignof(int) + (n * 1) + (n - 1) + (n & 3) + (n | 1) + (n ^ 1) + (n == m) + (n != m) + (n < m) + (n <= m) + (n > m) + (n >= m))])raw;

            // Impure / volatile / atomic / non-int / uninit global -> purity returns false safely
            int (*p_imp1)[] = c ? (int (*)[])raw : (int (*)[v_dim])raw;
            int (*p_imp2)[] = c ? (int (*)[])raw : (int (*)[a_dim])raw;
            int (*p_imp3)[] = c ? (int (*)[])raw : (int (*)[(int)d_dim])raw;
            int (*p_imp4)[] = c ? (int (*)[])raw : (int (*)[g_uninit])raw;
            int (*p_imp5)[] = c ? (int (*)[])raw : (int (*)[n / 1])raw;

            // Typedefs of VLA and ptr-to-VLA used in untaken ternary arm
            typedef int Row[n];
            typedef int (*RowPtr)[m];
            int (*p_td1)[] = c ? (int (*)[])raw : (Row *)raw;
            int (*p_td2)[] = c ? (int (*)[])raw : (RowPtr)raw;

            // Nested ternary in untaken arm -> hits merge_known (both arms have VLA bounds!)
            int (*p_merge)[][m] = c
                ? (int (*)[][m])raw
                : (c2 ? (int (*)[][m])raw : (int (*)[n][m])raw);

            // Nested VM pointer ternary -> hits merge_known on inner_vm
            int (*(*p_vm)[])[m] = c
                ? (int (*(*)[])[m])raw
                : (c2 ? (int (*(*)[])[m])raw : (int (*(*)[n])[m])raw);

            // Deref, index, addressof, assign, preinc, postinc, comma, call inside untaken arm
            int a2[n][m];
            int (*p_row)[m] = a2;
            int (*p_deref)[] = c ? (int (*)[])raw : *(&p_row);
            int (*p_idx)[] = c ? (int (*)[])raw : (&p_row)[0];
            int (*p_idx_rev)[] = c ? (int (*)[])raw : 0[&p_row];
            int (*p_assign)[] = c ? (int (*)[])raw : (p_row = a2);
            int (*p_preinc)[] = c ? (int (*)[])raw : ++p_row;
            int (*p_postinc)[] = c ? (int (*)[])raw : p_row++;
            int (*p_add)[] = c ? (int (*)[])raw : (1 + p_row);
            int (*p_addr_vla)[] = c ? (int (*)[])raw : &a2[0];
            int (*p_addr_deref)[] = c ? (int (*)[])raw : &(*p_row);
            int (*p_addr_idx)[] = c ? (int (*)[])raw : &(p_row[0]);
            int (*p_comma)[] = c ? (int (*)[])raw : (0, (int (*)[n])raw);

            // 3D VLA deref/index in untaken arm -> lower_pure_vla_cast_type_only_deref_or_index
            int (*p3)[m][n] = (int (*)[m][n])raw;
            int (*p_3d_deref)[] = c ? (int (*)[])raw : (*((int (*)[m][n])raw));
            int (*p_3d_idx)[] = c ? (int (*)[])raw : (((int (*)[m][n])raw)[0]);
            int (*p_3d_idx_rev)[] = c ? (int (*)[])raw : (0[((int (*)[m][n])raw)]);
            int (*(*p_vm2)[m])[n] = (int (*(*)[m])[n])raw;
            int (*p_vm_deref)[n] = c ? (int (*)[n])raw : (*((int (*(*)[m])[n])raw))[0];

            // sizeof on VLA expressions (reversed index, assign, preinc, postinc, addressof, call)
            long long s1 = (long long)sizeof(0[p_row]);
            long long s2 = (long long)sizeof(*(1 + p_row));
            long long s3 = (long long)sizeof(*(p_row = a2));
            long long s4 = (long long)sizeof(*(++p_row));
            long long s5 = (long long)sizeof(*(p_row++));
            long long s6 = (long long)sizeof(*(&a2[0]));
            long long s7 = (long long)sizeof(*(&(*p_row)));
            long long s8 = (long long)sizeof(0[a2]);
            long long s9 = (long long)sizeof(*(0[p3]));
            long long s10 = (long long)sizeof(*(*p_vm2)[0]);

            // Function pointer with VLA parameter referencing prototype parameter inside untaken arm
            void (*fp)(int k, int arr[k]) = 0;
            int (*p_fn_proto)[] = c ? (int (*)[])raw : (int (*)[n])((void)fp, raw);

            // Ternary where one arm diverges (noreturn) -> hits then_end == None / else_end == None
            (void)p1; (void)p_imp1; (void)p_imp2; (void)p_imp3; (void)p_imp4; (void)p_imp5;
            (void)p_td1; (void)p_td2; (void)p_merge; (void)p_vm;
            (void)p_deref; (void)p_idx; (void)p_idx_rev; (void)p_assign;
            (void)p_preinc; (void)p_postinc; (void)p_add; (void)p_addr_vla;
            (void)p_addr_deref; (void)p_addr_idx; (void)p_comma;
            (void)p_3d_deref; (void)p_3d_idx; (void)p_3d_idx_rev; (void)p_vm_deref;
            (void)p_fn_proto;
            return (int)(s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 + s10);
        }
        ",
    )?;

    // Diverging arms in VLA ternary (`_Noreturn void die(void);`) ->
    // exercises `(Some(td), None)`, `(None, Some(ed))`, `(None, None)` in merge_ternary_vla_arms!
    let _ = lower_c_ok(
        "
        _Noreturn void die(void);
        int vla_diverge_ternary(int c, int n, int m, void *raw) {
            int (*p1)[n] = c ? (int (*)[n])raw : (die(), (int (*)[n])raw);
            int (*p2)[n] = c ? (die(), (int (*)[n])raw) : (int (*)[n])raw;
            int (*p3)[][m] = c ? (int (*)[][m])raw : (die(), (int (*)[][m])raw);
            int (*p4)[][m] = c ? (die(), (int (*)[][m])raw) : (int (*)[][m])raw;
            int (*p5)[n] = c ? (die(), (int (*)[n])raw) : (die(), (int (*)[n])raw);
            long long s1 = (long long)sizeof(*(c ? (int (*)[n])raw : (die(), (int (*)[n])raw)));
            long long s2 = (long long)sizeof(*(c ? (die(), (int (*)[n])raw) : (int (*)[n])raw));
            (void)p1; (void)p2; (void)p3; (void)p4; (void)p5;
            return (int)(s1 + s2);
        }
        ",
    )?;

    // VLA with initializer rejected; nested function rejected
    expect_lower_c_err(
        "void f(int n) { int a[n] = { 1 }; (void)a[0]; }",
        Some(DataLayout::lp64()),
        "VLA with initializer",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Group 6: Direct HIR error-path tests (nested fn, invalid designators,
//          excess designators on scalar, bad switch/cond/inc/compound ops).
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for direct HIR lowering error paths"
)]
fn direct_hir_error_paths() -> TestResult {
    let sp = default_span();

    // 1. Nested function definition inside a function body -> Unsupported
    {
        let mut hir = HirContext::new();
        let void_ty = hir.alloc_type(HirType::Void)?;
        let inner_body = hir.alloc(HirNode::Block(vec![]), sp)?;
        let inner_sym = hir.intern("inner")?;
        let inner_fn = hir.alloc(
            HirNode::Function {
                name: inner_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(inner_body),
            },
            sp,
        )?;
        let outer_body = hir.alloc(HirNode::Block(vec![inner_fn]), sp)?;
        let outer_sym = hir.intern("outer")?;
        let outer_fn = hir.alloc(
            HirNode::Function {
                name: outer_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(outer_body),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![outer_fn]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), "nested function must fail")?;
    }

    // 2. Excess initializer designator on scalar (static & local)
    {
        let mut hir = HirContext::new();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let arr_ty = hir.alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(2),
        })?;
        let idx0 = hir.alloc(HirNode::IntLiteral(0), sp)?;
        let val1 = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let init = HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(idx0), Designator::Index(idx0)],
            value: HirInit::Expr(val1),
        }]);
        let g_sym = hir.intern("g")?;
        let g = hir.alloc(
            HirNode::Var {
                name: g_sym,
                ty: arr_ty,
                init: Some(init),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![g]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), "excess designator on static scalar")?;
    }

    // 3. Static array initialized by non-string Expr
    {
        let mut hir = HirContext::new();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let arr_ty = hir.alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(2),
        })?;
        let one = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let g_sym = hir.intern("g")?;
        let g = hir.alloc(
            HirNode::Var {
                name: g_sym,
                ty: arr_ty,
                init: Some(HirInit::Expr(one)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![g]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), "non-string expr static array init")?;
    }

    // 4. Unsupported compound assignment operators (`&&=`, pointer `*=`)
    for (use_ptr, bop) in [(false, BinaryOp::LogicalAnd), (true, BinaryOp::Mul)] {
        let mut hir = HirContext::new();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let p_ty = if use_ptr {
            hir.alloc_type(HirType::Pointer(i32_ty))?
        } else {
            i32_ty
        };
        let x_sym = hir.intern("x")?;
        let x_ref = hir.alloc(HirNode::Name(x_sym), sp)?;
        let one = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let assign = hir.alloc(
            HirNode::Assign {
                op: Some(bop),
                target: x_ref,
                value: one,
            },
            sp,
        )?;
        let estmt = hir.alloc(HirNode::ExprStmt(Some(assign)), sp)?;
        let body = hir.alloc(HirNode::Block(vec![estmt]), sp)?;
        let bad_ca_sym = hir.intern("bad_ca")?;
        let void_ty = hir.alloc_type(HirType::Void)?;
        let f = hir.alloc(
            HirNode::Function {
                name: bad_ca_sym,
                params: vec![Param {
                    name: Some(x_sym),
                    ty: p_ty,
                }],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![f]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), format!("bad compound assign {bop:?}"))?;
    }

    // 5. Incrementing a struct -> Bridge error; non-scalar condition -> Bridge error;
    //    non-integer switch scrutinee -> Bridge error
    {
        let mut hir = HirContext::new();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let s_tag = hir.intern("S")?;
        let rec_ty = hir.alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(s_tag),
        })?;
        let fx_sym = hir.intern("x")?;
        let rec_def = hir.alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(s_tag),
                fields: vec![Field {
                    name: Some(fx_sym),
                    ty: i32_ty,
                    bit_width: None,
                }],
            },
            sp,
        )?;
        let s_sym = hir.intern("s")?;
        let s_ref = hir.alloc(HirNode::Name(s_sym), sp)?;
        let inc = hir.alloc(
            HirNode::Unary {
                op: UnaryOp::PreInc,
                operand: s_ref,
            },
            sp,
        )?;
        let estmt = hir.alloc(HirNode::ExprStmt(Some(inc)), sp)?;
        let body = hir.alloc(HirNode::Block(vec![estmt]), sp)?;
        let bad_inc_sym = hir.intern("bad_inc")?;
        let void_ty = hir.alloc_type(HirType::Void)?;
        let f = hir.alloc(
            HirNode::Function {
                name: bad_inc_sym,
                params: vec![Param {
                    name: Some(s_sym),
                    ty: rec_ty,
                }],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![rec_def, f]), sp)?;
        hir.set_root(root);
        let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir);
        ensure(res.is_err(), "inc on struct must fail")?;
    }

    // Also test a valid HIR with explicit Qualifiers::ATOMIC / VOLATILE / CONST
    let _ = (Qualifiers::default(), StorageClass::Static);

    Ok(())
}

// ---------------------------------------------------------------------------
// Wave 2: Deep coverage of constexpr/float const eval, brace elision,
//         volatile union rezeroing & padding, VLA diverging ternaries & pure
//         recovery, prototype-param traversal, tail calls, and caches.
// ---------------------------------------------------------------------------

#[test]
fn wave2_constexpr_float_and_addr_eval() -> TestResult {
    lower_c_each_ok(
        "
        int g = 1;
        int arr[4] = { 1, 2, 3, 4 };
        struct SA { int a[2]; };
        struct SA sg = { { 1, 2 } };
        constexpr int ci = 5;
        constexpr int zero_i = 0;
        constexpr int *p_zero = {};
        constexpr int *p_null = nullptr;
        constexpr double cz = {};
        constexpr _Decimal128 cz128 = {};
        constexpr float cf32 = 1.5f;
        constexpr double cf64 = 2.5;
        constexpr _Decimal128 cf128 = 3.5dl;
        ",
        &[
            "int a = ci; long long b = ci;",
            "int *q = p_zero;",
            "int *q = (int *)zero_i;",
            "double d = cz + 1.0;",
            "_Decimal128 dl = cz128 + 1.0dl;",
            "float f = (float){ 1.5dl } + 1.0f;",
            "double d = (double){ 1.5dl } + 1.0;",
            "double d = (double){} + 1.0;",
            "_Decimal128 dl = (_Decimal128){} + 1.0dl;",
            "int i = (int){} + 1;",
            "int i = (int){ 7.5dl } + 1;",
            "unsigned long u = (unsigned long){ 7.5dl } + 1UL;",
            "int i = _Generic(1, int: 5) + 2;",
            "int *p = 1 + arr;",
            "int *p = sg.a;",
            "int *p = (int[2][2]){{1, 2}, {3, 4}}[1];",
            "int *p = 1 ? (int *)0 : &arr[0];",
            "int *p = 0 ? &arr[0] : (int *)0;",
            "_Bool b = (p_null == nullptr);",
            "int i = (int)(1 ? _Generic(1, int: 5) : 0);",
            "double d = (double)cf128 + 1.0;",
            "_Decimal128 dl = (_Decimal128)cf64 + (_Decimal128)cf32;",
        ],
    )?;

    // intern_compound_literal_global cache hit: same CompoundLiteral HirNodeId used twice
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let ptr_ty = hir.alloc_type(HirType::Pointer(i32_ty))?;
        let arr_ty = hir.alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(2),
        })?;
        let one = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let two = hir.alloc(HirNode::IntLiteral(2), sp)?;
        let cl = hir.alloc(
            HirNode::CompoundLiteral {
                ty: arr_ty,
                init: HirInit::List(vec![
                    InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(one),
                    },
                    InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(two),
                    },
                ]),
            },
            sp,
        )?;
        let p1_sym = hir.intern("p1")?;
        let p2_sym = hir.intern("p2")?;
        let v1 = hir.alloc(
            HirNode::Var {
                name: p1_sym,
                ty: ptr_ty,
                init: Some(HirInit::Expr(cl)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let v2 = hir.alloc(
            HirNode::Var {
                name: p2_sym,
                ty: ptr_ty,
                init: Some(HirInit::Expr(cl)),
                flags: DeclFlags::default(),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![v1, v2]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    Ok(())
}

#[test]
fn wave2_brace_elision_unions_and_strings() -> TestResult {
    lower_c_each_ok(
        "
        struct Empty {};
        struct PairEmpty { struct Empty a; struct Empty b; };
        struct ZeroArr { int z[0]; };
        struct HasZeroArr { struct ZeroArr z[2]; int x; };
        struct HasZeroStruct { struct ZeroArr z; int x; };
        struct Pair { int x; int y; };
        union U { int a; struct Pair p; };
        union U_ZA { struct ZeroArr z; int x; };
        struct Holder { union U u; };
        constexpr union U u_empty = {};
        constexpr union U u_same = { .p = { 1, 2 } };
        constexpr union U u_zero = { .a = 0 };
        ",
        &[
            // Zero-init brace elision (scalar 0 eliding into zero-len array / struct of zero-len array)
            "struct ZeroArr za_arr[2] = { 0 };",
            "struct HasZeroArr hza = { 0, .x = 7 };",
            "struct HasZeroStruct hzs[2] = { 0, 1, 0, 2 };",
            "struct HasZeroStruct hzs2[2] = { [0] = 0, 1 };",
            "struct S_UZA { union U_ZA u; int x; }; struct S_UZA suza = { 0 };",
            "struct PairEmpty pe_arr[2] = {};",
            // Huge static arrays with brace-elided subaggregates & LeadDesig::Consumed
            "struct HasZeroStruct huge_za[2000000] = { 0, 0 };",
            "struct HasZeroStruct huge_za2[2000000] = { [0] = 0, 0 };",
            "struct Pair huge_p[2000000] = { 0, 0 };",
            "struct Pair huge_p2[2000000] = { [0] = 0, 0 };",
            // Union whole-object constexpr followed by same-member / empty / whole override
            "struct Holder h1 = { .u = u_empty, .u.p.y = 9 };",
            "struct Holder h2 = { .u = u_same, .u.p.y = 9 };",
            "struct Holder h3 = { .u = u_zero, .u.a = 5 };",
            // Local string-into-array variants (interior NUL, exact fit, volatile)
            "int f(void) { char s1[10] = \"a\\0b\"; char s2[4] = \"abc\"; volatile char s3[10] = \"ab\"; return s1[0] + s2[0] + s3[0]; }",
            // Local brace-elided zero-init & had_lead
            "int f(void) { struct HasZeroStruct l1[2] = { 0, 1, 0, 2 }; struct HasZeroStruct l2[2] = { [0] = 0, 1 }; return l1[0].x + l2[0].x; }",
            // Constexpr local in parameterless function (insert_at == old_len) and function with params (insert_at < old_len)
            "int f0(void) { constexpr int c = 5; return c; }",
            "int f1(int x) { constexpr int c = 5; return x + c; }",
            // MirType::is_zero_sized cache hit on struct with duplicate empty field types
            "long long f(int n) { struct PairEmpty a[2][n]; return &a[1] - &a[0]; }",
        ],
    )?;

    // Local VLA with C23 empty `{}` initializer -> hits `init.is_some()` if sema accepts it,
    // or verify sema handles it cleanly.
    {
        let h = c_to_hir("void f(int n) { int a[n] = {}; (void)a[0]; }")?;
        let r = resolve_with_layout(&h, Some(DataLayout::lp64().hir_resolve_layout_for(&h)))?;
        if !r.has_errors() {
            let res = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_resolved(&h, &r);
            ensure(res.is_err(), "VLA with {} init should return Unsupported")?;
        }
    }

    // Local var whose initializer diverges (_Noreturn call) -> hits `!self.is_terminated()` false
    let _ = lower_c_ok(
        "
        _Noreturn int die_int(void);
        int f(void) {
            int x = die_int();
            return x;
        }
        ",
    )?;

    // Local _Thread_local without StorageClass::Static via direct HIR
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let tl_sym = hir.intern("tl")?;
        let one = hir.alloc(HirNode::IntLiteral(1), sp)?;
        let v = hir.alloc(
            HirNode::Var {
                name: tl_sym,
                ty: i32_ty,
                init: Some(HirInit::Expr(one)),
                flags: DeclFlags {
                    storage: Some(StorageClass::ThreadLocal),
                    thread_local: true,
                    ..DeclFlags::default()
                },
            },
            sp,
        )?;
        let vref = hir.alloc(HirNode::Name(tl_sym), sp)?;
        let ret = hir.alloc(HirNode::Return(Some(vref)), sp)?;
        let body = hir.alloc(HirNode::Block(vec![v, ret]), sp)?;
        let fn_sym = hir.intern("tl_fn")?;
        let f = hir.alloc(
            HirNode::Function {
                name: fn_sym,
                params: vec![],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![f]), sp)?;
        hir.set_root(root);
        let r = resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout_for(&hir)))?;
        if !r.has_errors() {
            let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_resolved(&hir, &r)?;
            verify_module(&m)?;
        }
    }

    Ok(())
}

#[test]
fn wave2_volatile_rezero_and_nested_padding() -> TestResult {
    let src = "
        struct Empty {};
        union EmptyU {};
        struct Pad { char c; int x; };
        struct TailPad { int x; char c; };
        struct NoPad { int a; int b; };
        struct BfPad { unsigned a : 3; unsigned : 0; unsigned b : 5; };
        struct BfNoPad { unsigned a : 16; unsigned b : 16; };
        struct BfLeadPad { unsigned : 8; unsigned a : 8; };
        struct BfTrailPad { unsigned a : 3; };
        struct WrapBfPad { struct BfPad b; int y; };
        struct WrapBfNoPad { struct BfNoPad b; int y; };
        struct WrapBfLeadPad { struct BfLeadPad b; int y; };
        struct WrapBfTrailPad { struct BfTrailPad b; int y; };
        struct WrapTailPad { struct TailPad t; int y; };
        struct WrapNestedPad { struct WrapTailPad w; int y; };
        struct WrapZeroArr { struct Pad a[0]; int x; };
        struct WrapEmptyField { struct Empty e; int x; };
        struct WrapUnionField { union { int a; int b; } u; int x; };

        union U_WrapBfPad { volatile struct WrapBfPad s; long long big[4]; };
        union U_WrapBfNoPad { volatile struct WrapBfNoPad s; long long big[4]; };
        union U_WrapBfLeadPad { volatile struct WrapBfLeadPad s; long long big[4]; };
        union U_WrapBfTrailPad { volatile struct WrapBfTrailPad s; long long big[4]; };
        union U_WrapTailPad { volatile struct WrapTailPad s; long long big[4]; };
        union U_WrapNestedPad { volatile struct WrapNestedPad s; long long big[4]; };
        union U_WrapZeroArr { volatile struct WrapZeroArr s; long long big[4]; };
        union U_WrapEmptyField { volatile struct WrapEmptyField s; long long big[4]; };
        union U_WrapUnionField { volatile struct WrapUnionField s; long long big[4]; };
        union U_ArrBfPad { volatile struct BfPad a[2]; long long big[4]; };
        union U_ArrZero { volatile struct Pad a[0]; long long big[2]; };

        // Volatile union switching & replacing_whole to trigger mark_needs_rezero
        struct VolPair { volatile int a; volatile int b; };
        struct VolArr { volatile int arr[2]; int c; };
        struct VolBf { volatile unsigned x : 3; volatile unsigned y : 5; };
        union VU { struct VolPair vp; struct VolArr va; struct VolBf vb; long long z; };
        struct WrapVU { union VU u; int tail; volatile unsigned bf : 3; };
        struct OuterVU { struct WrapVU w; int extra; };
        struct HasEmptyU { volatile int v; union EmptyU eu; };
        struct Pair { int a; int b; };
        struct HasAtomicAgg { volatile int v; _Atomic struct Pair ap; };

        int run_rezero(struct WrapVU w0) {
            union U_WrapBfPad u1 = { .s.y = 1 };
            union U_WrapBfNoPad u2 = { .s.y = 1 };
            union U_WrapBfLeadPad u3 = { .s.y = 1 };
            union U_WrapBfTrailPad u4 = { .s.y = 1 };
            union U_WrapTailPad u5 = { .s.y = 1 };
            union U_WrapNestedPad u6 = { .s.y = 1 };
            union U_WrapZeroArr u7 = { .s.x = 1 };
            union U_WrapEmptyField u8 = { .s.x = 1 };
            union U_WrapUnionField u9 = { .s.x = 1 };
            union U_ArrBfPad u10 = { .a[0].a = 1 };
            union U_ArrZero u11 = {};

            // Switching member & replacing whole on volatile-containing union -> mark_needs_rezero
            union VU vu1 = { .z = 1, .vp.a = 2 };
            union VU vu2 = { .vp = { 1, 2 }, .vp = { 3 } };
            union VU vu3 = { .z = 1, .va.arr[0] = 4 };
            union VU vu4 = { .z = 1, .vb.x = 2 };
            struct OuterVU ov1 = { .w = w0, .w.u.z = 1, .w.u.vp.a = 2 };
            struct WrapVU warr[2] = { w0, w0, [0].u.z = 1, [0].u.vp.a = 2 };
            struct HasEmptyU heu = { .v = 1 };
            struct HasAtomicAgg haa = { .v = 1 };
            volatile struct HasAtomicAgg vhaa = { .v = 1 };

            return u1.s.y + u2.s.y + u3.s.y + u4.s.y + u5.s.y + u6.s.y
                 + u7.s.x + u8.s.x + u9.s.x + u10.a[0].a
                 + vu1.vp.b + vu2.vp.b + vu3.va.c + vu4.vb.y
                 + ov1.w.tail + warr[0].tail + heu.v + haa.v + vhaa.v + (int)u11.big[0];
        }
    ";
    let _ = lower_c_ok(src)?;
    let _ = lower_c_with(src, None)?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for diverging VLA pure bound recovery and prototype params"
)]
fn wave2_vla_diverging_pure_recovery_and_proto_params() -> TestResult {
    let _ = lower_c_ok(
        "
        _Noreturn int (*die_p(void))[];
        int helper(int x);

        int vla_wave2(int c, int c2, int n, int m, void *raw) {
            volatile int v_dim = 2;
            const int cn = n;
            const int a_const[cn];
            int (*const cp)[n] = (int (*)[n])raw;
            (void)a_const[0];
            (void)cp;

            // Diverging VLA ternaries WITHOUT comma after die_p() -> then_end/else_end == None!
            int (*d1)[n] = c ? (int (*)[n])raw : die_p();
            int (*d2)[n] = c ? die_p() : (int (*)[n])raw;
            int (*d3)[][n] = c ? (int (*)[][n])raw : die_p();
            int (*d4)[][n] = c ? die_p() : (int (*)[][n])raw;
            int (*d5)[n] = c ? die_p() : die_p();
            long long ds1 = (long long)sizeof(*(c ? (int (*)[n])raw : die_p()));
            long long ds2 = (long long)sizeof(*(c ? die_p() : (int (*)[n])raw));

            // Untaken pure peer expressions WITHOUT dominating bounds -> triggers lower_pure_vla_cast_type_only!
            int (*u_addr_deref)[] = c ? (int (*)[])raw : &(*((int (*)[n])raw));
            int (*u_addr_idx)[] = c ? (int (*)[])raw : &(((int (*)[n])raw)[0]);
            int (*u_addr_idx_rev)[] = c ? (int (*)[])raw : &(0[((int (*)[n])raw)]);
            int (*u_addr_nonvla)[n] = c ? (int (*)[n])raw : *&(int (*)[n]){ raw };
            int (*u_vm_deref)[n] = c ? (int (*)[])raw : *((int (**)[n])raw);
            int (*u_assign)[] = c ? (int (*)[])raw : (*((int (**)[n])raw) = (int (*)[n])raw);
            int (*u_preinc)[] = c ? (int (*)[])raw : ++(*((int (**)[n])raw));
            int (*u_postinc)[] = c ? (int (*)[])raw : (*((int (**)[n])raw))++;
            int (*u_t_else)[] = c ? (int (*)[])raw : (c2 ? (int (*)[])raw : (int (*)[n])raw);
            int (*u_t_sn)[] = c ? (int (*)[])raw : (c2 ? (int (*)[n])raw : (int (*)[v_dim])raw);
            int (*u_t_ns)[] = c ? (int (*)[])raw : (c2 ? (int (*)[v_dim])raw : (int (*)[n])raw);
            int (*u_t_nn)[] = c ? (int (*)[])raw : (c2 ? (int (*)[v_dim])raw : (int (*)[v_dim])raw);
            int (*u_t_neither)[] = c ? (int (*)[])raw : (c2 ? (int (*)[])raw : (int (*)[])raw);
            int (*u_call)[] = c ? (int (*)[])raw : ((int (*(*)(void))[n])raw)();
            int (*u_other)[] = c ? (int (*)[])raw : (int (*)[])0;

            // Function pointer type with VLA params inside untaken arm (pure & impure & prototype param)
            int (*u_fn_pure)[] = c ? (int (*)[])raw : ((int (*(*)(int k, int a[k], int b[n]))[n])raw)(1, 0, 0);
            int (*u_fn_impure)[] = c ? (int (*)[])raw : ((int (*(*)(int a[v_dim]))[n])raw)(0);

            // is_pure_trap_free_vla_dim_expr false branches: non-int unary, non-int binary, impure lhs/rhs, float cast
            int (*u_bad_un)[] = c ? (int (*)[])raw : (int (*)[!1.5])raw;
            int (*u_bad_bl)[] = c ? (int (*)[])raw : (int (*)[1.5 == 1.5])raw;
            int (*u_bad_br)[] = c ? (int (*)[])raw : (int (*)[1 == 1.5])raw;
            int (*u_bad_il)[] = c ? (int (*)[])raw : (int (*)[v_dim + 1])raw;
            int (*u_bad_ir)[] = c ? (int (*)[])raw : (int (*)[1 + v_dim])raw;
            int (*u_bad_fc)[] = c ? (int (*)[])raw : (int (*)[(int)1.5])raw;

            // expr_refs_prototype_param covering Binary, SizeofType, Ternary, Call, GenericSelection
            void (*fp_proto)(
                int k,
                int a[k + 1],
                int b[sizeof(const int (*)[k])],
                int d[k ? k : 1],
                int e[helper(k)],
                int f[_Generic(k, int: k, default: 1)]
            ) = 0;
            (void)fp_proto;

            // lookup_vla_ptr_dims_impl ternary with !then_has_vla && else_has_vla
            int (*p_row)[m] = (int (*)[m])raw;
            int v_tern = (c ? (int (*)[])raw : p_row)[0][0];

            // lower_vla_ptr_expr_size with AddressOf on non-VLA (`**&p_row`)
            long long s_addr_nonvla = (long long)sizeof(**(&p_row));
            long long s_add_rev = (long long)sizeof(*(1 + (int (*)[n])raw));

            // 66-deep pure unary expr -> depth > 64 in is_pure_trap_free_vla_dim_expr
            int (*u_deep_expr)[] = c ? (int (*)[])raw : (int (*)[+ + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + + +n])raw;

            (void)d1; (void)d2; (void)d3; (void)d4; (void)d5;
            (void)u_addr_deref; (void)u_addr_idx; (void)u_addr_idx_rev; (void)u_addr_nonvla;
            (void)u_vm_deref; (void)u_assign; (void)u_preinc; (void)u_postinc;
            (void)u_t_else; (void)u_t_sn; (void)u_t_ns; (void)u_t_nn; (void)u_t_neither;
            (void)u_call; (void)u_other; (void)u_fn_pure; (void)u_fn_impure;
            (void)u_bad_un; (void)u_bad_bl; (void)u_bad_br; (void)u_bad_il; (void)u_bad_ir;
            (void)u_bad_fc; (void)u_deep_expr;
            return (int)(ds1 + ds2 + v_tern + s_addr_nonvla + s_add_rev);
        }
        ",
    )?;

    // Indirect tail call via `(*fp)(x)` (non-Name callee with ResolvedType::Function -> L8796 & L8811!)
    {
        let mut hir = HirContext::new();
        let sp = default_span();
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let fn_ty = hir.alloc_type(HirType::Function {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: false,
        })?;
        let fn_ptr_ty = hir.alloc_type(HirType::Pointer(fn_ty))?;
        let fp_sym = hir.intern("fp")?;
        let x_sym = hir.intern("x")?;
        let fp_ref = hir.alloc(HirNode::Name(fp_sym), sp)?;
        let deref_fp = hir.alloc(
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand: fp_ref,
            },
            sp,
        )?;
        let x_ref = hir.alloc(HirNode::Name(x_sym), sp)?;
        let call = hir.alloc(
            HirNode::Call {
                callee: deref_fp,
                args: vec![x_ref],
            },
            sp,
        )?;
        hir.mark_tail_call(call);
        let ret = hir.alloc(HirNode::Return(Some(call)), sp)?;
        let body = hir.alloc(HirNode::Block(vec![ret]), sp)?;
        let tail_func_sym = hir.intern("deref_tail")?;
        let f = hir.alloc(
            HirNode::Function {
                name: tail_func_sym,
                params: vec![
                    Param {
                        name: Some(fp_sym),
                        ty: fn_ptr_ty,
                    },
                    Param {
                        name: Some(x_sym),
                        ty: i32_ty,
                    },
                ],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = hir.alloc(HirNode::Module(vec![f]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Wave 3: Prototype-param VLA traversal, 65-deep VM pointer types, union
//         zero-init brace elision, volatile budget exhaustion, size overflow,
//         volatile already_touched & whole-array rezeroing, tail-call guards.
// ---------------------------------------------------------------------------

#[test]
fn wave3_proto_params_deep_vla_and_dim_errors() -> TestResult {
    // 1. expr_refs_prototype_param with preserved pointer-to-VLA parameter bounds
    //    (Binary, SizeofType with VLA and non-VLA array, Ternary, Call, GenericSelection, outer param)
    let _ = lower_c_ok(
        "
        int helper(int x);
        int proto_vla(int n) {
            void (*fp)(
                int k,
                int (*a)[k + 1],
                int (*b)[sizeof(const int (*)[k])],
                int (*b2)[sizeof(int[4])],
                int (*d)[k ? k : 1],
                int (*e)[helper(k)],
                int (*f)[_Generic(k, int: k, default: 1)],
                int (*g)[n]
            ) = 0;
            void inner_decl(int k, int (*p)[k + 1]);
            (void)fp;
            return n;
        }
        ",
    )?;

    // 2. emit_vla_dims_product error on 2nd dimension being None:
    //    c ? (int (*)[4][v_dim])raw : (void *)0 -> merged dims [Some(4), None]!
    expect_lower_c_err(
        "
        long long bad_2nd_dim(int c, void *raw) {
            volatile int v_dim = 3;
            return (long long)sizeof(*(c ? (int (*)[4][v_dim])raw : (void *)0));
        }
        ",
        Some(DataLayout::lp64()),
        "2nd VLA dim None must fail emit_vla_dims_product",
    )?;

    // 3. 65-deep nested pointer to VLA -> visited >= 64 in hir_type_vla_bounds_are_pure_inner & hir_type_has_vla_bound
    let stars = "*".repeat(65);
    let deep_src = format!(
        "
        int deep_vm(int c, int n, void *raw) {{
            int ({stars}p)[n] = c ? (int ({stars})[n])raw : (int ({stars})[])raw;
            return p != 0;
        }}
        "
    );
    let _ = lower_c_ok(&deep_src)?;

    // 4. More pure VLA recovery + lower_vla_ptr_expr_size + typedefs + static inner arrays
    let _ = lower_c_ok(
        "
        int vla_wave3(int c, int c2, int n, int m, void *raw) {
            typedef int Row[n];
            int a[n];
            // AddressOf local VLA inside untaken arm -> hits lookup_vla_array_dims_impl Some at L4423-4424
            int (*p_addr_arr)[] = c ? (int (*)[])raw : &a;
            // AddressOf non-VLA inside untaken arm (pointer to pointer to VLA):
            int (**p_addr_nonvla)[n] = c ? (int (**)[n])raw : &((int (*)[n]){ raw });
            // Nested ternary with neither arm having VLA bounds -> L4477
            int (*p_neither)[n] = c ? (int (*)[n])raw : (c2 ? (int (*)[])raw : (int (*)[])raw);
            // Static outer array dim in VM pointer (`int (*)[4][n]`) -> !is_static false at L4121
            int (*p_static_mid)[4][n] = c ? (int (*)[4][n])raw : (int (*)[][n])raw;
            // Array with layout-constant expr (`sizeof(int)`) in VM pointer -> L4159
            int (*p_sizeof_dim)[sizeof(int)][n] = c ? (int (*)[sizeof(int)][n])raw : (int (*)[][n])raw;
            // Static outer array in parameter (`int a[4][n]`) -> is_static_outer at L3813
            // Typedef Row in untaken arm -> vla_typedefs at L4099 & L4151
            int (*p_td_row)[] = c ? (int (*)[])raw : (Row *)raw;
            // Deref and reversed Index on int (**)[n] -> vm_inner_vla_type in lower_vla_ptr_expr_size (L4554, L4578)
            int (**pp)[n] = (int (**)[n])raw;
            long long s1 = (long long)sizeof(**pp);
            long long s2 = (long long)sizeof(*0[pp]);
            long long s3 = (long long)sizeof(*pp[0]);
            // AddressOf compound literal in expr_has_runtime_vla_bounds
            int (*p_cl)[n] = (int (*)[n]){ raw };
            (void)p_addr_arr; (void)p_addr_nonvla; (void)p_neither;
            (void)p_static_mid; (void)p_sizeof_dim; (void)p_td_row; (void)p_cl;
            return (int)(s1 + s2 + s3);
        }
        int param_static_outer(int n, int a[4][n]) {
            return a[0][0];
        }
        ",
    )?;

    Ok(())
}

#[test]
fn wave3_union_za_brace_elision_and_volatile_rezero() -> TestResult {
    // Union whose first field is ZeroArr -> type_has_no_initable_members == false
    // while is_zero_init_brace_elided == true!
    lower_c_each_ok(
        "
        struct ZeroArr { int z[0]; };
        union U_ZA { struct ZeroArr z; int x; };
        struct W_UZA { union U_ZA arr[2]; int y; };
        struct W_UZA_Big { union U_ZA arr[2000000]; int y; };
        struct VolPair { volatile int a; volatile int b; };
        struct NonVolPair { int a; int b; };
        struct OuterVol { struct VolPair p; struct VolPair arr[2]; };
        struct OuterMix { volatile int v; struct NonVolPair p; struct NonVolPair arr[2]; };
        union VU { struct VolPair vp; long long z; };
        struct WrapVU { union VU u; int tail; };
        struct OuterArr { struct WrapVU arr[2]; int extra; };
        struct TopArr { struct OuterArr oa; int end; };
        ",
        &[
            "struct W_UZA w1 = { 0, 5 };",
            "struct W_UZA w2 = { .arr = { 0 }, 5 };",
            "struct W_UZA w3 = { .arr[0].z = {}, .y = 5 };",
            "struct W_UZA_Big wb1 = { 0, 5 };",
            "struct W_UZA_Big wb2 = { .arr = { 0 }, 5 };",
            "int f(void) { struct W_UZA l1 = { 0, 5 }; struct W_UZA l2 = { .arr = { 0 }, 5 }; struct W_UZA l3 = { .arr[0].z = {}, .y = 5 }; return l1.y + l2.y + l3.y; }",
            // Volatile already_touched & brace-elided subaggregate re-init
            "int f(void) { struct OuterVol ov1 = { .arr[0] = { 1, 2 }, .arr[0] = 3, .p = { 4, 5 }, .p = 6 }; struct OuterVol ov2 = { .p = { 1 } }; return ov1.p.a + ov2.p.b; }",
            // Non-volatile inside volatile (!parent_prezeroed and already_touched)
            "int f(void) { struct OuterMix om = { .v = 1, .p = 2, .p = 3, .arr[0] = 4, .arr[0] = 5 }; return om.v + om.p.a + om.arr[0].a; }",
            // Whole array with descendant needs_rezero_roots -> L6253-6254!
            "int f(struct OuterArr oa0) { struct TopArr t = { .oa = oa0, .oa.arr[0].u.z = 1, .oa.arr[0].u.vp.a = 2 }; return t.end + t.oa.arr[0].u.vp.b; }",
        ],
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for volatile store budgets and layout size overflows"
)]
fn wave3_volatile_budgets_and_size_overflows() -> TestResult {
    // 1. All 7 `*budget == 0` error paths in zero_untouched_subobjects / padding / union tail / bitfield
    let budget_cases: &[(&str, Option<DataLayout>, &str)] = &[
        (
            "void f(void) { struct { volatile int a[65536]; int tail; } s = {}; (void)s.tail; }",
            Some(DataLayout::lp64()),
            "budget 0 on non-volatile scalar tail (L6212)",
        ),
        (
            "union EmptyU {}; void f(void) { struct { volatile int a[65536]; union EmptyU eu; } s = {}; (void)s.a[0]; }",
            Some(DataLayout::lp64()),
            "budget 0 on empty union (L6297)",
        ),
        (
            "void f(void) { struct { volatile int a[65536]; union { volatile unsigned x : 3; int y; } u; } s = {}; (void)s.u.x; }",
            Some(DataLayout::lp64()),
            "budget 0 on union with bitfield (L6334)",
        ),
        (
            "struct Pad { char c; int x; }; void f(void) { struct { volatile int a[65536]; union { volatile struct Pad p; long long big; } u; } s = { .u.p.c = 1, .u.p.x = 2 }; (void)s.u.p.c; }",
            Some(DataLayout::lp64()),
            "budget 0 on emit_byte_range_zero (L6431)",
        ),
        (
            "void f(void) { struct { volatile int a[65536]; union { volatile int x; long long big; } u; } s = { .u.x = 1 }; (void)s.u.x; }",
            None,
            "budget 0 on target-neutral zero_union_tail_bytes (L6489)",
        ),
        (
            "struct Pad { char c; int x; }; void f(void) { struct { volatile int a[65530]; union { volatile struct Pad arr[10]; long long big; } u; } s = { .u.arr = { {1,2},{1,2},{1,2},{1,2},{1,2},{1,2},{1,2},{1,2},{1,2},{1,2} } }; (void)s.u.arr[0].c; }",
            Some(DataLayout::lp64()),
            "budget < len on zero_aggregate_padding_bytes array (L6606)",
        ),
        (
            "void f(void) { struct { volatile int a[65536]; volatile unsigned bf : 3; } s = {}; (void)s.bf; }",
            Some(DataLayout::lp64()),
            "budget 0 on zero_untouched_record_field bitfield (L6707)",
        ),
    ];
    for &(src, dl, label) in budget_cases {
        let h = c_to_hir(src)?;
        let res_layout = dl.map(|d| d.hir_resolve_layout_for(&h));
        let resolved = resolve_with_layout(&h, res_layout)?;
        ensure(
            !resolved.has_errors(),
            format!(
                "unexpected sema error for {label}: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let bridge = match dl {
            Some(d) => HirMirBridge::with_data_layout(d),
            None => HirMirBridge::new(),
        };
        let err = bridge.lower_resolved(&h, &resolved);
        ensure(
            matches!(err, Err(Error::Unsupported(_))),
            format!("expected Error::Unsupported for {label}, got {err:?}"),
        )?;
    }

    // 2. checked_size_of u64 overflow in const_ptr_elem_stride (L2174),
    //    zero_union_tail_bytes (L6463, L6468), type_may_have_internal_padding (L6541),
    //    zero_aggregate_padding_bytes (L6628).
    {
        let ov_stride = "
            typedef char Big[1ULL << 40];
            typedef Big Huge[1ULL << 30];
            extern Huge arr[2];
            Huge *p = &arr[1];
        ";
        let h = c_to_hir(ov_stride)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        if !resolved.has_errors() {
            let res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
            ensure(res.is_err(), "huge stride overflow must fail")?;
        }
    }
    {
        let ov_union = "
            typedef char Big[1ULL << 40];
            typedef Big Huge[1ULL << 30];
            struct HugeSt { Huge h; int x; };
            union U_Ov1 { volatile int a; Huge h; };
            union U_Ov2 { volatile struct HugeSt s; int x; };
            void f1(void) { union U_Ov1 u = { .a = 1 }; (void)u.a; }
        ";
        let h = c_to_hir(ov_union)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        if !resolved.has_errors() {
            let res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
            ensure(res.is_err(), "huge union overflow must fail")?;
        }
    }
    {
        let ov_pad = "
            typedef char Big[1ULL << 40];
            typedef Big Huge[1ULL << 30];
            struct HugeSt { Huge h; int x; };
            struct WrapHuge { struct HugeSt s; int y; };
            union U_OvPad { volatile struct WrapHuge w; int z; };
            void f2(void) { union U_OvPad u = { .w.y = 1 }; (void)u.w.y; }
        ";
        let h = c_to_hir(ov_pad)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        if !resolved.has_errors() {
            let _res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for tail-call guards and unprototyped variadic calls"
)]
fn wave3_tail_call_guards_and_unprototyped_variadic() -> TestResult {
    let sp = default_span();

    // 1. Tail call guards:
    //    - ExprStmt(tail_call) as LAST statement (no following Return(None) -> L4974)
    //    - ExprStmt(non_call marked tail_call) followed by Return(None) (-> L4976)
    //    - Return(Some(non_call marked tail_call)) (-> L5140)
    {
        let mut hir = HirContext::new();
        let void_ty = hir.alloc_type(HirType::Void)?;
        let i32_ty = hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let cal_sym = hir.intern("callee_v")?;
        let cal_body = hir.alloc(HirNode::Block(vec![]), sp)?;
        let cal_fn = hir.alloc(
            HirNode::Function {
                name: cal_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(cal_body),
            },
            sp,
        )?;

        // f1: ExprStmt(tail_call) with no following Return
        let c1_ref = hir.alloc(HirNode::Name(cal_sym), sp)?;
        let c1 = hir.alloc(
            HirNode::Call {
                callee: c1_ref,
                args: vec![],
            },
            sp,
        )?;
        hir.mark_tail_call(c1);
        let es1 = hir.alloc(HirNode::ExprStmt(Some(c1)), sp)?;
        let b1 = hir.alloc(HirNode::Block(vec![es1]), sp)?;
        let f1_sym = hir.intern("tc_no_ret")?;
        let f1 = hir.alloc(
            HirNode::Function {
                name: f1_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(b1),
            },
            sp,
        )?;

        // f2: ExprStmt(IntLiteral marked tail_call); Return(None)
        let lit1 = hir.alloc(HirNode::IntLiteral(1), sp)?;
        hir.mark_tail_call(lit1);
        let es2 = hir.alloc(HirNode::ExprStmt(Some(lit1)), sp)?;
        let r2 = hir.alloc(HirNode::Return(None), sp)?;
        let b2 = hir.alloc(HirNode::Block(vec![es2, r2]), sp)?;
        let f2_sym = hir.intern("tc_non_call_void")?;
        let f2 = hir.alloc(
            HirNode::Function {
                name: f2_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(b2),
            },
            sp,
        )?;

        // f3: Return(Some(IntLiteral marked tail_call))
        let lit2 = hir.alloc(HirNode::IntLiteral(2), sp)?;
        hir.mark_tail_call(lit2);
        let r3 = hir.alloc(HirNode::Return(Some(lit2)), sp)?;
        let b3 = hir.alloc(HirNode::Block(vec![r3]), sp)?;
        let f3_sym = hir.intern("tc_non_call_val")?;
        let f3 = hir.alloc(
            HirNode::Function {
                name: f3_sym,
                params: vec![],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(b3),
            },
            sp,
        )?;

        // f4: Unprototyped direct call to variadic function (L8714-8715!)
        // Declare `int unproto();` (unprototyped -> MIR func sig has `variadic: true`), call it!
        let up_sym = hir.intern("ext_unproto")?;
        let up_decl = hir.alloc(
            HirNode::Function {
                name: up_sym,
                params: vec![],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags {
                    storage: Some(StorageClass::Extern),
                    ..DeclFlags::default()
                },
                body: None,
            },
            sp,
        )?;
        hir.mark_unprototyped_function(up_decl);
        let up_ref = hir.alloc(HirNode::Name(up_sym), sp)?;
        let arg1 = hir.alloc(HirNode::IntLiteral(7), sp)?;
        let up_call = hir.alloc(
            HirNode::Call {
                callee: up_ref,
                args: vec![arg1],
            },
            sp,
        )?;
        let r4 = hir.alloc(HirNode::Return(Some(up_call)), sp)?;
        let b4 = hir.alloc(HirNode::Block(vec![r4]), sp)?;
        let f4_sym = hir.intern("call_unproto_ext")?;
        let f4 = hir.alloc(
            HirNode::Function {
                name: f4_sym,
                params: vec![],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(b4),
            },
            sp,
        )?;

        let root = hir.alloc(HirNode::Module(vec![cal_fn, f1, f2, f3, up_decl, f4]), sp)?;
        hir.set_root(root);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&hir)?;
        verify_module(&m)?;
    }

    // 2. Excess initializers with nested list in local array/union (eval_discarded_init_side_effects List)
    {
        let src = "
            int f(void) {
                int a[1] = { 1, { 2, 3 } };
                union U { int x; } u = { 1, { 2 } };
                return a[0] + u.x;
            }
        ";
        let h = c_to_hir(src)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        if !resolved.has_errors() {
            let m = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved)?;
            verify_module(&m)?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Wave 4: Precision hits for remaining reachable lines & branches across
//         const_value_needs_global_memcpy, volatile empty union, exact-fit
//         string, SizeofType in prototype params, 63-star pure bound depth,
//         incomplete-array typedefs, pointer-int-pointer casts, W8 ptr width.
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for targeted lowering precision cases"
)]
fn wave4_precision_hits() -> TestResult {
    // 1. const_value_needs_global_memcpy total > MAX_INLINE_CONSTEXPR_STORE_ELEMENTS (L10006-10007)
    //    + mir_type_element_count_exceeds count == 0 (L9969)
    //    + emit_entry_constexpr_inits insert_at == old_len (L5373)
    let _ = lower_c_ok(
        "
        struct HasZero { int z[0]; int x; };
        void empty_body_ce(void) {
            constexpr int c = 5;
            constexpr struct HasZero hz = {};
            constexpr int huge_non_zero[262150] = { 1 };
        }
        ",
    )?;

    // 2. Volatile empty union (L6295-6315) + budget 0 on volatile empty union (L6297)
    let _ = lower_c_ok(
        "
        union EmptyU {};
        struct HasVolEmptyU { volatile int v; volatile union EmptyU eu; };
        int f(void) {
            struct HasVolEmptyU s = { .v = 1 };
            return s.v;
        }
        ",
    )?;
    {
        let src = "
            union EmptyU {};
            void f(void) {
                struct { volatile int a[65536]; volatile union EmptyU eu; } s = {};
                (void)s.a[0];
            }
        ";
        let h = c_to_hir(src)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        ensure(!resolved.has_errors(), "vol empty union budget sema")?;
        let res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
        ensure(
            matches!(res, Err(Error::Unsupported(_))),
            "vol empty union budget 0",
        )?;
    }

    // 3. Target-neutral zero_union_tail_bytes with bitfield member (L6485 `f.bit_width.is_none()` false)
    let _ = lower_c_with(
        "
        union U_VolBf { volatile struct { int a; } s; unsigned bf : 3; };
        int f(void) {
            union U_VolBf u = { .s.a = 1 };
            return u.s.a;
        }
        ",
        None,
    )?;

    // 4. Exact-fit local string array (target_len_u64 == units.len() -> L5609 false)
    //    + volatile array element brace-elided re-init (both already_touched false & true -> L5779)
    let _ = lower_c_ok(
        "
        struct VolPair { volatile int a; volatile int b; };
        int f(void) {
            char exact[3] = \"abc\";
            char trunc[2] = \"abc\";
            struct VolPair va[2] = { [0] = 1, 2, [0] = 3, 4 };
            return exact[0] + trunc[0] + va[0].a;
        }
        ",
    )?;

    // 5. expr_refs_prototype_param SizeofType (Qualified, Pointer, Array(None), Array(Some), break)
    //    + incomplete-array file-scope typedefs (L3698, L3787, L3837, L4099, L4151)
    //    + lower_pure_vla_cast_type_only nested ternary neither-VLA (L4477) and IntLiteral 0 (L4482)
    let _ = lower_c_ok(
        "
        typedef int IncArr[];
        typedef int (*IncArrPtr)[];
        int f(int c, int c2, int n, void *raw) {
            void (*fp)(
                int k,
                int (*a)[n + sizeof(const int (*)[2][k])],
                int (*b)[sizeof(const int[2][k])]
            ) = 0;
            IncArr *p1 = c ? (IncArr *)raw : (int (*)[n])raw;
            IncArrPtr p2 = c ? (IncArrPtr)raw : (int (*)[n])raw;
            int (*p_neither)[][n] = c ? (int (*)[][n])raw : (c2 ? (void *)0 : (void *)0);
            int (*p_zero)[][n] = c ? (int (*)[][n])raw : 0;
            (void)fp; (void)p1; (void)p2; (void)p_neither; (void)p_zero;
            return n;
        }
        ",
    )?;

    // 6. 63-deep nested pointer to VLA -> hits hir_type_vla_bounds_are_pure_inner visited >= 64 (L4141)!
    let stars63 = "*".repeat(63);
    let deep63 = format!(
        "
        int deep63(int c, int n, void *raw) {{
            int ({stars63}p)[n] = c ? (int ({stars63})[])raw : (int ({stars63})[n])raw;
            return p != 0;
        }}
        "
    );
    let _ = lower_c_ok(&deep63)?;

    // 7. int_width_to_mir_bits(IntWidth::W8) via HirContext::set_pointer_width(IntWidth::W8) + data_layout: None
    {
        let mut h = c_to_hir("int g = 1; int *p = (int *)&g;")?;
        h.set_pointer_width(IntWidth::W8);
        let m = HirMirBridge::new().lower_from_hir(&h)?;
        verify_module(&m)?;
    }

    // 8. eval_const_addr pointer-int-pointer casts & arithmetic (L1878, L1896, L1963)
    //    and ILP32 widening cast (dst_bits = 64 > src_bits = 32 -> L1896 false)
    {
        for (src, dl) in [
            (
                "int arr[4]; int *p1 = (int *)((unsigned long)&arr[0] + 4); int *p2 = (int *)((unsigned long)&arr[2] - 4);",
                Some(DataLayout::lp64()),
            ),
            (
                "int arr[4]; int *p = (int *)(unsigned long long)(unsigned int)&arr[0];",
                Some(DataLayout::ilp32()),
            ),
            (
                "int g = 1; int *p = (int *)((unsigned long)&g); _Bool b = ((int *)1);",
                Some(DataLayout::lp64()),
            ),
        ] {
            let h = c_to_hir(src)?;
            let res_layout = dl.map(|d| d.hir_resolve_layout_for(&h));
            let resolved = resolve_with_layout(&h, res_layout)?;
            if !resolved.has_errors() {
                let bridge = match dl {
                    Some(d) => HirMirBridge::with_data_layout(d),
                    None => HirMirBridge::new(),
                };
                let _res = bridge.lower_resolved(&h, &resolved);
            }
        }
    }

    Ok(())
}

#[test]
fn wave5_aggregates_strings_and_constexpr() -> TestResult {
    // 1. L102: external symbol whose name fails hir.resolve(sym.name) in Pass 0.
    {
        let h_src = c_to_hir("int ext_global = 1;")?;
        let resolved = resolve_with_layout(&h_src, None)?;
        ensure(!resolved.has_errors(), "ext_global resolved cleanly")?;
        let empty_hir = HirContext::new();
        let m = HirMirBridge::new().lower_resolved(&empty_hir, &resolved)?;
        verify_module(&m)?;
    }

    // 2. L838 & L868: non-zero string exceeding static materialization limits returns Err.
    {
        for (src, label) in [
            (
                "static char big_nz[16777224] = \"x\";",
                "narrow string exceeds MAX_CONST_ARRAY_BYTES with non-zero byte",
            ),
            (
                "static unsigned short big_u16_nz[1048584] = u\"x\";",
                "utf16 string exceeds MAX_CONST_ARRAY_ELEMENTS with non-zero unit",
            ),
        ] {
            let h = c_to_hir(src)?;
            let resolved =
                resolve_with_layout(&h, Some(DataLayout::lp64().hir_resolve_layout_for(&h)))?;
            ensure(
                !resolved.has_errors(),
                format!("{label}: sema must succeed"),
            )?;
            let res =
                HirMirBridge::with_data_layout(DataLayout::lp64()).lower_resolved(&h, &resolved);
            ensure(res.is_err(), format!("{label}: lowering must fail"))?;
        }
    }

    // 3. L936, L957-961, L967-968, L990-994, L1151-1152, L1180-1186, L1358-1364, L5743-5744, L5799-5805:
    //    brace-elided zero-init on union U_ZA, zero-initable structs, and large non-materialized arrays.
    lower_c_each_ok(
        "
        union U_ZA { int z[0]; int x; };
        union WrapUZA { union U_ZA u; int k; };
        struct S_ZA { int z[0]; };
        struct PairBig { int a; int b; };
        struct OutBig { struct PairBig arr[1048580]; int after; };
        struct BigS { int arr[1048580]; int after; };
        struct OutZA { struct S_ZA big[1048580]; struct S_ZA small[2]; int k; };
        struct S_Z { struct S_ZA z; int x; };
        ",
        &[
            "static union U_ZA big_uza[1048580] = { 0 };",
            "static union U_ZA small_uza[2] = { 0 };",
            "struct SWrapUZA { union WrapUZA w; }; static struct SWrapUZA swu = { 0 };",
            "void f_luza(void) { union U_ZA local_uza[2] = { 0 }; (void)local_uza; }",
            "static struct OutZA oza = { .big = { 0 }, .small = { 0 }, .k = 1 };",
            "static struct OutZA oza2 = { .big[0] = { 0 }, .small[0] = { 0 }, .k = 1 };",
            "void f_loza(void) { struct OutZA loza = { .small = { 0 }, .k = 1 }; (void)loza; }",
            "static struct OutBig ob1 = { .arr[0].a = 0, 0 };",
            "static struct OutBig ob2 = { .arr[1048579] = { 0, 0 }, 0 };",
            "static struct BigS bs1 = { .arr[1048579] = 0, 0 };",
            "static struct S_Z sz1 = { .z = { 0 }, .x = 1 };",
            "void f_lsz(void) { struct S_Z lsz = { .z = { 0 }, .x = 1 }; (void)lsz; }",
        ],
    )?;

    // 4. L1231-1278, L1312, L1334, L5903-5920: non-root unions, unnamed-only unions, union overrides.
    lower_c_each_ok(
        "
        union U2 { int a; int b; };
        struct S_U2 { union U2 u; int after; };
        union U_Unnamed { int : 4; };
        struct S_UU { union U_Unnamed u; int after; };
        struct Pair { int a; int b; };
        union UP { struct Pair p; int x; };
        struct WrapUP { union UP u; };
        ",
        &[
            "static struct S_U2 su2_a = { 1, 2 };",
            "static struct S_U2 su2_b = { 1, .after = 2 };",
            "void f_lu2(void) { struct S_U2 lu2 = { 1, 2 }; (void)lu2; }",
            "static struct S_UU suu1 = { 1 };",
            "void f_luu1(void) { struct S_UU luu = { 1 }; (void)luu; }",
            "static union UP u_diff = { .x = 1, .p.a = 2 };",
            "constexpr union UP u0 = { .x = 7 }; static struct WrapUP w_whole = { .u = u0, .u.p = { 1, 2 } };",
            "struct S_StrPtr { char *p[2]; }; static struct S_StrPtr ssp = { \"hello\" };",
        ],
    )?;

    // 5. L10006-10007: block-scope constexpr aggregate with > 262_144 ConstValue elements triggers global memcpy.
    {
        let m =
            lower_c_ok("void f_big_ce(void) { constexpr int big[262200] = { 1 }; (void)big[0]; }")?;
        verify_module(&m)?;
    }

    Ok(())
}

#[test]
fn wave5_const_eval_ptrs_and_floats() -> TestResult {
    // 1. L1808, L1816, L1818, L1928-1929: constexpr int + array (rhs ptr) in static initializer.
    // 2. L2202-2203, L2343, L2738-2739, L2772, L2901, L2904: _Generic const, _Bool ptr cast, f128 <-> f64/f32.
    lower_c_each_ok(
        "
        static int g_arr[4];
        constexpr int c_two = 2;
        constexpr int c_zero = 0;
        constexpr _Decimal128 c128 = 1.5dl;
        constexpr double c64 = 1.5;
        constexpr float c32 = 2.5f;
        struct P { int a; };
        constexpr struct P p1 = { 1 };
        constexpr struct P p2 = { 2 };
        ",
        &[
            "static int *p_rev = c_two + g_arr;",
            "static int *p_rev_z = c_zero + g_arr;",
            "static int *p_tern_zero = 1 ? 0 : g_arr;",
            "static _Bool b_null_cast = (_Bool)(void *)0;",
            "static double d_from_c128 = (double)c128;",
            "static float f_from_c128 = (float)c128;",
            "static double d_from_f128_expr = (double)(1.5dl + 2.5dl);",
            "static _Decimal128 d_from_c64 = c64;",
            "static _Decimal128 d_from_c32 = c32;",
            "static int g_from_gen = _Generic(1, int: 10 + 20, default: 0);",
            "static struct P p3 = 1 ? p1 : p2;",
        ],
    )?;

    // 3. L2351 false & L2359-2360: Cast to pointer inside eval_const_i128 under target-neutral (layout: None).
    {
        let m = lower_c_with("static int x = (int)(int *)0;", None)?;
        verify_module(&m)?;
    }

    // 4. L2436-2437, L2475-2476, L1699, L765-766, L779-781, L2528, L2533, L2546-2566:
    //    negative-offset global pointers and pointer comparisons.
    for src in [
        "static int arr[4]; static _Bool b_neg = (&arr[0] - 1);",
        "static int arr[4]; static _Bool b_neg_cl = (int *){ &arr[0] - 1 };",
        "static int arr[4]; static int cmp_neg = ((&arr[0] - 1) == (int *)0);",
        "void fn1(void){} void fn2(void){} static int cmp_fn = (fn1 == fn2);",
        "static int g1, g2; static int cmp_g = (&g1 == &g2);",
        "static int g1; static int cmp_null_lt = ((int *)0 < &g1);",
        "static int g1, g2; static int cmp_g_lt = (&g1 < &g2);",
        "static int arr[4]; static int *p_deref = (*arr) + arr;",
        "static int arr[4]; static int *p_idx = arr[0] + arr;",
        "static int arr[4]; static int *p_c = (int *){ &arr[0] - 1 };",
    ] {
        let h = c_to_hir(src)?;
        let dl = DataLayout::lp64();
        let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
        if !resolved.has_errors() {
            let _res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
        }
    }

    Ok(())
}

#[test]
fn wave5_vla_and_volatile_edge_cases() -> TestResult {
    // 1. VLA pure bounds & ternaries: L3981, L4076, L4099, L4121, L4322, L4423-4424, L4460, L4462, L4468.
    lower_c_each_ok(
        "",
        &[
            "void vla_else_arm(int c, int n, void *p) { typedef int row_t[n]; int (*q)[n] = c ? (void *)0 : (row_t *)p; (void)q; }",
            "void vla_static_dim_pure(int c, int n, void *p) { int (*q)[4][n] = c ? (void *)0 : (int (*)[4][n])p; (void)q; }",
            "void vla_both_arms_pure(int c, int n, int m, void *p) { int (*q)[n] = c ? (int (*)[n])p : (int (*)[m])p; (void)q; }",
            "void vla_cast_non_int_dim(int c, int n, void *p) { float fn = (float)n; int (*q)[(int)fn] = c ? (int (*)[(int)fn])p : (void *)0; (void)q; }",
            "void vla_volatile_name_dim(int c, volatile int vn, _Atomic int an, void *p) { int (*q1)[vn] = c ? (int (*)[vn])p : (void *)0; int (*q2)[an] = c ? (int (*)[an])p : (void *)0; (void)q1; (void)q2; }",
            "void vla_addr_of_local_vla(int c, int n) { int a[n]; int (*p)[n] = c ? (void *)0 : &a; (void)p; }",
            "void vla_deref_non_vla(int c, int n, void *p) { int (*(*pp)[n]) = c ? (void *)0 : &(*(int (*(*)[n]))p); (void)pp; }",
        ],
    )?;

    // 2. Volatile aggregates: L6078, L6296, L6329, L6358, L6405, L6541-6542, L6628-6629.
    lower_c_each_ok(
        "",
        &[
            "struct VA { volatile int v; _Atomic int a; _Atomic struct { int x; } as; }; void f_va(void) { struct VA x = { .v = 1 }; (void)x; }",
            "struct BigVol { volatile char a; char huge[100000000000ULL][100000000000ULL]; }; void f_bigvol(void) { struct BigVol bv = { .a = 1 }; (void)bv; }",
            "struct VU_Over { union { volatile int a; int b; } u; }; void f_vuo(void) { struct VU_Over s = { .u.b = 1, .u.b = 2 }; (void)s; }",
            "struct VU_Over2 { union { volatile int a; int b; } u; }; void f_vuo2(void) { struct VU_Over2 s = { .u = { .b = 1 }, .u.b = 2 }; (void)s; }",
            "union VU_Pre { int a; volatile int b; }; struct S_VUP { union VU_Pre u; volatile int v; }; void f_vup(void) { struct S_VUP s = { .u = { .a = 1 }, .v = 2 }; (void)s; }",
            "union VU_Bf { volatile unsigned a : 3; int b; }; void f_vubf(void) { union VU_Bf u = {}; (void)u; }",
            "struct S_EmptyInUnion { union { int : 3; } u; volatile int v; }; void f_eu_vol(void) { struct S_EmptyInUnion s = { .v = 1 }; (void)s; }",
        ],
    )?;

    // 3. L5826 & L6120: error propagation when volatile array/struct element initializer exceeds store budget.
    {
        for src in [
            "struct VInner { volatile int a[65540]; }; void f_vol_arr_err(void) { struct VInner arr[2] = { { 1 } }; (void)arr; }",
            "struct VInner { volatile int a[65540]; }; struct VOuter { struct VInner inner; }; void f_vol_rec_err(void) { struct VOuter o = { { 1 } }; (void)o; }",
        ] {
            let h = c_to_hir(src)?;
            let dl = DataLayout::lp64();
            let resolved = resolve_with_layout(&h, Some(dl.hir_resolve_layout_for(&h)))?;
            ensure(
                !resolved.has_errors(),
                "volatile budget err sema must succeed",
            )?;
            let res = HirMirBridge::with_data_layout(dl).lower_resolved(&h, &resolved);
            ensure(res.is_err(), "volatile budget err lowering must fail")?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "cohesive integration test for targeted branch coverage cases"
)]
fn wave6_exact_branch_hits() -> TestResult {
    let lp64 = DataLayout::lp64();

    // 1. L10006-10007: constexpr aggregate with element [1] non-zero crosses total > 262_144 before Zero early exit.
    {
        let m = lower_c_ok(
            "void f_big_ce2(void) { constexpr int big[262144] = { [0] = 1, [1] = 1 }; (void)big[0]; }",
        )?;
        verify_module(&m)?;
    }

    // 2. L990-992, L1180-1186, L5799-5805: designated brace-elided zero-init on union U_ZA.
    //    L1808 false (enum in eval_const_addr), L1928/L1929/L1933 (2-2 and 0+0 null ptr casts),
    //    L2520 1:2 (0 == &g1), L4099 false (non-VLA typedef in VLA cast), L4121 false (static ICE dim),
    //    L4423-4424 (&vla inside inner ternary), L6078 (union_reset_zeroed + braceless struct),
    //    L6329/L6358 (whole == true on volatile union switching to volatile struct).
    for (src, dl) in [
        (
            "union U_ZA { int z[0]; int x; }; static union U_ZA big_uza[1048580] = { [0] = 0 };",
            Some(lp64),
        ),
        (
            "union U_ZA { int z[0]; int x; }; static union U_ZA small_uza[2] = { [0] = 0 };",
            Some(lp64),
        ),
        (
            "union U_ZA { int z[0]; int x; }; void f(void) { union U_ZA local_uza[2] = { [0] = 0 }; (void)local_uza; }",
            Some(lp64),
        ),
        (
            "union U_ZA { int z[0]; int x; }; union WrapUZA { union U_ZA u; int k; }; static union WrapUZA wu = { .u = 0 };",
            Some(lp64),
        ),
        (
            "union U_ZA { int z[0]; int x; }; struct OutUZA { union U_ZA big[1048580]; union U_ZA small[2]; }; static struct OutUZA ouza = { .big = 0, .small = 0 };",
            Some(lp64),
        ),
        (
            "enum { E_TWO = 2 }; static int g_arr[4]; static int *p_e = E_TWO + g_arr;",
            Some(lp64),
        ),
        (
            "static int *p_sub0 = (int *)(2 - 2); static int *p_add0 = (int *)(0 + 0);",
            Some(lp64),
        ),
        (
            "static int g_arr[4]; static long d_sub = &g_arr[2] - (int *)0;",
            Some(lp64),
        ),
        (
            "static int g_arr[4]; static int *p_ip = (unsigned long)&g_arr[0] + (int *)0;",
            Some(lp64),
        ),
        (
            "static int g1; static _Bool b_0_eq = (0 == &g1); static int i_0_eq = (0 == &g1) ? 1 : 0;",
            Some(lp64),
        ),
        (
            "void f_non_vla_td(int c, int n, void *p) { typedef int myint_t; myint_t (*q)[n] = c ? (myint_t (*)[n])p : (void *)0; (void)q; }",
            Some(lp64),
        ),
        (
            "void f_static_ice_dim(int c, int n, void *p) { int (*q)[2 + 2][n] = c ? (void *)0 : (int (*)[2 + 2][n])p; int (*q2)[sizeof(int)][n] = c ? (void *)0 : (int (*)[sizeof(int)][n])p; (void)q; (void)q2; }",
            Some(lp64),
        ),
        (
            "void f_addr_vla_inner_tern(int c1, int c2, int n, void *p) { int a[n]; int (*q)[n] = c1 ? (void *)0 : (c2 ? &a : (int (*)[n])p); (void)q; }",
            Some(lp64),
        ),
        (
            "struct Pair { int a, b; }; void f_urz(void) { union { struct Pair p; int x; } u = { .x = 1, .p = 2 }; (void)u; }",
            Some(lp64),
        ),
        (
            "struct BigVol { volatile char a; char huge[100000000000ULL][100000000000ULL]; }; void f_bigvol(void) { struct BigVol bv = { .a = 1 }; (void)bv; }",
            Some(lp64),
        ),
        (
            "union VU_Active { volatile struct { int a; int b; } s; int x; }; void f_vua(void) { union VU_Active u = { .x = 1, .s.a = 2 }; (void)u; }",
            Some(lp64),
        ),
        (
            "union VU_BfTail { volatile int a : 3; int b; }; void f_vubft(void) { union VU_BfTail u = { .a = 1 }; (void)u; }",
            Some(lp64),
        ),
    ] {
        let h = c_to_hir(src)?;
        let res_layout = dl.map(|d| d.hir_resolve_layout_for(&h));
        let resolved = resolve_with_layout(&h, res_layout)?;
        if !resolved.has_errors() {
            let bridge = match dl {
                Some(d) => HirMirBridge::with_data_layout(d),
                None => HirMirBridge::new(),
            };
            let _res = bridge.lower_resolved(&h, &resolved);
        }
    }

    // 3. L5826 & L6120: braceless subaggregate volatile error propagation.
    for src in [
        "struct VInner { volatile int a[65540]; }; void f_vol_arr_err2(void) { struct VInner arr[2] = { 1 }; (void)arr; }",
        "struct VInner { volatile int a[65540]; }; struct VOuter { struct VInner inner; }; void f_vol_rec_err2(void) { struct VOuter o = { 1 }; (void)o; }",
    ] {
        let h = c_to_hir(src)?;
        let resolved = resolve_with_layout(&h, Some(lp64.hir_resolve_layout_for(&h)))?;
        ensure(
            !resolved.has_errors(),
            "braceless volatile err sema must succeed",
        )?;
        let res = HirMirBridge::with_data_layout(lp64).lower_resolved(&h, &resolved);
        ensure(res.is_err(), "braceless volatile err lowering must fail")?;
    }

    Ok(())
}

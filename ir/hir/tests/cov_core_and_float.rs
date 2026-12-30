//! Integration tests covering `HirContext`, `dump`, `sema`, and `float_lit` public APIs.

use core::cmp::Ordering;
use stratum_diagnostics::{SourceMap, Span};
use stratum_hir::float_lit::{
    f64_to_f128_bits, f128_add, f128_bits_to_f32, f128_bits_to_f64, f128_div, f128_mul,
    f128_partial_cmp, f128_sub, i128_to_f128_bits, parse_c_float_f32, parse_c_float_f64,
    parse_c_float_f128_bits, strip_float_suffix,
};
use stratum_hir::{
    CharEncoding, DeclFlags, Field, HirContext, HirNode, HirType, IntWidth, PostfixOp, Qualifiers,
    RecordKind, ResolvedType, StorageClass, StringEncoding, TagKind, UnaryOp, resolve,
};

#[expect(
    clippy::unwrap_used,
    reason = "test helper constructs a valid root file in SourceMap"
)]
fn test_span() -> Span {
    let mut map = SourceMap::new();
    let file = map
        .add_root("cov.c", "int main(void) { return 0; }")
        .unwrap();
    Span::new(file, 0, 1)
}

#[test]
fn context_encodings_and_side_tables() {
    assert_eq!(CharEncoding::Narrow.prefix(), "");
    assert_eq!(CharEncoding::Utf8.prefix(), "u8");
    assert_eq!(CharEncoding::Wide.prefix(), "L");
    assert_eq!(CharEncoding::Utf16.prefix(), "u");
    assert_eq!(CharEncoding::Utf32.prefix(), "U");

    assert_eq!(StringEncoding::Narrow.prefix(), "");
    assert_eq!(StringEncoding::Utf8.prefix(), "u8");
    assert_eq!(StringEncoding::Wide.prefix(), "L");
    assert_eq!(StringEncoding::Utf16.prefix(), "u");
    assert_eq!(StringEncoding::Utf32.prefix(), "U");

    let s = test_span();
    let mut hir = HirContext::new();
    let sym = hir.intern("abc").unwrap();
    let str_node = hir.alloc(HirNode::StringLiteral(sym), s).unwrap();

    assert_eq!(hir.string_literal_bytes(str_node), None);
    assert_eq!(hir.resolve_string_literal_bytes(str_node, sym), b"abc");
    hir.set_string_literal_bytes(str_node, vec![0xff, 0x00]);
    assert_eq!(hir.string_literal_bytes(str_node), Some(&[0xff, 0x00][..]));
    assert_eq!(
        hir.resolve_string_literal_bytes(str_node, sym),
        &[0xff, 0x00][..]
    );

    // Fallback wchar_width when wchar_type is unset (both default and int_width override).
    let wide_default = hir.alloc(HirNode::StringLiteral(sym), s).unwrap();
    hir.set_string_literal_encoding(wide_default, StringEncoding::Wide);
    assert_eq!(
        hir.resolve_string_literal_units(wide_default, sym),
        vec![u32::from(b'a'), u32::from(b'b'), u32::from(b'c')]
    );

    hir.set_int_width(IntWidth::W16);
    hir.set_string_literal_units(wide_default, vec![0x0041, 0x1F600, 0x1F600, 0x0012_3456]);
    hir.set_string_literal_unit_escapes(wide_default, vec![false, false, true, false]);
    assert_eq!(
        hir.string_literal_unit_escapes(wide_default),
        Some(&[false, false, true, false][..])
    );
    assert_eq!(
        hir.resolve_string_literal_units(wide_default, sym),
        vec![0x0041, 0xD83D, 0xDE00, 0xF600, 0x3456]
    );

    let lit = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
    let ty = hir.alloc_type(HirType::Void).unwrap();

    assert!(!hir.is_tail_call(lit));
    hir.mark_tail_call(lit);
    assert!(hir.is_tail_call(lit));

    hir.set_func_param_hoisted(lit, 0, Vec::new());
    assert_eq!(hir.func_param_hoisted(lit, 0), []);
    hir.set_func_param_hoisted(lit, 0, vec![lit]);
    assert_eq!(hir.func_param_hoisted(lit, 0), &[lit]);

    hir.set_func_type_param_hoisted(ty, 0, Vec::new());
    assert_eq!(hir.func_type_param_hoisted(ty, 0), []);
    hir.set_func_type_param_hoisted(ty, 0, vec![lit]);
    assert_eq!(hir.func_type_param_hoisted(ty, 0), &[lit]);

    assert_eq!(hir.func_decl_specifier_type(lit), None);
    hir.set_func_decl_specifier_type(lit, ty);
    assert_eq!(hir.func_decl_specifier_type(lit), Some(ty));

    hir.set_var_init_hoisted(lit, Vec::new());
    assert_eq!(hir.var_init_hoisted(lit), []);
    hir.set_var_init_hoisted(lit, vec![lit]);
    assert_eq!(hir.var_init_hoisted(lit), &[lit]);

    hir.set_decl_hoisted(lit, Vec::new());
    assert_eq!(hir.decl_hoisted(lit), []);
    hir.set_decl_hoisted(lit, vec![lit]);
    assert_eq!(hir.decl_hoisted(lit), &[lit]);

    hir.set_record_non_member_decls(lit, Vec::new());
    assert_eq!(hir.record_non_member_decls(lit), []);
    hir.set_record_non_member_decls(lit, vec![(0, lit)]);
    assert_eq!(hir.record_non_member_decls(lit), &[(0, lit)]);

    assert!(!hir.has_inline_type_def_for_node(lit));
    hir.set_inline_type_def(ty, lit);
    assert!(hir.has_inline_type_def_for_node(lit));

    assert!(!hir.is_decl_specifier_type(ty));
    hir.mark_decl_specifier_type(ty);
    assert!(hir.is_decl_specifier_type(ty));
}

#[test]
fn dump_static_assert_and_decl_flags() {
    let s = test_span();
    let mut hir = HirContext::new();
    let cond = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
    let msg = hir.intern("must hold").unwrap();
    let sa_msg = hir
        .alloc(
            HirNode::StaticAssert {
                cond,
                message: Some(msg),
            },
            s,
        )
        .unwrap();
    let sa_plain = hir
        .alloc(
            HirNode::StaticAssert {
                cond,
                message: None,
            },
            s,
        )
        .unwrap();

    assert_eq!(hir.dump(sa_msg), "static-assert \"must hold\"\n  int 1\n");
    assert_eq!(hir.dump(sa_plain), "static-assert\n  int 1\n");

    let name = hir.intern("v").unwrap();
    let i32_ty = hir
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let v_static_tl = hir
        .alloc(
            HirNode::Var {
                name,
                ty: i32_ty,
                flags: DeclFlags {
                    storage: Some(StorageClass::Static),
                    thread_local: true,
                    constexpr: true,
                    inline: false,
                    noreturn: false,
                },
                init: None,
            },
            s,
        )
        .unwrap();
    let v_tl_only = hir
        .alloc(
            HirNode::Var {
                name,
                ty: i32_ty,
                flags: DeclFlags {
                    storage: Some(StorageClass::ThreadLocal),
                    thread_local: true,
                    constexpr: false,
                    inline: false,
                    noreturn: false,
                },
                init: None,
            },
            s,
        )
        .unwrap();
    let v_ce_only = hir
        .alloc(
            HirNode::Var {
                name,
                ty: i32_ty,
                flags: DeclFlags {
                    storage: Some(StorageClass::Constexpr),
                    thread_local: false,
                    constexpr: true,
                    inline: false,
                    noreturn: false,
                },
                init: None,
            },
            s,
        )
        .unwrap();

    assert_eq!(
        hir.dump(v_static_tl),
        "static _Thread_local constexpr var v: i32\n"
    );
    assert_eq!(hir.dump(v_tl_only), "_Thread_local var v: i32\n");
    assert_eq!(hir.dump(v_ce_only), "constexpr var v: i32\n");
}

#[test]
fn sema_accessors_and_effective_qualifiers() {
    let s = test_span();
    let mut hir = HirContext::new();
    let i32_ty = hir
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let const_i32_ty = hir
        .alloc_type(HirType::Qualified {
            inner: i32_ty,
            qualifiers: Qualifiers {
                is_const: true,
                is_volatile: true,
                is_restrict: false,
                is_atomic: false,
            },
        })
        .unwrap();
    let arr_const_i32_ty = hir
        .alloc_type(HirType::Array {
            element: const_i32_ty,
            length: Some(3),
        })
        .unwrap();

    let alias_sym = hir.intern("MyInt").unwrap();
    let td = hir
        .alloc(
            HirNode::TypeAlias {
                name: alias_sym,
                ty: i32_ty,
            },
            s,
        )
        .unwrap();
    let named_myint = hir.alloc_type(HirType::Named(alias_sym)).unwrap();
    let ptr_myint = hir.alloc_type(HirType::Pointer(named_myint)).unwrap();
    let p_sym = hir.intern("p").unwrap();
    let p_var = hir
        .alloc(
            HirNode::Var {
                name: p_sym,
                ty: ptr_myint,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    let arr_sym = hir.intern("arr").unwrap();
    let arr_var = hir
        .alloc(
            HirNode::Var {
                name: arr_sym,
                ty: arr_const_i32_ty,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    let root = hir
        .alloc(HirNode::Module(vec![td, p_var, arr_var]), s)
        .unwrap();
    hir.set_root(root);

    let resolved = resolve(&hir).unwrap();
    assert_eq!(resolved.wchar_width(), IntWidth::W32);
    assert!(resolved.plain_char_signed());
    assert!(resolved.node_pointee_type_alias_resolution(p_var).is_some());

    let arr_rty = resolved.node_type(arr_var).unwrap();
    let eff = resolved.effective_qualifiers(arr_rty);
    assert!(eff.is_const && eff.is_volatile && !eff.is_restrict && !eff.is_atomic);
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper builds a small valid HIR struct fixture"
)]
fn add_bit_field_struct(
    hir: &mut HirContext,
    s: Span,
) -> (
    stratum_hir::HirNodeId,
    stratum_hir::HirNodeId,
    stratum_arena::Symbol,
    stratum_arena::Symbol,
) {
    let u32_ty = hir
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let tag_sym = hir.intern("S").unwrap();
    let field_sym = hir.intern("b").unwrap();
    let width_3 = hir.alloc(HirNode::IntLiteral(3), s).unwrap();
    let field = Field {
        name: Some(field_sym),
        ty: u32_ty,
        bit_width: Some(width_3),
    };
    let rec = hir
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(tag_sym),
                fields: vec![field],
            },
            s,
        )
        .unwrap();
    let rec_ty = hir
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(tag_sym),
        })
        .unwrap();
    let var_sym = hir.intern("st").unwrap();
    let var_node = hir
        .alloc(
            HirNode::Var {
                name: var_sym,
                ty: rec_ty,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();
    (rec, var_node, var_sym, field_sym)
}

#[test]
fn sema_bit_field_wrapper_expressions() {
    let s = test_span();
    let mut hir = HirContext::new();
    let i32_ty = hir
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let (rec, var_node, var_sym, field_sym) = add_bit_field_struct(&mut hir, s);

    let mk_member = |cx: &mut HirContext| {
        let base = cx.alloc(HirNode::Name(var_sym), s).unwrap();
        let node = HirNode::Member {
            base,
            field: field_sym,
            arrow: false,
        };
        cx.alloc(node, s).unwrap()
    };
    let zero = hir.alloc(HirNode::IntLiteral(0), s).unwrap();
    let m1 = mk_member(&mut hir);
    let comma_bf = hir.alloc(HirNode::Comma { lhs: zero, rhs: m1 }, s).unwrap();
    let m2 = mk_member(&mut hir);
    let post_bf = hir
        .alloc(
            HirNode::Postfix {
                op: PostfixOp::Inc,
                operand: m2,
            },
            s,
        )
        .unwrap();
    let m3 = mk_member(&mut hir);
    let pre_bf = hir
        .alloc(
            HirNode::Unary {
                op: UnaryOp::PreInc,
                operand: m3,
            },
            s,
        )
        .unwrap();

    let stmts = [comma_bf, post_bf, pre_bf]
        .into_iter()
        .map(|expr| hir.alloc(HirNode::ExprStmt(Some(expr)), s).unwrap())
        .collect();
    let body = hir.alloc(HirNode::Block(stmts), s).unwrap();
    let f_sym = hir.intern("f").unwrap();
    let f_fn = hir
        .alloc(
            HirNode::Function {
                name: f_sym,
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            s,
        )
        .unwrap();
    let root = hir
        .alloc(HirNode::Module(vec![rec, var_node, f_fn]), s)
        .unwrap();
    hir.set_root(root);

    let resolved = resolve(&hir).unwrap();
    assert_eq!(resolved.expr_bit_width(&hir, comma_bf), Some(3));
    assert_eq!(resolved.expr_bit_width(&hir, post_bf), Some(3));
    assert_eq!(resolved.expr_bit_width(&hir, pre_bf), Some(3));
}

#[test]
fn sema_function_prototype_compatibility_edge_cases() {
    let s = test_span();
    let mut hir = HirContext::new();
    let i32_ty = hir
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let u32_ty = hir
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let i8_ty = hir
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W8,
        })
        .unwrap();
    let bool_ty = hir.alloc_type(HirType::Bool).unwrap();
    let f32_ty = hir.alloc_type(HirType::Float { bits: 32 }).unwrap();

    let mk_fn = |cx: &mut HirContext, params, ret, variadic, unproto: bool| {
        let id = cx
            .alloc_type(HirType::Function {
                params,
                ret,
                variadic,
            })
            .unwrap();
        if unproto {
            cx.mark_unprototyped_func_type(id);
        }
        id
    };

    let fn_unproto1 = mk_fn(&mut hir, Vec::new(), i32_ty, false, true);
    let fn_unproto2 = mk_fn(&mut hir, Vec::new(), u32_ty, false, true);
    let fn_varargs = mk_fn(&mut hir, vec![i32_ty], i32_ty, true, false);
    let fn_bool = mk_fn(&mut hir, vec![bool_ty], i32_ty, false, false);
    let fn_float32 = mk_fn(&mut hir, vec![f32_ty], i32_ty, false, false);
    let fn_int8 = mk_fn(&mut hir, vec![i8_ty], i32_ty, false, false);
    let fn_int32 = mk_fn(&mut hir, vec![i32_ty], i32_ty, false, false);

    let mut items = Vec::new();
    for (idx, fty) in [
        fn_unproto1,
        fn_unproto2,
        fn_varargs,
        fn_bool,
        fn_float32,
        fn_int8,
        fn_int32,
    ]
    .into_iter()
    .enumerate()
    {
        let nm = hir.intern(&format!("fp{idx}")).unwrap();
        let pty = hir.alloc_type(HirType::Pointer(fty)).unwrap();
        items.push(
            hir.alloc(
                HirNode::Var {
                    name: nm,
                    ty: pty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap(),
        );
    }

    let root = hir.alloc(HirNode::Module(items), s).unwrap();
    hir.set_root(root);
    let resolved = resolve(&hir).unwrap();

    let r_unproto1 = resolved.resolved_hir_type(fn_unproto1).unwrap();
    let r_unproto2 = resolved.resolved_hir_type(fn_unproto2).unwrap();
    let r_varargs = resolved.resolved_hir_type(fn_varargs).unwrap();
    let r_bool = resolved.resolved_hir_type(fn_bool).unwrap();
    let r_float32 = resolved.resolved_hir_type(fn_float32).unwrap();
    let r_int8 = resolved.resolved_hir_type(fn_int8).unwrap();
    let r_int32 = resolved.resolved_hir_type(fn_int32).unwrap();

    assert!(!resolved.types_compatible(r_varargs, r_unproto1));
    assert!(!resolved.types_compatible(r_bool, r_unproto1));
    assert!(!resolved.types_compatible(r_float32, r_unproto1));
    assert!(!resolved.types_compatible(r_int8, r_unproto1));
    assert!(resolved.types_compatible(r_int32, r_unproto1));
    assert!(!resolved.types_compatible(r_unproto1, r_varargs));
    assert!(!resolved.types_compatible(r_unproto1, r_int8));
    assert!(resolved.types_compatible(r_unproto1, r_int32));
    assert!(!resolved.types_compatible(r_unproto1, r_unproto2));
    assert!(matches!(
        resolved.ty(r_int32),
        ResolvedType::Function { .. }
    ));
}

#[test]
fn float_lit_strip_and_hex_parsing_f32_f64() {
    assert_eq!(strip_float_suffix("infinity"), "infinity");
    assert_eq!(strip_float_suffix("-INFINITY"), "-INFINITY");
    assert_eq!(strip_float_suffix("+inf"), "+inf");
    assert_eq!(strip_float_suffix("nan"), "nan");

    assert_eq!(parse_c_float_f32("0x1p"), None);
    assert_eq!(parse_c_float_f32("0x1p+"), None);
    assert_eq!(parse_c_float_f32("0x1p1a"), None);
    assert_eq!(parse_c_float_f32("0x1.2.3p0"), None);
    assert_eq!(parse_c_float_f32("0xp0"), None);
    assert_eq!(parse_c_float_f32("0x.p0"), None);
    assert_eq!(parse_c_float_f32("0x1gp0"), None);
    assert_eq!(parse_c_float_f32("0x1.gp0"), None);

    assert_eq!(
        parse_c_float_f32("0x1p0").unwrap().to_bits(),
        1.0_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x.8p0").unwrap().to_bits(),
        0.5_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0xAp-1").unwrap().to_bits(),
        5.0_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f64("0x1.8p0").unwrap().to_bits(),
        1.5_f64.to_bits()
    );
    assert_eq!(
        parse_c_float_f64("0X1.8p0").unwrap().to_bits(),
        1.5_f64.to_bits()
    );
    assert_eq!(parse_c_float_f64("0x1p"), None);

    let long_int = format!("0x1{}01p-128", "0".repeat(30));
    assert_eq!(
        parse_c_float_f64(&long_int).unwrap().to_bits(),
        1.0_f64.to_bits()
    );
    let long_frac = format!("0x1.{}01p0", "0".repeat(30));
    assert_eq!(
        parse_c_float_f64(&long_frac).unwrap().to_bits(),
        1.0_f64.to_bits()
    );

    assert_eq!(parse_c_float_f32("0x0p0").unwrap().to_bits(), 0x0000_0000);
    assert_eq!(parse_c_float_f32("-0x0p0").unwrap().to_bits(), 0x8000_0000);
    assert_eq!(
        parse_c_float_f32("0x1p200").unwrap().to_bits(),
        f32::INFINITY.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x1p-200").unwrap().to_bits(),
        0x0000_0000
    );
    assert_eq!(
        parse_c_float_f32("0x1p-149").unwrap().to_bits(),
        0x0000_0001
    );
    assert_eq!(
        parse_c_float_f32("0x1.0000004p0").unwrap().to_bits(),
        1.0_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x1.000001p0").unwrap().to_bits(),
        1.0_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x1.000003p0").unwrap().to_bits(),
        f32::from_bits(1.0_f32.to_bits() + 2).to_bits()
    );
    let f32_tie_sticky = format!("0x1.000001{}1p0", "0".repeat(24));
    assert_eq!(
        parse_c_float_f32(&f32_tie_sticky).unwrap().to_bits(),
        f32::from_bits(1.0_f32.to_bits() + 1).to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x1.ffffffp0").unwrap().to_bits(),
        2.0_f32.to_bits()
    );
    assert_eq!(
        parse_c_float_f32("0x1.ffffffp127").unwrap().to_bits(),
        f32::INFINITY.to_bits()
    );
}

#[test]
fn float_lit_f128_hex_and_decimal_parsing() {
    const POS_INF: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0000;
    const NEG_INF: u128 = 0xffff_0000_0000_0000_0000_0000_0000_0000;
    const QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;
    const ONE: u128 = 0x3fff_0000_0000_0000_0000_0000_0000_0000;
    const TWO: u128 = 0x4000_0000_0000_0000_0000_0000_0000_0000;

    assert_eq!(parse_c_float_f128_bits("0x0p0"), Some(0));
    assert_eq!(parse_c_float_f128_bits("-0x0p0"), Some(1_u128 << 127));
    assert_eq!(parse_c_float_f128_bits("0x1p0"), Some(ONE));
    assert_eq!(parse_c_float_f128_bits("0x1p16384"), Some(POS_INF));
    assert_eq!(parse_c_float_f128_bits("0x1p-16496"), Some(0));
    assert_eq!(parse_c_float_f128_bits("0x1p-16494"), Some(1));
    assert_eq!(parse_c_float_f128_bits("0x1p-16495"), Some(0));

    let f128_below_half = format!("0x1.{}4p0", "0".repeat(28));
    let f128_above_half = format!("0x1.{}9p0", "0".repeat(28));
    let f128_eq_even = format!("0x1.{}8p0", "0".repeat(28));
    let f128_eq_odd = format!("0x1.{}18p0", "0".repeat(27));
    let f128_eq_sticky = format!("0x1.{}801p0", "0".repeat(28));
    let f128_carry = format!("0x1.{}8p0", "f".repeat(28));
    let f128_carry_inf = format!("0x1.{}8p16383", "f".repeat(28));

    assert_eq!(parse_c_float_f128_bits(&f128_below_half), Some(ONE));
    assert_eq!(parse_c_float_f128_bits(&f128_above_half), Some(ONE + 1));
    assert_eq!(parse_c_float_f128_bits(&f128_eq_even), Some(ONE));
    assert_eq!(parse_c_float_f128_bits(&f128_eq_odd), Some(ONE + 2));
    assert_eq!(parse_c_float_f128_bits(&f128_eq_sticky), Some(ONE + 1));
    assert_eq!(parse_c_float_f128_bits(&f128_carry), Some(TWO));
    assert_eq!(parse_c_float_f128_bits(&f128_carry_inf), Some(POS_INF));

    assert_eq!(parse_c_float_f128_bits("inf"), Some(POS_INF));
    assert_eq!(parse_c_float_f128_bits("-infinity"), Some(NEG_INF));
    assert_eq!(parse_c_float_f128_bits("nan"), Some(QNAN));
    assert_eq!(parse_c_float_f128_bits("1.2.3"), None);
    assert_eq!(parse_c_float_f128_bits(""), None);
    assert_eq!(parse_c_float_f128_bits("."), None);
    assert_eq!(parse_c_float_f128_bits("0.0"), Some(0));
    assert_eq!(parse_c_float_f128_bits("-0"), Some(1_u128 << 127));
    assert_eq!(parse_c_float_f128_bits("001.0"), Some(ONE));
    assert_eq!(
        parse_c_float_f128_bits("0.005"),
        parse_c_float_f128_bits("5e-3")
    );
    assert_eq!(
        parse_c_float_f128_bits(".5"),
        parse_c_float_f128_bits("0.5")
    );
    assert_eq!(parse_c_float_f128_bits("1e-5000"), Some(0));
    assert!(parse_c_float_f128_bits("123456789.0").is_some());
    assert!(parse_c_float_f128_bits("83076749736557242056487941267521537").is_some());

    let huge_int = format!("1{}01e-12000", "0".repeat(11_999));
    assert!(parse_c_float_f128_bits(&huge_int).is_some());
    let huge_frac = format!("0.1{}01", "0".repeat(11_999));
    assert!(parse_c_float_f128_bits(&huge_frac).is_some());
}

#[test]
fn float_lit_f128_add_sub_mul_div_cmp() {
    const SIGN: u128 = 1_u128 << 127;
    const POS_INF: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0000;
    const NEG_INF: u128 = SIGN | POS_INF;
    const SNAN: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0001;
    const QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;
    const SUB: u128 = 1;

    let f = |s: &str| parse_c_float_f128_bits(s).unwrap();
    let one = f("1.0");
    let two = f("2.0");
    let half = f("0.5");
    let quarter = f("0.25");
    let neg_one = one | SIGN;

    assert_eq!(f128_add(SNAN, one), SNAN | (1_u128 << 111));
    assert_eq!(f128_add(one, SNAN), SNAN | (1_u128 << 111));
    assert_eq!(f128_add(POS_INF, POS_INF), POS_INF);
    assert_eq!(f128_add(POS_INF, NEG_INF), QNAN);
    assert_eq!(f128_add(POS_INF, one), POS_INF);
    assert_eq!(f128_add(one, NEG_INF), NEG_INF);
    assert_eq!(f128_add(SIGN, SIGN), SIGN);
    assert_eq!(f128_add(SIGN, 0), 0);
    assert_eq!(f128_add(0, SIGN), 0);
    assert_eq!(f128_add(0, one), one);
    assert_eq!(f128_add(one, 0), one);
    assert_eq!(f128_add(SUB, SUB), 2);
    assert_eq!(f128_add(one, two), f("3.0"));
    assert_eq!(f128_add(two, one), f("3.0"));
    assert_eq!(f128_add(one, one), two);
    assert_eq!(f128_add(one, half), f("1.5"));
    assert_eq!(f128_add(one, f("0x1p-120")), one);
    assert_eq!(f128_add(one, f("0x1.1p-5")), f("0x1.088p0"));

    assert_eq!(f128_sub(one, one), 0);
    assert_eq!(f128_sub(f("1.5"), quarter), f("1.25"));
    assert_eq!(f128_sub(one, quarter), f("0.75"));
    assert_eq!(f128_sub(one, f("0.625")), f("0.375"));
    assert_eq!(f128_sub(one, f("0.875")), f("0.125"));
    assert_eq!(f128_sub(one, f("0.9375")), f("0.0625"));

    assert_eq!(f128_mul(SNAN, one), SNAN | (1_u128 << 111));
    assert_eq!(f128_mul(one, SNAN), SNAN | (1_u128 << 111));
    assert_eq!(f128_mul(POS_INF, 0), QNAN);
    assert_eq!(f128_mul(0, NEG_INF), QNAN);
    assert_eq!(f128_mul(POS_INF, two), POS_INF);
    assert_eq!(f128_mul(two, NEG_INF), NEG_INF);
    assert_eq!(f128_mul(0, two), 0);
    assert_eq!(f128_mul(two, SIGN), SIGN);
    assert_eq!(f128_mul(SUB, two), 2);
    assert_eq!(f128_mul(two, SUB), 2);
    assert_eq!(f128_mul(f("1.5"), f("1.5")), f("2.25"));
    assert_eq!(f128_mul(f("1.25"), f("1.25")), f("1.5625"));

    assert_eq!(f128_div(SNAN, one), SNAN | (1_u128 << 111));
    assert_eq!(f128_div(one, SNAN), SNAN | (1_u128 << 111));
    assert_eq!(f128_div(POS_INF, NEG_INF), QNAN);
    assert_eq!(f128_div(0, 0), QNAN);
    assert_eq!(f128_div(POS_INF, two), POS_INF);
    assert_eq!(f128_div(two, SIGN), NEG_INF);
    assert_eq!(f128_div(0, two), 0);
    assert_eq!(f128_div(two, NEG_INF), SIGN);
    assert_eq!(f128_div(SUB, two), 0);
    assert_eq!(f128_div(two, SUB), POS_INF);
    assert_eq!(f128_div(f("1.5"), one), f("1.5"));
    assert_eq!(f128_div(one, f("1.5")), f128_div(two, f("3.0")));

    assert_eq!(f128_partial_cmp(QNAN, one), None);
    assert_eq!(f128_partial_cmp(one, QNAN), None);
    assert_eq!(f128_partial_cmp(0, SIGN), Some(Ordering::Equal));
    assert_eq!(f128_partial_cmp(0, one), Some(Ordering::Less));
    assert_eq!(f128_partial_cmp(one, 0), Some(Ordering::Greater));
    assert_eq!(f128_partial_cmp(neg_one, one), Some(Ordering::Less));
    assert_eq!(f128_partial_cmp(one, neg_one), Some(Ordering::Greater));
    assert_eq!(f128_partial_cmp(one, two), Some(Ordering::Less));
    assert_eq!(
        f128_partial_cmp(neg_one, two | SIGN),
        Some(Ordering::Greater)
    );
}

#[test]
fn float_lit_conversions_to_f128() {
    const SIGN: u128 = 1_u128 << 127;
    const POS_INF: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0000;
    const NEG_INF: u128 = SIGN | POS_INF;

    assert_eq!(i128_to_f128_bits(0), 0);
    assert_eq!(
        i128_to_f128_bits(1),
        parse_c_float_f128_bits("1.0").unwrap()
    );
    assert_eq!(
        i128_to_f128_bits(-1),
        parse_c_float_f128_bits("-1.0").unwrap()
    );
    assert_eq!(
        i128_to_f128_bits(i128::MAX),
        parse_c_float_f128_bits("0x1p127").unwrap()
    );
    assert_eq!(
        i128_to_f128_bits(i128::MIN),
        parse_c_float_f128_bits("-0x1p127").unwrap()
    );
    let base = 1_i128 << 114;
    let b_exact = i128_to_f128_bits(base);
    assert_eq!(i128_to_f128_bits(base | 1), b_exact);
    assert_eq!(i128_to_f128_bits(base | 2), b_exact);
    assert_eq!(i128_to_f128_bits(base | 3), b_exact + 1);
    assert_eq!(i128_to_f128_bits(base | 6), b_exact + 2);

    assert_eq!(f64_to_f128_bits(0.0), 0);
    assert_eq!(f64_to_f128_bits(-0.0), SIGN);
    assert_eq!(
        f64_to_f128_bits(f64::from_bits(1)),
        parse_c_float_f128_bits("0x1p-1074").unwrap()
    );
    assert_eq!(f64_to_f128_bits(f64::INFINITY), POS_INF);
    assert_eq!(f64_to_f128_bits(f64::NEG_INFINITY), NEG_INF);
    assert_eq!(
        f64_to_f128_bits(1.5),
        parse_c_float_f128_bits("1.5").unwrap()
    );
}

#[test]
fn float_lit_conversions_f128_to_f32() {
    const SIGN: u128 = 1_u128 << 127;
    const POS_INF: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0000;
    const NEG_INF: u128 = SIGN | POS_INF;
    const QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;
    const FRAC_MASK: u128 = (1_u128 << 112) - 1;

    let mk_f128 = |neg: bool, e: i32, frac: u128| -> u128 {
        let sign = if neg { SIGN } else { 0 };
        let exp = u128::try_from(e + 16383).unwrap();
        sign | (exp << 112) | frac
    };

    assert_eq!(f128_bits_to_f32(POS_INF).to_bits(), f32::INFINITY.to_bits());
    assert_eq!(
        f128_bits_to_f32(NEG_INF).to_bits(),
        f32::NEG_INFINITY.to_bits()
    );
    assert!(f128_bits_to_f32(QNAN | 1).is_nan());
    assert_eq!(f128_bits_to_f32(0).to_bits(), 0.0_f32.to_bits());
    assert_eq!(f128_bits_to_f32(SIGN).to_bits(), (-0.0_f32).to_bits());
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 128, 0)).to_bits(),
        f32::INFINITY.to_bits()
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(true, -151, 0)).to_bits(),
        (-0.0_f32).to_bits()
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 0, 1)).to_bits(),
        1.0_f32.to_bits()
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 0, 1_u128 << 88)).to_bits(),
        1.0_f32.to_bits()
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 0, (1_u128 << 88) | 1)).to_bits(),
        1.0_f32.to_bits() + 1
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 0, (1_u128 << 89) | (1_u128 << 88))).to_bits(),
        1.0_f32.to_bits() + 2
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 0, FRAC_MASK)).to_bits(),
        2.0_f32.to_bits()
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, 127, FRAC_MASK)).to_bits(),
        f32::INFINITY.to_bits()
    );
    assert_eq!(f128_bits_to_f32(mk_f128(false, -150, 0)).to_bits(), 0);
    assert_eq!(f128_bits_to_f32(mk_f128(false, -149, 1)).to_bits(), 1);
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, -149, 1_u128 << 111)).to_bits(),
        2
    );
    assert_eq!(
        f128_bits_to_f32(mk_f128(false, -149, (1_u128 << 111) | 1)).to_bits(),
        2
    );
}

#[test]
fn float_lit_conversions_f128_to_f64() {
    const SIGN: u128 = 1_u128 << 127;
    const POS_INF: u128 = 0x7fff_0000_0000_0000_0000_0000_0000_0000;
    const NEG_INF: u128 = SIGN | POS_INF;
    const QNAN: u128 = 0x7fff_8000_0000_0000_0000_0000_0000_0000;

    let mk_f128 = |neg: bool, e: i32, frac: u128| -> u128 {
        let sign = if neg { SIGN } else { 0 };
        let exp = u128::try_from(e + 16383).unwrap();
        sign | (exp << 112) | frac
    };

    assert_eq!(f128_bits_to_f64(0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(f128_bits_to_f64(SIGN).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(f128_bits_to_f64(POS_INF).to_bits(), f64::INFINITY.to_bits());
    assert_eq!(
        f128_bits_to_f64(NEG_INF).to_bits(),
        f64::NEG_INFINITY.to_bits()
    );
    assert!(f128_bits_to_f64(QNAN).is_nan());
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, 1024, 0)).to_bits(),
        f64::INFINITY.to_bits()
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(true, -1076, 0)).to_bits(),
        (-0.0_f64).to_bits()
    );
    assert_eq!(f128_bits_to_f64(mk_f128(false, -1075, 0)).to_bits(), 0);
    assert_eq!(f128_bits_to_f64(mk_f128(false, -1074, 1)).to_bits(), 1);
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, -1074, 1_u128 << 111)).to_bits(),
        2
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, -1074, (1_u128 << 111) | 1)).to_bits(),
        2
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, 0, 1)).to_bits(),
        1.0_f64.to_bits()
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, 0, 1_u128 << 59)).to_bits(),
        1.0_f64.to_bits()
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, 0, (1_u128 << 59) | 1)).to_bits(),
        1.0_f64.to_bits() + 1
    );
    assert_eq!(
        f128_bits_to_f64(mk_f128(false, 0, (1_u128 << 60) | (1_u128 << 59))).to_bits(),
        1.0_f64.to_bits() + 2
    );
}

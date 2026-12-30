//! Comprehensive unit tests for [`crate::sema`].

use crate::alloc_prelude::*;
use crate::context::{HirContext, HirNodeId, HirTypeId};
use crate::node::{
    BinaryOp, DeclFlags, Designator, EnumVariant, Field, GenericAssociation, HirInit, HirNode,
    InitEntry, Param, PostfixOp, RecordKind, StorageClass, UnaryOp,
};
use crate::sema::{HirSymbolKind, ResolvedType, resolve};
use crate::types::{HirType, IntWidth, Qualifiers, TagKind};
use stratum_diagnostics::{SourceMap, Span};

fn make_span() -> Span {
    let mut map = SourceMap::new();
    let file = map
        .add_root("sema.c", "int main(void) { return 0; }")
        .unwrap();
    Span::new(file, 0, 1)
}

fn alloc_var(
    cx: &mut HirContext,
    name: &str,
    ty: HirTypeId,
    init: Option<HirInit>,
    span: Span,
) -> HirNodeId {
    let sym = cx.intern(name).unwrap();
    cx.alloc(
        HirNode::Var {
            name: sym,
            ty,
            flags: DeclFlags::default(),
            init,
        },
        span,
    )
    .unwrap()
}

fn alloc_name(cx: &mut HirContext, name: &str, span: Span) -> HirNodeId {
    let sym = cx.intern(name).unwrap();
    cx.alloc(HirNode::Name(sym), span).unwrap()
}

#[test]
fn empty_hir_resolves_cleanly() {
    let cx = HirContext::new();
    let resolved = resolve(&cx).unwrap();
    assert!(!resolved.has_errors());
    assert!(resolved.diagnostics().is_empty());
    assert_eq!(resolved.symbols().count(), 0);
    assert_eq!(resolved.records().count(), 0);
    assert_eq!(resolved.enums().count(), 0);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "end-to-end semantic fixture covers declarations, scopes, expressions, and types"
)]
fn resolves_functions_variables_records_enums_typedefs_and_expressions() {
    let s = make_span();
    let mut cx = HirContext::new();

    let void_ty = cx.alloc_type(HirType::Void).unwrap();
    let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
    let i8_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W8,
        })
        .unwrap();
    let u16_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W16,
        })
        .unwrap();
    let i32_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let u32_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let i64_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W64,
        })
        .unwrap();
    let u64_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W64,
        })
        .unwrap();
    let f32_ty = cx.alloc_type(HirType::Float { bits: 32 }).unwrap();
    let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
    let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
    let qual_i32 = cx
        .alloc_type(HirType::Qualified {
            inner: ptr_i32,
            qualifiers: Qualifiers {
                is_const: true,
                is_volatile: true,
                is_restrict: true,
                is_atomic: true,
            },
        })
        .unwrap();
    let arr_i32_unsized = cx
        .alloc_type(HirType::Array {
            element: i32_ty,
            length: None,
        })
        .unwrap();
    let arr_i8_unsized = cx
        .alloc_type(HirType::Array {
            element: i8_ty,
            length: None,
        })
        .unwrap();
    let fn_ty = cx
        .alloc_type(HirType::Function {
            params: vec![arr_i32_unsized],
            ret: i32_ty,
            variadic: false,
        })
        .unwrap();
    let fn_ptr_ty = cx.alloc_type(HirType::Pointer(fn_ty)).unwrap();

    // Forward-declared struct tag, then complete definition with bit-field + self pointer.
    let node_sym = cx.intern("Node").unwrap();
    let val_sym = cx.intern("val").unwrap();
    let bits_sym = cx.intern("bits").unwrap();
    let next_sym = cx.intern("next").unwrap();
    let struct_node_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(node_sym),
        })
        .unwrap();
    let ptr_node_ty = cx.alloc_type(HirType::Pointer(struct_node_ty)).unwrap();
    let g_node_decl = alloc_var(&mut cx, "g_node", ptr_node_ty, None, s);

    let fwd_fn_name = cx.intern("forward").unwrap();
    let fwd_proto = cx
        .alloc(
            HirNode::Function {
                name: fwd_fn_name,
                params: vec![Param {
                    name: None,
                    ty: ptr_node_ty,
                }],
                ret: void_ty,
                variadic: true,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();

    let three = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
    let record_node = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(node_sym),
                fields: vec![
                    Field {
                        name: Some(val_sym),
                        ty: i32_ty,
                        bit_width: None,
                    },
                    Field {
                        name: Some(bits_sym),
                        ty: u32_ty,
                        bit_width: Some(three),
                    },
                    Field {
                        name: Some(next_sym),
                        ty: ptr_node_ty,
                        bit_width: None,
                    },
                ],
            },
            s,
        )
        .unwrap();

    // Anonymous union + typedef.
    let u_alias_sym = cx.intern("MyUnion").unwrap();
    let field_f_sym = cx.intern("f").unwrap();
    let anon_union = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Union,
                tag: None,
                fields: vec![Field {
                    name: Some(field_f_sym),
                    ty: f32_ty,
                    bit_width: None,
                }],
            },
            s,
        )
        .unwrap();
    let anon_union_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Union,
            name: None,
        })
        .unwrap();
    let union_typedef = cx
        .alloc(
            HirNode::TypeAlias {
                name: u_alias_sym,
                ty: anon_union_ty,
            },
            s,
        )
        .unwrap();
    let named_union_ty = cx.alloc_type(HirType::Named(u_alias_sym)).unwrap();

    // Enum (forward ref + definition + anonymous enum).
    let color_sym = cx.intern("Color").unwrap();
    let red_sym = cx.intern("RED").unwrap();
    let green_sym = cx.intern("GREEN").unwrap();
    let enum_color_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Enum,
            name: Some(color_sym),
        })
        .unwrap();
    let ptr_enum_color_ty = cx.alloc_type(HirType::Pointer(enum_color_ty)).unwrap();
    let g_color_decl = alloc_var(&mut cx, "g_color", ptr_enum_color_ty, None, s);
    let ten = cx.alloc(HirNode::IntLiteral(10), s).unwrap();
    let enum_def = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(color_sym),
                variants: vec![
                    EnumVariant {
                        name: red_sym,
                        value: Some(ten),
                    },
                    EnumVariant {
                        name: green_sym,
                        value: None,
                    },
                ],
            },
            s,
        )
        .unwrap();
    let anon_enum = cx
        .alloc(
            HirNode::Enumeration {
                tag: None,
                variants: vec![],
            },
            s,
        )
        .unwrap();
    let anon_enum_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Enum,
            name: None,
        })
        .unwrap();
    let anon_enum_var = alloc_var(&mut cx, "ae", anon_enum_ty, None, s);

    // Global array with designated initializer length inference + string array length inference.
    let idx_four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
    let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let g_arr = alloc_var(
        &mut cx,
        "g_arr",
        arr_i32_unsized,
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(idx_four)],
            value: HirInit::Expr(one),
        }])),
        s,
    );
    let hello_sym = cx.intern("hello").unwrap();
    let hello_lit = cx.alloc(HirNode::StringLiteral(hello_sym), s).unwrap();
    let g_str = alloc_var(
        &mut cx,
        "g_str",
        arr_i8_unsized,
        Some(HirInit::Expr(hello_lit)),
        s,
    );
    let g_x_1 = alloc_var(&mut cx, "g_x", i32_ty, None, s);
    let g_x_2 = alloc_var(&mut cx, "g_x", i32_ty, Some(HirInit::Expr(one)), s);

    let empty_block = cx.alloc(HirNode::Block(vec![]), s).unwrap();
    let fwd_def = cx
        .alloc(
            HirNode::Function {
                name: fwd_fn_name,
                params: vec![Param {
                    name: Some(next_sym),
                    ty: ptr_node_ty,
                }],
                ret: void_ty,
                variadic: true,
                flags: DeclFlags::default(),
                body: Some(empty_block),
            },
            s,
        )
        .unwrap();

    let helper_sym = cx.intern("helper").unwrap();
    let arr_param_sym = cx.intern("a").unwrap();
    let helper_fn = cx
        .alloc(
            HirNode::Function {
                name: helper_sym,
                params: vec![Param {
                    name: Some(arr_param_sym),
                    ty: arr_i32_unsized,
                }],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(empty_block),
            },
            s,
        )
        .unwrap();

    let main_sym = cx.intern("main").unwrap();
    let p_sym = cx.intern("p").unwrap();
    let lbl_sym = cx.intern("done").unwrap();
    let flt_f_sym = cx.intern("1.5f").unwrap();
    let flt_d_sym = cx.intern("2.5").unwrap();

    let var_n = alloc_var(&mut cx, "n", struct_node_ty, None, s);
    let var_u = alloc_var(&mut cx, "u", named_union_ty, None, s);
    let var_q = alloc_var(&mut cx, "q", qual_i32, None, s);
    let var_b = alloc_var(&mut cx, "b", bool_ty, None, s);
    let var_s = alloc_var(&mut cx, "s16", u16_ty, None, s);
    let var_i64 = alloc_var(&mut cx, "l64", i64_ty, None, s);
    let var_u64 = alloc_var(&mut cx, "ul64", u64_ty, None, s);
    let var_u32 = alloc_var(&mut cx, "u32v", u32_ty, None, s);
    let var_f64 = alloc_var(&mut cx, "d64", f64_ty, None, s);
    let helper_ref = cx.alloc(HirNode::Name(helper_sym), s).unwrap();
    let var_fp = alloc_var(&mut cx, "fp", fn_ptr_ty, Some(HirInit::Expr(helper_ref)), s);

    let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
    let n_ref = alloc_name(&mut cx, "n", s);
    let u_ref = alloc_name(&mut cx, "u", s);
    let fp_ref = alloc_name(&mut cx, "fp", s);
    let g_arr_ref = alloc_name(&mut cx, "g_arr", s);
    let red_ref = cx.alloc(HirNode::Name(red_sym), s).unwrap();
    let green_ref = cx.alloc(HirNode::Name(green_sym), s).unwrap();
    let f32_lit = cx.alloc(HirNode::FloatLiteral(flt_f_sym), s).unwrap();
    let f64_lit = cx.alloc(HirNode::FloatLiteral(flt_d_sym), s).unwrap();
    let big_i64 = cx
        .alloc(HirNode::IntLiteral(i128::from(i32::MAX) + 5), s)
        .unwrap();
    let big_u64 = cx
        .alloc(HirNode::IntLiteral(i128::from(i64::MAX) + 5), s)
        .unwrap();
    let bool_lit = cx.alloc(HirNode::BoolLiteral(true), s).unwrap();
    let char_lit = cx
        .alloc(
            HirNode::CharLiteral {
                value: u32::from(b'A'),
                encoding: crate::CharEncoding::Narrow,
            },
            s,
        )
        .unwrap();
    let null_lit = cx.alloc(HirNode::Nullptr, s).unwrap();

    let addr_n = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand: n_ref,
            },
            s,
        )
        .unwrap();
    let deref_p = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand: p_ref,
            },
            s,
        )
        .unwrap();
    let neg_f = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Neg,
                operand: f32_lit,
            },
            s,
        )
        .unwrap();
    let not_b = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Not,
                operand: bool_lit,
            },
            s,
        )
        .unwrap();
    let pre_inc = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::PreInc,
                operand: deref_p,
            },
            s,
        )
        .unwrap();
    let post_inc = cx
        .alloc(
            HirNode::Postfix {
                op: PostfixOp::Inc,
                operand: deref_p,
            },
            s,
        )
        .unwrap();
    let bitnot_char = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::BitNot,
                operand: char_lit,
            },
            s,
        )
        .unwrap();
    let ptr_plus_int = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: p_ref,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let int_plus_ptr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: one,
                rhs: p_ref,
            },
            s,
        )
        .unwrap();
    let ptr_minus_int = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Sub,
                lhs: p_ref,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let ptr_minus_ptr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Sub,
                lhs: ptr_plus_int,
                rhs: p_ref,
            },
            s,
        )
        .unwrap();
    let float_mix_1 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: f32_lit,
                rhs: f64_lit,
            },
            s,
        )
        .unwrap();
    let float_mix_2 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Sub,
                lhs: f64_lit,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let float_mix_3 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Mul,
                lhs: one,
                rhs: f32_lit,
            },
            s,
        )
        .unwrap();
    let int_mix_1 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: big_i64,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let int_mix_2 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: one,
                rhs: big_i64,
            },
            s,
        )
        .unwrap();
    let int_mix_3 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: big_i64,
                rhs: big_u64,
            },
            s,
        )
        .unwrap();
    let u32_ref = alloc_name(&mut cx, "u32v", s);
    let int_mix_4 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::BitOr,
                lhs: one,
                rhs: u32_ref,
            },
            s,
        )
        .unwrap();
    let shl_expr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Shl,
                lhs: bool_lit,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let cmp_expr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Lt,
                lhs: red_ref,
                rhs: green_ref,
            },
            s,
        )
        .unwrap();
    let mem_dot = cx
        .alloc(
            HirNode::Member {
                base: n_ref,
                field: val_sym,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let mem_arrow = cx
        .alloc(
            HirNode::Member {
                base: addr_n,
                field: bits_sym,
                arrow: true,
            },
            s,
        )
        .unwrap();
    let mem_union = cx
        .alloc(
            HirNode::Member {
                base: u_ref,
                field: field_f_sym,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let idx_1 = cx
        .alloc(
            HirNode::Index {
                base: g_arr_ref,
                index: one,
            },
            s,
        )
        .unwrap();
    let idx_2 = cx
        .alloc(
            HirNode::Index {
                base: one,
                index: p_ref,
            },
            s,
        )
        .unwrap();
    let call_direct = cx
        .alloc(
            HirNode::Call {
                callee: helper_ref,
                args: vec![g_arr_ref],
            },
            s,
        )
        .unwrap();
    let call_indirect = cx
        .alloc(
            HirNode::Call {
                callee: fp_ref,
                args: vec![p_ref],
            },
            s,
        )
        .unwrap();
    let fwd_ref = cx.alloc(HirNode::Name(fwd_fn_name), s).unwrap();
    let call_variadic = cx
        .alloc(
            HirNode::Call {
                callee: fwd_ref,
                args: vec![addr_n, one],
            },
            s,
        )
        .unwrap();
    let assign_expr = cx
        .alloc(
            HirNode::Assign {
                op: Some(BinaryOp::Add),
                target: mem_dot,
                value: one,
            },
            s,
        )
        .unwrap();
    let cast_expr = cx
        .alloc(
            HirNode::Cast {
                ty: i64_ty,
                operand: one,
            },
            s,
        )
        .unwrap();
    let comma_expr = cx
        .alloc(
            HirNode::Comma {
                lhs: one,
                rhs: g_arr_ref,
            },
            s,
        )
        .unwrap();
    let sz_e = cx.alloc(HirNode::SizeofExpr(n_ref), s).unwrap();
    let sz_t = cx.alloc(HirNode::SizeofType(struct_node_ty), s).unwrap();
    let al_e = cx.alloc(HirNode::AlignofExpr(n_ref), s).unwrap();
    let al_t = cx.alloc(HirNode::AlignofType(i64_ty), s).unwrap();
    let tern_arith = cx
        .alloc(
            HirNode::Ternary {
                cond: cmp_expr,
                then_expr: one,
                else_expr: f32_lit,
            },
            s,
        )
        .unwrap();
    let tern_void = cx
        .alloc(
            HirNode::Ternary {
                cond: cmp_expr,
                then_expr: call_variadic,
                else_expr: call_variadic,
            },
            s,
        )
        .unwrap();
    let tern_ptr_a = cx
        .alloc(
            HirNode::Ternary {
                cond: cmp_expr,
                then_expr: p_ref,
                else_expr: null_lit,
            },
            s,
        )
        .unwrap();
    let tern_ptr_b = cx
        .alloc(
            HirNode::Ternary {
                cond: cmp_expr,
                then_expr: one,
                else_expr: p_ref,
            },
            s,
        )
        .unwrap();
    let tern_rec = cx
        .alloc(
            HirNode::Ternary {
                cond: cmp_expr,
                then_expr: n_ref,
                else_expr: n_ref,
            },
            s,
        )
        .unwrap();
    let generic_sel = cx
        .alloc(
            HirNode::GenericSelection {
                controlling: one,
                associations: vec![
                    GenericAssociation {
                        ty: Some(f32_ty),
                        expr: f32_lit,
                    },
                    GenericAssociation {
                        ty: Some(i32_ty),
                        expr: one,
                    },
                    GenericAssociation {
                        ty: None,
                        expr: big_i64,
                    },
                ],
                selected: None,
            },
            s,
        )
        .unwrap();
    let generic_default = cx
        .alloc(
            HirNode::GenericSelection {
                controlling: f64_lit,
                associations: vec![
                    GenericAssociation {
                        ty: Some(i32_ty),
                        expr: one,
                    },
                    GenericAssociation {
                        ty: None,
                        expr: f32_lit,
                    },
                ],
                selected: None,
            },
            s,
        )
        .unwrap();
    let compound_lit = cx
        .alloc(
            HirNode::CompoundLiteral {
                ty: struct_node_ty,
                init: HirInit::List(vec![InitEntry {
                    designators: vec![Designator::Field(val_sym)],
                    value: HirInit::Expr(one),
                }]),
            },
            s,
        )
        .unwrap();

    let brk = cx.alloc(HirNode::Break, s).unwrap();
    let cont = cx.alloc(HirNode::Continue, s).unwrap();
    let empty_stmt = cx.alloc(HirNode::ExprStmt(None), s).unwrap();
    let if_stmt = cx
        .alloc(
            HirNode::Conditional {
                cond: cmp_expr,
                then_block: empty_stmt,
                else_block: Some(empty_stmt),
            },
            s,
        )
        .unwrap();
    let while_stmt = cx
        .alloc(
            HirNode::While {
                cond: cmp_expr,
                body: cont,
            },
            s,
        )
        .unwrap();
    let dowhile_stmt = cx
        .alloc(
            HirNode::DoWhile {
                body: brk,
                cond: cmp_expr,
            },
            s,
        )
        .unwrap();
    let for_stmt = cx
        .alloc(
            HirNode::For {
                init: Some(empty_stmt),
                cond: Some(cmp_expr),
                step: Some(post_inc),
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let case_stmt = cx
        .alloc(
            HirNode::Case {
                value: red_ref,
                body: brk,
            },
            s,
        )
        .unwrap();
    let default_stmt = cx.alloc(HirNode::Default { body: brk }, s).unwrap();
    let sw_body = cx
        .alloc(HirNode::Block(vec![case_stmt, default_stmt]), s)
        .unwrap();
    let switch_stmt = cx
        .alloc(
            HirNode::Switch {
                scrutinee: one,
                body: sw_body,
            },
            s,
        )
        .unwrap();
    let goto_stmt = cx.alloc(HirNode::Goto(lbl_sym), s).unwrap();
    let ret_stmt = cx.alloc(HirNode::Return(Some(one)), s).unwrap();
    let label_stmt = cx
        .alloc(
            HirNode::Label {
                name: lbl_sym,
                body: ret_stmt,
            },
            s,
        )
        .unwrap();

    let mut stmts = vec![
        var_n, var_u, var_q, var_b, var_s, var_i64, var_u64, var_u32, var_f64, var_fp,
    ];
    for expr in [
        neg_f,
        not_b,
        pre_inc,
        post_inc,
        bitnot_char,
        int_plus_ptr,
        ptr_minus_int,
        ptr_minus_ptr,
        float_mix_1,
        float_mix_2,
        float_mix_3,
        int_mix_1,
        int_mix_2,
        int_mix_3,
        int_mix_4,
        shl_expr,
        mem_arrow,
        mem_union,
        idx_1,
        idx_2,
        call_direct,
        call_indirect,
        assign_expr,
        cast_expr,
        comma_expr,
        sz_e,
        sz_t,
        al_e,
        al_t,
        tern_arith,
        tern_void,
        tern_ptr_a,
        tern_ptr_b,
        tern_rec,
        generic_sel,
        generic_default,
        compound_lit,
    ] {
        stmts.push(cx.alloc(HirNode::ExprStmt(Some(expr)), s).unwrap());
    }
    stmts.extend([
        empty_stmt,
        if_stmt,
        while_stmt,
        dowhile_stmt,
        for_stmt,
        switch_stmt,
        goto_stmt,
        label_stmt,
    ]);
    let main_body = cx.alloc(HirNode::Block(stmts), s).unwrap();
    let main_fn = cx
        .alloc(
            HirNode::Function {
                name: main_sym,
                params: vec![Param {
                    name: Some(p_sym),
                    ty: ptr_i32,
                }],
                ret: i32_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(main_body),
            },
            s,
        )
        .unwrap();

    let module = cx
        .alloc(
            HirNode::Module(vec![
                g_node_decl,
                fwd_proto,
                record_node,
                anon_union,
                union_typedef,
                g_color_decl,
                enum_def,
                anon_enum,
                anon_enum_var,
                g_arr,
                g_str,
                g_x_1,
                g_x_2,
                fwd_def,
                helper_fn,
                main_fn,
            ]),
            s,
        )
        .unwrap();
    cx.set_root(module);

    let res = resolve(&cx).unwrap();
    assert!(!res.has_errors(), "{:?}", res.diagnostics());

    let rec_id = res.record_for_node(record_node).unwrap();
    assert!(res.record(rec_id).complete);
    assert_eq!(res.record(rec_id).fields.len(), 3);
    assert_eq!(res.record(rec_id).fields.get(1).unwrap().bit_width, Some(3));

    let enum_id = res.enum_for_node(enum_def).unwrap();
    assert_eq!(res.enum_def(enum_id).variants.len(), 2);
    assert_eq!(res.enum_def(enum_id).variants.get(1).unwrap().value, 11);

    assert_eq!(res.member_field(mem_dot), Some((rec_id, 0)));
    assert_eq!(res.member_field(mem_arrow), Some((rec_id, 1)));
    assert_eq!(res.const_value(red_ref), Some(10));
    assert_eq!(res.generic_selection(generic_sel), Some(1));
    assert_eq!(res.generic_selection(generic_default), Some(1));

    let p_sym_id = res.param_symbol(main_fn, 0).unwrap();
    assert!(matches!(
        res.symbol(p_sym_id).kind,
        HirSymbolKind::Param { index: 0, .. }
    ));
    let main_sym_id = res.resolution(main_fn).unwrap();
    assert!(matches!(
        res.symbol(main_sym_id).kind,
        HirSymbolKind::Function { defined: true, .. }
    ));

    assert_eq!(
        res.ty(res.node_type(g_arr).unwrap()),
        &ResolvedType::Array {
            element: res.resolved_hir_type(i32_ty).unwrap(),
            length: Some(5),
        }
    );
    assert_eq!(
        res.ty(res.node_type(g_str).unwrap()),
        &ResolvedType::Array {
            element: res.resolved_hir_type(i8_ty).unwrap(),
            length: Some(6),
        }
    );

    let q_ty = res.resolved_hir_type(qual_i32).unwrap();
    let quals = res.qualifiers(q_ty);
    assert!(quals.is_const && quals.is_volatile && quals.is_restrict && quals.is_atomic);
    assert!(res.is_scalar(q_ty));
    assert!(res.is_scalar(res.resolved_hir_type(ptr_i32).unwrap()));
    assert!(!res.is_scalar(res.resolved_hir_type(void_ty).unwrap()));
    assert!(res.types_compatible(
        res.resolved_hir_type(enum_color_ty).unwrap(),
        res.resolved_hir_type(i32_ty).unwrap(),
    ));
    assert!(res.types_compatible(
        res.resolved_hir_type(i32_ty).unwrap(),
        res.resolved_hir_type(enum_color_ty).unwrap(),
    ));
    assert!(res.types_compatible(
        res.resolved_hir_type(ptr_i32).unwrap(),
        res.resolved_hir_type(ptr_i32).unwrap(),
    ));
    assert!(res.types_compatible(
        res.resolved_hir_type(arr_i32_unsized).unwrap(),
        res.node_type(g_arr).unwrap(),
    ));
    assert!(res.types_compatible(
        res.resolved_hir_type(fn_ty).unwrap(),
        res.node_type(helper_fn).unwrap(),
    ));
    assert!(!res.types_compatible(
        res.resolved_hir_type(f32_ty).unwrap(),
        res.resolved_hir_type(i32_ty).unwrap(),
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests every constant-expression operator and cast width in one focused suite"
)]
fn evaluates_constant_expressions_and_casts() {
    let s = make_span();
    let mut cx = HirContext::new();
    let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
    let i8_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W8,
        })
        .unwrap();
    let u8_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W8,
        })
        .unwrap();
    let i16_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W16,
        })
        .unwrap();
    let u16_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W16,
        })
        .unwrap();
    let i32_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let u32_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let i64_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W64,
        })
        .unwrap();
    let u64_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W64,
        })
        .unwrap();
    let f32_ty = cx.alloc_type(HirType::Float { bits: 32 }).unwrap();
    let base_enum_tag = cx.intern("BaseE").unwrap();
    let base_enum_var = cx.intern("BASE_ZERO").unwrap();
    let base_enum_node = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(base_enum_tag),
                variants: vec![EnumVariant {
                    name: base_enum_var,
                    value: None,
                }],
            },
            s,
        )
        .unwrap();
    let enum_tag = cx.intern("E").unwrap();
    let enum_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Enum,
            name: Some(base_enum_tag),
        })
        .unwrap();

    let n1 = cx.alloc(HirNode::IntLiteral(12), s).unwrap();
    let n2 = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
    let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
    let ch = cx
        .alloc(
            HirNode::CharLiteral {
                value: 65,
                encoding: crate::CharEncoding::Narrow,
            },
            s,
        )
        .unwrap();
    let bt = cx.alloc(HirNode::BoolLiteral(true), s).unwrap();

    let mut variants = Vec::new();
    let ops = [
        BinaryOp::Add,
        BinaryOp::Sub,
        BinaryOp::Mul,
        BinaryOp::Div,
        BinaryOp::Rem,
        BinaryOp::Eq,
        BinaryOp::Ne,
        BinaryOp::Lt,
        BinaryOp::Le,
        BinaryOp::Gt,
        BinaryOp::Ge,
        BinaryOp::LogicalAnd,
        BinaryOp::LogicalOr,
        BinaryOp::BitAnd,
        BinaryOp::BitOr,
        BinaryOp::BitXor,
        BinaryOp::Shl,
        BinaryOp::Shr,
    ];
    for (i, op) in ops.into_iter().enumerate() {
        let expr = cx
            .alloc(
                HirNode::Binary {
                    op,
                    lhs: n1,
                    rhs: n2,
                },
                s,
            )
            .unwrap();
        let name = cx.intern(&format!("B{i}")).unwrap();
        variants.push(EnumVariant {
            name,
            value: Some(expr),
        });
    }
    for (i, op) in [UnaryOp::Plus, UnaryOp::Neg, UnaryOp::Not, UnaryOp::BitNot]
        .into_iter()
        .enumerate()
    {
        let expr = cx.alloc(HirNode::Unary { op, operand: ch }, s).unwrap();
        let name = cx.intern(&format!("U{i}")).unwrap();
        variants.push(EnumVariant {
            name,
            value: Some(expr),
        });
    }
    let tern_t = cx
        .alloc(
            HirNode::Ternary {
                cond: bt,
                then_expr: n1,
                else_expr: n2,
            },
            s,
        )
        .unwrap();
    let tern_f = cx
        .alloc(
            HirNode::Ternary {
                cond: zero,
                then_expr: n1,
                else_expr: n2,
            },
            s,
        )
        .unwrap();
    let gen_const = cx
        .alloc(
            HirNode::GenericSelection {
                controlling: n1,
                associations: vec![GenericAssociation {
                    ty: Some(i32_ty),
                    expr: n2,
                }],
                selected: Some(0),
            },
            s,
        )
        .unwrap();
    variants.push(EnumVariant {
        name: cx.intern("TT").unwrap(),
        value: Some(tern_t),
    });
    variants.push(EnumVariant {
        name: cx.intern("TF").unwrap(),
        value: Some(tern_f),
    });
    variants.push(EnumVariant {
        name: cx.intern("GC").unwrap(),
        value: Some(gen_const),
    });
    let neg_one = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
    for (i, ty) in [
        bool_ty, i8_ty, u8_ty, i16_ty, u16_ty, i32_ty, u32_ty, i64_ty, u64_ty, enum_ty,
    ]
    .into_iter()
    .enumerate()
    {
        let cast = cx
            .alloc(
                HirNode::Cast {
                    ty,
                    operand: neg_one,
                },
                s,
            )
            .unwrap();
        variants.push(EnumVariant {
            name: cx.intern(&format!("C{i}")).unwrap(),
            value: Some(cast),
        });
    }
    let bad_cast = cx
        .alloc(
            HirNode::Cast {
                ty: f32_ty,
                operand: n1,
            },
            s,
        )
        .unwrap();
    let div_zero = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Div,
                lhs: n1,
                rhs: zero,
            },
            s,
        )
        .unwrap();
    let rem_zero = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Rem,
                lhs: n1,
                rhs: zero,
            },
            s,
        )
        .unwrap();
    let bad_unary = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand: n1,
            },
            s,
        )
        .unwrap();
    let bad_lit = cx.alloc(HirNode::Nullptr, s).unwrap();
    for (i, bad) in [bad_cast, div_zero, rem_zero, bad_unary, bad_lit]
        .into_iter()
        .enumerate()
    {
        variants.push(EnumVariant {
            name: cx.intern(&format!("BAD{i}")).unwrap(),
            value: Some(bad),
        });
    }

    let enum_node = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(enum_tag),
                variants,
            },
            s,
        )
        .unwrap();
    let root = cx
        .alloc(HirNode::Module(vec![base_enum_node, enum_node]), s)
        .unwrap();
    cx.set_root(root);

    let res = resolve(&cx).unwrap();
    // 6 expression/ICE diagnostics plus 1 diagnostic because the enum mixes `-1` with `(u64)-1`.
    assert_eq!(res.diagnostics().len(), 7);
    assert!(
        res.diagnostics()
            .iter()
            .any(|d| d.message().contains("common integer type"))
    );
    let def = res.enum_def(res.enum_for_node(enum_node).unwrap());
    assert_eq!(def.variants.first().unwrap().value, 17);
    assert_eq!(def.variants.get(22).unwrap().value, 12);
    assert_eq!(def.variants.get(23).unwrap().value, 5);
    assert_eq!(def.variants.get(24).unwrap().value, 5);
    assert_eq!(def.variants.get(25).unwrap().value, 1);
    assert_eq!(def.variants.get(27).unwrap().value, 255);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers every semantic diagnostic and error-recovery branch"
)]
fn reports_semantic_diagnostics_and_recovers() {
    let s = make_span();
    let mut cx = HirContext::new();
    let void_ty = cx.alloc_type(HirType::Void).unwrap();
    let i32_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
    let missing_sym = cx.intern("MissingTy").unwrap();
    let missing_ty = cx.alloc_type(HirType::Named(missing_sym)).unwrap();
    let anon_struct_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: None,
        })
        .unwrap();
    let anon_enum_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Enum,
            name: None,
        })
        .unwrap();

    let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let expr_root = cx.alloc(HirNode::ExprStmt(Some(one)), s).unwrap();
    cx.set_root(expr_root);
    assert!(!resolve(&cx).unwrap().has_errors());
    cx.set_root(one);
    assert!(!resolve(&cx).unwrap().has_errors());

    let f_sym = cx.intern("f").unwrap();
    let x_sym = cx.intern("x").unwrap();
    let td_sym = cx.intern("T").unwrap();
    let s_sym = cx.intern("S").unwrap();
    let e_sym = cx.intern("E").unwrap();
    let lbl_sym = cx.intern("L").unwrap();
    let missing_lbl = cx.intern("missing_lbl").unwrap();
    let undecl_sym = cx.intern("undecl").unwrap();

    let empty_blk = cx.alloc(HirNode::Block(vec![]), s).unwrap();
    let fn_def_1 = cx
        .alloc(
            HirNode::Function {
                name: f_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(empty_blk),
            },
            s,
        )
        .unwrap();
    let fn_def_2 = cx
        .alloc(
            HirNode::Function {
                name: f_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(empty_blk),
            },
            s,
        )
        .unwrap();
    let var_x = alloc_var(&mut cx, "x", i32_ty, None, s);
    let fn_conflict = cx
        .alloc(
            HirNode::Function {
                name: x_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();
    let td = cx
        .alloc(
            HirNode::TypeAlias {
                name: td_sym,
                ty: i32_ty,
            },
            s,
        )
        .unwrap();
    let var_conflict_td = alloc_var(&mut cx, "T", i32_ty, None, s);

    let neg_one = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
    let rec_s1 = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(s_sym),
                fields: vec![Field {
                    name: Some(x_sym),
                    ty: i32_ty,
                    bit_width: Some(neg_one),
                }],
            },
            s,
        )
        .unwrap();
    let rec_s2 = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(s_sym),
                fields: vec![],
            },
            s,
        )
        .unwrap();
    let rec_union_s = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Union,
                tag: Some(s_sym),
                fields: vec![],
            },
            s,
        )
        .unwrap();
    let enum_s = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(s_sym),
                variants: vec![],
            },
            s,
        )
        .unwrap();
    let enum_e1 = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(e_sym),
                variants: vec![],
            },
            s,
        )
        .unwrap();
    let enum_e2 = cx
        .alloc(
            HirNode::Enumeration {
                tag: Some(e_sym),
                variants: vec![],
            },
            s,
        )
        .unwrap();
    let rec_e = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(e_sym),
                fields: vec![],
            },
            s,
        )
        .unwrap();

    let wrong_union_tag = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Union,
            name: Some(s_sym),
        })
        .unwrap();
    let enum_as_rec_tag = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(e_sym),
        })
        .unwrap();
    let rec_as_enum_tag = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Enum,
            name: Some(s_sym),
        })
        .unwrap();

    let v_missing = alloc_var(&mut cx, "vm", missing_ty, None, s);
    let v_dup1 = alloc_var(&mut cx, "dup", anon_struct_ty, None, s);
    let v_dup2 = alloc_var(&mut cx, "dup", anon_enum_ty, None, s);
    let v_bad_tags_1 = alloc_var(&mut cx, "bt1", wrong_union_tag, None, s);
    let v_bad_tags_2 = alloc_var(&mut cx, "bt2", enum_as_rec_tag, None, s);
    let v_bad_tags_3 = alloc_var(&mut cx, "bt3", rec_as_enum_tag, None, s);
    let td_as_val = cx.alloc(HirNode::Name(td_sym), s).unwrap();
    let undecl_ref = cx.alloc(HirNode::Name(undecl_sym), s).unwrap();
    let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
    let f_ref = cx.alloc(HirNode::Name(f_sym), s).unwrap();
    let deref_int = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand: one,
            },
            s,
        )
        .unwrap();
    let deref_err = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand: undecl_ref,
            },
            s,
        )
        .unwrap();
    let call_wrong_args = cx
        .alloc(
            HirNode::Call {
                callee: f_ref,
                args: vec![one],
            },
            s,
        )
        .unwrap();
    let call_non_fn = cx
        .alloc(
            HirNode::Call {
                callee: one,
                args: vec![],
            },
            s,
        )
        .unwrap();
    let call_err = cx
        .alloc(
            HirNode::Call {
                callee: undecl_ref,
                args: vec![],
            },
            s,
        )
        .unwrap();
    let arrow_non_ptr = cx
        .alloc(
            HirNode::Member {
                base: one,
                field: x_sym,
                arrow: true,
            },
            s,
        )
        .unwrap();
    let arrow_err = cx
        .alloc(
            HirNode::Member {
                base: undecl_ref,
                field: x_sym,
                arrow: true,
            },
            s,
        )
        .unwrap();
    let dot_non_rec = cx
        .alloc(
            HirNode::Member {
                base: one,
                field: x_sym,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let dot_err = cx
        .alloc(
            HirNode::Member {
                base: undecl_ref,
                field: x_sym,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let s_tag_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(s_sym),
        })
        .unwrap();
    let v_sv = alloc_var(&mut cx, "sv", s_tag_ty, None, s);
    let sv_ref = alloc_name(&mut cx, "sv", s);
    let dot_missing_field = cx
        .alloc(
            HirNode::Member {
                base: sv_ref,
                field: undecl_sym,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let idx_bad = cx
        .alloc(
            HirNode::Index {
                base: one,
                index: one,
            },
            s,
        )
        .unwrap();
    let idx_err = cx
        .alloc(
            HirNode::Index {
                base: undecl_ref,
                index: one,
            },
            s,
        )
        .unwrap();
    let gen_no_match = cx
        .alloc(
            HirNode::GenericSelection {
                controlling: one,
                associations: vec![GenericAssociation {
                    ty: Some(ptr_i32),
                    expr: one,
                }],
                selected: None,
            },
            s,
        )
        .unwrap();
    let add_err = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: undecl_ref,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let unsized_arr = cx
        .alloc_type(HirType::Array {
            element: i32_ty,
            length: None,
        })
        .unwrap();
    let v_unsized_scalar = alloc_var(&mut cx, "ua", unsized_arr, Some(HirInit::Expr(one)), s);

    let empty_stmt = cx.alloc(HirNode::ExprStmt(None), s).unwrap();
    let brk_out = cx.alloc(HirNode::Break, s).unwrap();
    let cont_out = cx.alloc(HirNode::Continue, s).unwrap();
    let case_out = cx
        .alloc(
            HirNode::Case {
                value: one,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let def_out = cx.alloc(HirNode::Default { body: empty_stmt }, s).unwrap();
    let c1 = cx
        .alloc(
            HirNode::Case {
                value: one,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let c2 = cx
        .alloc(
            HirNode::Case {
                value: one,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let c_nonconst = cx
        .alloc(
            HirNode::Case {
                value: x_ref,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let d1 = cx.alloc(HirNode::Default { body: empty_stmt }, s).unwrap();
    let d2 = cx.alloc(HirNode::Default { body: empty_stmt }, s).unwrap();
    let sw_blk = cx
        .alloc(HirNode::Block(vec![c1, c2, c_nonconst, d1, d2]), s)
        .unwrap();
    let sw = cx
        .alloc(
            HirNode::Switch {
                scrutinee: one,
                body: sw_blk,
            },
            s,
        )
        .unwrap();
    let lbl1 = cx
        .alloc(
            HirNode::Label {
                name: lbl_sym,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let lbl2 = cx
        .alloc(
            HirNode::Label {
                name: lbl_sym,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let bad_goto = cx.alloc(HirNode::Goto(missing_lbl), s).unwrap();
    let bad_ret = cx.alloc(HirNode::Return(Some(one)), s).unwrap();
    let nonblock_sym = cx.intern("nonblock").unwrap();
    let nested_fn = cx
        .alloc(
            HirNode::Function {
                name: nonblock_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(empty_stmt),
            },
            s,
        )
        .unwrap();

    let mut body_items = vec![
        v_missing,
        v_dup1,
        v_dup2,
        v_bad_tags_1,
        v_bad_tags_2,
        v_bad_tags_3,
        v_sv,
        v_unsized_scalar,
        brk_out,
        cont_out,
        case_out,
        def_out,
        sw,
        lbl1,
        lbl2,
        bad_goto,
        bad_ret,
        one,
    ];
    for e in [
        td_as_val,
        deref_int,
        deref_err,
        call_wrong_args,
        call_non_fn,
        call_err,
        arrow_non_ptr,
        arrow_err,
        dot_non_rec,
        dot_err,
        dot_missing_field,
        idx_bad,
        idx_err,
        gen_no_match,
        add_err,
    ] {
        body_items.push(cx.alloc(HirNode::ExprStmt(Some(e)), s).unwrap());
    }
    let test_body = cx.alloc(HirNode::Block(body_items), s).unwrap();
    let test_fn_sym = cx.intern("test_errors").unwrap();
    let test_fn = cx
        .alloc(
            HirNode::Function {
                name: test_fn_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(test_body),
            },
            s,
        )
        .unwrap();

    let module = cx
        .alloc(
            HirNode::Module(vec![
                fn_def_1,
                fn_def_2,
                var_x,
                fn_conflict,
                td,
                var_conflict_td,
                rec_s1,
                rec_s2,
                rec_union_s,
                enum_s,
                enum_e1,
                enum_e2,
                rec_e,
                nested_fn,
                test_fn,
            ]),
            s,
        )
        .unwrap();
    cx.set_root(module);

    let res = resolve(&cx).unwrap();
    assert!(res.has_errors());
    assert!(
        res.diagnostics().len() >= 25,
        "got {}",
        res.diagnostics().len()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exercises remaining optional branches and compatibility edge cases"
)]
fn covers_remaining_semantic_edges() {
    let s = make_span();
    let mut cx = HirContext::new();
    let void_ty = cx.alloc_type(HirType::Void).unwrap();
    let i32_ty = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let u32_ty = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let f32_ty = cx.alloc_type(HirType::Float { bits: 32 }).unwrap();
    let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
    let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
    let ptr_u32 = cx.alloc_type(HirType::Pointer(u32_ty)).unwrap();
    let arr_3 = cx
        .alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(3),
        })
        .unwrap();
    let arr_4 = cx
        .alloc_type(HirType::Array {
            element: i32_ty,
            length: Some(4),
        })
        .unwrap();
    let arr_u = cx
        .alloc_type(HirType::Array {
            element: i32_ty,
            length: None,
        })
        .unwrap();
    let fn_a = cx
        .alloc_type(HirType::Function {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: false,
        })
        .unwrap();
    let fn_b = cx
        .alloc_type(HirType::Function {
            params: vec![i32_ty],
            ret: u32_ty,
            variadic: false,
        })
        .unwrap();
    let fn_c = cx
        .alloc_type(HirType::Function {
            params: vec![u32_ty],
            ret: i32_ty,
            variadic: false,
        })
        .unwrap();
    let fn_d = cx
        .alloc_type(HirType::Function {
            params: vec![],
            ret: i32_ty,
            variadic: false,
        })
        .unwrap();
    let fn_v = cx
        .alloc_type(HirType::Function {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: true,
        })
        .unwrap();

    let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
    let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let empty_stmt = cx.alloc(HirNode::ExprStmt(None), s).unwrap();
    let top_if = cx
        .alloc(
            HirNode::Conditional {
                cond: one,
                then_block: empty_stmt,
                else_block: None,
            },
            s,
        )
        .unwrap();
    let top_for = cx
        .alloc(
            HirNode::For {
                init: None,
                cond: None,
                step: None,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let top_sw = cx
        .alloc(
            HirNode::Switch {
                scrutinee: one,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let top_lbl_sym = cx.intern("top_lbl").unwrap();
    let top_lbl = cx
        .alloc(
            HirNode::Label {
                name: top_lbl_sym,
                body: empty_stmt,
            },
            s,
        )
        .unwrap();
    let top_goto = cx.alloc(HirNode::Goto(top_lbl_sym), s).unwrap();
    let top_ret = cx.alloc(HirNode::Return(None), s).unwrap();

    let g1 = alloc_var(&mut cx, "tent", i32_ty, None, s);
    let g2 = alloc_var(&mut cx, "tent", i32_ty, None, s);
    let vf_sym = cx.intern("vfn").unwrap();
    let vf_body = cx.alloc(HirNode::Block(vec![top_ret]), s).unwrap();
    let vf_def = cx
        .alloc(
            HirNode::Function {
                name: vf_sym,
                params: vec![
                    Param {
                        name: None,
                        ty: fn_a,
                    },
                    Param {
                        name: None,
                        ty: i32_ty,
                    },
                ],
                ret: void_ty,
                variadic: true,
                flags: DeclFlags::default(),
                body: Some(vf_body),
            },
            s,
        )
        .unwrap();
    let vf_proto_after = cx
        .alloc(
            HirNode::Function {
                name: vf_sym,
                params: vec![
                    Param {
                        name: None,
                        ty: fn_a,
                    },
                    Param {
                        name: None,
                        ty: i32_ty,
                    },
                ],
                ret: void_ty,
                variadic: true,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();

    let upper_f_sym = cx.intern("3.0F").unwrap();
    let upper_f = cx.alloc(HirNode::FloatLiteral(upper_f_sym), s).unwrap();
    let f64_sym = cx.intern("4.0").unwrap();
    let f64_lit = cx.alloc(HirNode::FloatLiteral(f64_sym), s).unwrap();
    let p_var = alloc_var(&mut cx, "pv", ptr_i32, None, s);
    let p_ref = alloc_name(&mut cx, "pv", s);
    let vf_ref = cx.alloc(HirNode::Name(vf_sym), s).unwrap();
    let bad_var_call = cx
        .alloc(
            HirNode::Call {
                callee: vf_ref,
                args: vec![],
            },
            s,
        )
        .unwrap();
    let f64_plus_f32 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: f64_lit,
                rhs: upper_f,
            },
            s,
        )
        .unwrap();
    let ptr_plus_ptr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: p_ref,
                rhs: p_ref,
            },
            s,
        )
        .unwrap();
    let ptr_minus_f = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Sub,
                lhs: p_ref,
                rhs: f64_lit,
            },
            s,
        )
        .unwrap();
    let int_plus_f = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: one,
                rhs: f64_lit,
            },
            s,
        )
        .unwrap();
    let tern_else_void = cx
        .alloc(
            HirNode::Ternary {
                cond: one,
                then_expr: one,
                else_expr: bad_var_call,
            },
            s,
        )
        .unwrap();
    let u32_var = alloc_var(&mut cx, "uv", u32_ty, None, s);
    let u32_ref = alloc_name(&mut cx, "uv", s);
    let u32_plus_i32 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: u32_ref,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let neg_idx = cx.alloc(HirNode::IntLiteral(-2), s).unwrap();
    let arr_init = alloc_var(
        &mut cx,
        "ai",
        arr_u,
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Index(p_ref)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Index(neg_idx)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(one),
            },
        ])),
        s,
    );
    let non_expr_in_expr_stmt = cx.alloc(HirNode::ExprStmt(Some(empty_stmt)), s).unwrap();

    let c_and_0 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::LogicalAnd,
                lhs: zero,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let c_and_1 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::LogicalAnd,
                lhs: one,
                rhs: zero,
            },
            s,
        )
        .unwrap();
    let c_or_0 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::LogicalOr,
                lhs: zero,
                rhs: zero,
            },
            s,
        )
        .unwrap();
    let c_or_1 = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::LogicalOr,
                lhs: zero,
                rhs: one,
            },
            s,
        )
        .unwrap();
    let ea0 = cx.intern("EA0").unwrap();
    let ea1 = cx.intern("EA1").unwrap();
    let eo0 = cx.intern("EO0").unwrap();
    let eo1 = cx.intern("EO1").unwrap();
    let enum_const = cx
        .alloc(
            HirNode::Enumeration {
                tag: None,
                variants: vec![
                    EnumVariant {
                        name: ea0,
                        value: Some(c_and_0),
                    },
                    EnumVariant {
                        name: ea1,
                        value: Some(c_and_1),
                    },
                    EnumVariant {
                        name: eo0,
                        value: Some(c_or_0),
                    },
                    EnumVariant {
                        name: eo1,
                        value: Some(c_or_1),
                    },
                ],
            },
            s,
        )
        .unwrap();

    let arr_u32 = cx
        .alloc_type(HirType::Array {
            element: u32_ty,
            length: Some(3),
        })
        .unwrap();
    let td2_sym = cx.intern("OnlyAlias").unwrap();
    let td2 = cx
        .alloc(
            HirNode::TypeAlias {
                name: td2_sym,
                ty: i32_ty,
            },
            s,
        )
        .unwrap();
    let td2_as_val = cx.alloc(HirNode::Name(td2_sym), s).unwrap();
    let v_t1 = alloc_var(&mut cx, "t1", ptr_u32, None, s);
    let v_t2 = alloc_var(&mut cx, "t2", arr_3, None, s);
    let v_t3 = alloc_var(&mut cx, "t3", arr_4, None, s);
    let v_t3b = alloc_var(&mut cx, "t3b", arr_u32, None, s);
    let v_t4 = alloc_var(&mut cx, "t4", fn_b, None, s);
    let v_t5 = alloc_var(&mut cx, "t5", fn_c, None, s);
    let v_t6 = alloc_var(&mut cx, "t6", fn_d, None, s);
    let v_t7 = alloc_var(&mut cx, "t7", fn_v, None, s);
    let v_t8 = alloc_var(&mut cx, "t8", f32_ty, None, s);
    let v_t9 = alloc_var(&mut cx, "t9", f64_ty, None, s);

    let mut body_items = vec![
        p_var, u32_var, arr_init, td2, v_t1, v_t2, v_t3, v_t3b, v_t4, v_t5, v_t6, v_t7, v_t8, v_t9,
    ];
    for expr in [
        td2_as_val,
        f64_plus_f32,
        ptr_plus_ptr,
        ptr_minus_f,
        int_plus_f,
        tern_else_void,
        u32_plus_i32,
    ] {
        body_items.push(cx.alloc(HirNode::ExprStmt(Some(expr)), s).unwrap());
    }
    body_items.push(non_expr_in_expr_stmt);
    let body = cx.alloc(HirNode::Block(body_items), s).unwrap();
    let edge_fn_sym = cx.intern("edges").unwrap();
    let edge_fn = cx
        .alloc(
            HirNode::Function {
                name: edge_fn_sym,
                params: vec![],
                ret: void_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            s,
        )
        .unwrap();

    let module = cx
        .alloc(
            HirNode::Module(vec![
                top_if,
                top_for,
                top_sw,
                top_lbl,
                top_goto,
                top_ret,
                g1,
                g2,
                vf_def,
                vf_proto_after,
                enum_const,
                edge_fn,
            ]),
            s,
        )
        .unwrap();
    cx.set_root(module);

    let res = resolve(&cx).unwrap();
    assert!(res.has_errors());

    let r_ptr_i32 = res.resolved_hir_type(ptr_i32).unwrap();
    let r_ptr_u32 = res.resolved_hir_type(ptr_u32).unwrap();
    let r_arr_3 = res.resolved_hir_type(arr_3).unwrap();
    let r_arr_4 = res.resolved_hir_type(arr_4).unwrap();
    let r_arr_u32 = res.resolved_hir_type(arr_u32).unwrap();
    let r_arr_u = res.resolved_hir_type(arr_u).unwrap();
    let r_fn_a = res.resolved_hir_type(fn_a).unwrap();
    let r_fn_b = res.resolved_hir_type(fn_b).unwrap();
    let r_fn_c = res.resolved_hir_type(fn_c).unwrap();
    let r_fn_d = res.resolved_hir_type(fn_d).unwrap();
    let r_fn_v = res.resolved_hir_type(fn_v).unwrap();
    assert!(!res.types_compatible(r_ptr_i32, r_ptr_u32));
    assert!(!res.types_compatible(r_arr_3, r_arr_4));
    assert!(!res.types_compatible(r_arr_3, r_arr_u32));
    assert!(res.types_compatible(r_arr_3, r_arr_u));
    assert!(res.types_compatible(r_arr_3, r_arr_3));
    assert!(!res.types_compatible(r_fn_a, r_fn_b));
    assert!(!res.types_compatible(r_fn_a, r_fn_c));
    assert!(!res.types_compatible(r_fn_a, r_fn_d));
    assert!(!res.types_compatible(r_fn_a, r_fn_v));
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "verifies all HirSema audit fixes: qualifiers, self-ref vars, void params, return, switch, array init, unsigned const eval"
)]
fn sema_audit_regressions() {
    let mut cx = HirContext::new();
    let s = make_span();
    let void_t = cx.alloc_type(HirType::Void).unwrap();
    let i8_t = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W8,
        })
        .unwrap();
    let i32_t = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let u32_t = cx
        .alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
        .unwrap();
    let const_q = Qualifiers {
        is_const: true,
        ..Qualifiers::default()
    };
    let vol_q = Qualifiers {
        is_volatile: true,
        ..Qualifiers::default()
    };
    let const_i32 = cx
        .alloc_type(HirType::Qualified {
            inner: i32_t,
            qualifiers: const_q,
        })
        .unwrap();
    let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
    let ptr_const_i32 = cx.alloc_type(HirType::Pointer(const_i32)).unwrap();
    let const_ptr_i32 = cx
        .alloc_type(HirType::Qualified {
            inner: ptr_i32,
            qualifiers: const_q,
        })
        .unwrap();
    let ptr_void = cx.alloc_type(HirType::Pointer(void_t)).unwrap();

    // 1. typedef void V; int f(V); and fn ptr type fn(void) -> i32
    let sym_v = cx.intern("V").unwrap();
    let td_v = cx
        .alloc(
            HirNode::TypeAlias {
                name: sym_v,
                ty: void_t,
            },
            s,
        )
        .unwrap();
    let named_v = cx.alloc_type(HirType::Named(sym_v)).unwrap();
    let sym_fv = cx.intern("fn_void_param").unwrap();
    let fn_void_param = cx
        .alloc(
            HirNode::Function {
                name: sym_fv,
                params: vec![Param {
                    name: None,
                    ty: named_v,
                }],
                ret: i32_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();
    let fn_ty_void = cx
        .alloc_type(HirType::Function {
            params: vec![named_v],
            ret: i32_t,
            variadic: false,
        })
        .unwrap();
    let ptr_fn_void = cx.alloc_type(HirType::Pointer(fn_ty_void)).unwrap();
    let sym_fpv = cx.intern("fp_void").unwrap();
    let var_fpv = cx
        .alloc(
            HirNode::Var {
                name: sym_fpv,
                ty: ptr_fn_void,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    // 2. extern int arr[]; int arr[4]; completing incomplete global array
    let arr_unsized = cx
        .alloc_type(HirType::Array {
            element: i32_t,
            length: None,
        })
        .unwrap();
    let arr_4 = cx
        .alloc_type(HirType::Array {
            element: i32_t,
            length: Some(4),
        })
        .unwrap();
    let sym_arr = cx.intern("ext_arr").unwrap();
    let ext_arr = cx
        .alloc(
            HirNode::Var {
                name: sym_arr,
                ty: arr_unsized,
                flags: DeclFlags {
                    storage: Some(StorageClass::Extern),
                    ..DeclFlags::default()
                },
                init: None,
            },
            s,
        )
        .unwrap();
    let def_arr = cx
        .alloc(
            HirNode::Var {
                name: sym_arr,
                ty: arr_4,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    // 3. Array length inference: braced string literal, brace elision, nested designators
    let arr_ch_u = cx
        .alloc_type(HirType::Array {
            element: i8_t,
            length: None,
        })
        .unwrap();
    let hello_s = cx.intern("hello").unwrap();
    let hello_lit = cx.alloc(HirNode::StringLiteral(hello_s), s).unwrap();
    let sym_bstr = cx.intern("braced_str").unwrap();
    let var_bstr = cx
        .alloc(
            HirNode::Var {
                name: sym_bstr,
                ty: arr_ch_u,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(hello_lit),
                }])),
            },
            s,
        )
        .unwrap();
    let arr_2 = cx
        .alloc_type(HirType::Array {
            element: i32_t,
            length: Some(2),
        })
        .unwrap();
    let arr_u_2 = cx
        .alloc_type(HirType::Array {
            element: arr_2,
            length: None,
        })
        .unwrap();
    let i1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let i2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
    let i3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
    let i4 = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
    let sym_elide = cx.intern("elided_2d").unwrap();
    let var_elide = cx
        .alloc(
            HirNode::Var {
                name: sym_elide,
                ty: arr_u_2,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i1),
                    },
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i2),
                    },
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i3),
                    },
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i4),
                    },
                ])),
            },
            s,
        )
        .unwrap();
    let iz0a = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
    let iz0b = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
    let sym_nd = cx.intern("nested_desig_2d").unwrap();
    let var_nd = cx
        .alloc(
            HirNode::Var {
                name: sym_nd,
                ty: arr_u_2,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![
                    InitEntry {
                        designators: vec![Designator::Index(iz0a), Designator::Index(iz0b)],
                        value: HirInit::Expr(i1),
                    },
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i2),
                    },
                ])),
            },
            s,
        )
        .unwrap();

    // 3b. Byte-array init variants & 2D list entry to cover every infer_array_length branch
    let n_ch_a = cx.intern("ch_a").unwrap();
    let var_ch_a = cx
        .alloc(
            HirNode::Var {
                name: n_ch_a,
                ty: arr_ch_u,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(i1),
                }])),
            },
            s,
        )
        .unwrap();
    let n_ch_b = cx.intern("ch_b").unwrap();
    let var_ch_b = cx
        .alloc(
            HirNode::Var {
                name: n_ch_b,
                ty: arr_ch_u,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: vec![Designator::Index(iz0a)],
                    value: HirInit::Expr(hello_lit),
                }])),
            },
            s,
        )
        .unwrap();
    let n_ch_c = cx.intern("ch_c").unwrap();
    let var_ch_c = cx
        .alloc(
            HirNode::Var {
                name: n_ch_c,
                ty: arr_ch_u,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i1),
                    }]),
                }])),
            },
            s,
        )
        .unwrap();
    let n_ch_d = cx.intern("ch_d").unwrap();
    let var_ch_d = cx
        .alloc(
            HirNode::Var {
                name: n_ch_d,
                ty: arr_ch_u,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![
                    InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i1),
                    },
                    InitEntry {
                        designators: vec![Designator::Field(sym_v)],
                        value: HirInit::Expr(i2),
                    },
                ])),
            },
            s,
        )
        .unwrap();
    let n_2d_list = cx.intern("arr_2d_list").unwrap();
    let var_2d_list = cx
        .alloc(
            HirNode::Var {
                name: n_2d_list,
                ty: arr_u_2,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(i1),
                    }]),
                }])),
            },
            s,
        )
        .unwrap();

    // 4. Qualified array decay: const (int[4]) decays to pointer to const int
    let const_arr_4 = cx
        .alloc_type(HirType::Qualified {
            inner: arr_4,
            qualifiers: const_q,
        })
        .unwrap();
    let sym_ca = cx.intern("const_arr").unwrap();
    let var_ca = cx
        .alloc(
            HirNode::Var {
                name: sym_ca,
                ty: const_arr_4,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    // 5. Volatile struct member qualifier propagation (. and ->)
    let sym_s = cx.intern("VS").unwrap();
    let sym_f = cx.intern("f").unwrap();
    let rec_vs = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(sym_s),
                fields: vec![Field {
                    name: Some(sym_f),
                    ty: i32_t,
                    bit_width: None,
                }],
            },
            s,
        )
        .unwrap();
    let tag_vs = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(sym_s),
        })
        .unwrap();
    let vol_vs = cx
        .alloc_type(HirType::Qualified {
            inner: tag_vs,
            qualifiers: vol_q,
        })
        .unwrap();
    let ptr_vol_vs = cx.alloc_type(HirType::Pointer(vol_vs)).unwrap();

    // 6. Unsigned constant evaluation in enum variants
    let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
    let u0 = cx
        .alloc(
            HirNode::Cast {
                ty: u32_t,
                operand: z0,
            },
            s,
        )
        .unwrap();
    let bitnot_u0 = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::BitNot,
                operand: u0,
            },
            s,
        )
        .unwrap();
    let sh1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let e_shr = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Shr,
                lhs: bitnot_u0,
                rhs: sh1,
            },
            s,
        )
        .unwrap();
    let u1_raw = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
    let u1 = cx
        .alloc(
            HirNode::Cast {
                ty: u32_t,
                operand: u1_raw,
            },
            s,
        )
        .unwrap();
    let neg_u1 = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::Neg,
                operand: u1,
            },
            s,
        )
        .unwrap();
    let e_ugt = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Gt,
                lhs: neg_u1,
                rhs: z0,
            },
            s,
        )
        .unwrap();
    let umax = cx.alloc(HirNode::IntLiteral(0xFFFF_FFFF), s).unwrap();
    let umax_c = cx
        .alloc(
            HirNode::Cast {
                ty: u32_t,
                operand: umax,
            },
            s,
        )
        .unwrap();
    let e_wrap = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Add,
                lhs: umax_c,
                rhs: u1,
            },
            s,
        )
        .unwrap();
    let u2_raw = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
    let u2 = cx
        .alloc(
            HirNode::Cast {
                ty: u32_t,
                operand: u2_raw,
            },
            s,
        )
        .unwrap();
    let e_udiv = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Div,
                lhs: neg_u1,
                rhs: u2,
            },
            s,
        )
        .unwrap();
    let e_urem = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Rem,
                lhs: neg_u1,
                rhs: u2,
            },
            s,
        )
        .unwrap();
    let e_ult = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Lt,
                lhs: u1,
                rhs: neg_u1,
            },
            s,
        )
        .unwrap();
    let e_ule = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Le,
                lhs: u1,
                rhs: neg_u1,
            },
            s,
        )
        .unwrap();
    let e_uge = cx
        .alloc(
            HirNode::Binary {
                op: BinaryOp::Ge,
                lhs: neg_u1,
                rhs: u1,
            },
            s,
        )
        .unwrap();
    let eu_names = [
        ("EU_SHR", e_shr),
        ("EU_UGT", e_ugt),
        ("EU_WRAP", e_wrap),
        ("EU_UDIV", e_udiv),
        ("EU_UREM", e_urem),
        ("EU_ULT", e_ult),
        ("EU_ULE", e_ule),
        ("EU_UGE", e_uge),
    ];
    let mut eu_variants = Vec::new();
    for (nm, val) in eu_names {
        let sym = cx.intern(nm).unwrap();
        eu_variants.push(EnumVariant {
            name: sym,
            value: Some(val),
        });
    }
    let enum_u = cx
        .alloc(
            HirNode::Enumeration {
                tag: None,
                variants: eu_variants,
            },
            s,
        )
        .unwrap();

    // 7. Function testing: self-ref local `void *p = &p;`, local extern (existing + new),
    //    local fn proto binding to file scope, volatile member . & ->, const array decay,
    //    reused HirTypeId across shadowing typedefs, switch on i8 with -1 and 255.
    let sym_p = cx.intern("self_p").unwrap();
    let ref_p = cx.alloc(HirNode::Name(sym_p), s).unwrap();
    let addr_p = cx
        .alloc(
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand: ref_p,
            },
            s,
        )
        .unwrap();
    let var_self_p = cx
        .alloc(
            HirNode::Var {
                name: sym_p,
                ty: ptr_void,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(addr_p)),
            },
            s,
        )
        .unwrap();
    let loc_ext_existing = cx
        .alloc(
            HirNode::Var {
                name: sym_arr,
                ty: arr_4,
                flags: DeclFlags {
                    storage: Some(StorageClass::Extern),
                    ..DeclFlags::default()
                },
                init: None,
            },
            s,
        )
        .unwrap();
    let sym_new_ext = cx.intern("brand_new_ext").unwrap();
    let loc_ext_new = cx
        .alloc(
            HirNode::Var {
                name: sym_new_ext,
                ty: i32_t,
                flags: DeclFlags {
                    storage: Some(StorageClass::Extern),
                    ..DeclFlags::default()
                },
                init: None,
            },
            s,
        )
        .unwrap();
    let sym_loc_fn = cx.intern("local_proto_fn").unwrap();
    let loc_fn_decl = cx
        .alloc(
            HirNode::Function {
                name: sym_loc_fn,
                params: Vec::new(),
                ret: i32_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();
    let loc_fn_decl2 = cx
        .alloc(
            HirNode::Function {
                name: sym_fv,
                params: Vec::new(),
                ret: i32_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: None,
            },
            s,
        )
        .unwrap();

    // Volatile member accesses
    let sym_vs_val = cx.intern("vsv").unwrap();
    let sym_vs_ptr = cx.intern("vsp").unwrap();
    let ref_vsv = cx.alloc(HirNode::Name(sym_vs_val), s).unwrap();
    let mem_dot = cx
        .alloc(
            HirNode::Member {
                base: ref_vsv,
                field: sym_f,
                arrow: false,
            },
            s,
        )
        .unwrap();
    let ref_vsp = cx.alloc(HirNode::Name(sym_vs_ptr), s).unwrap();
    let mem_arr = cx
        .alloc(
            HirNode::Member {
                base: ref_vsp,
                field: sym_f,
                arrow: true,
            },
            s,
        )
        .unwrap();
    let es_dot = cx.alloc(HirNode::ExprStmt(Some(mem_dot)), s).unwrap();
    let es_arr = cx.alloc(HirNode::ExprStmt(Some(mem_arr)), s).unwrap();

    // _Generic testing const int* vs int* and const array decay
    let ref_ca = cx.alloc(HirNode::Name(sym_ca), s).unwrap();
    let gen_e = cx
        .alloc(
            HirNode::GenericSelection {
                controlling: ref_ca,
                associations: vec![
                    GenericAssociation {
                        ty: Some(ptr_i32),
                        expr: i1,
                    },
                    GenericAssociation {
                        ty: Some(ptr_const_i32),
                        expr: i2,
                    },
                ],
                selected: None,
            },
            s,
        )
        .unwrap();
    let es_gen = cx.alloc(HirNode::ExprStmt(Some(gen_e)), s).unwrap();

    // Reused HirTypeId across shadowing typedef scopes
    let sym_t = cx.intern("T").unwrap();
    let named_t = cx.alloc_type(HirType::Named(sym_t)).unwrap();
    let td_t_outer = cx
        .alloc(
            HirNode::TypeAlias {
                name: sym_t,
                ty: i32_t,
            },
            s,
        )
        .unwrap();
    let sz_outer = cx.alloc(HirNode::SizeofType(named_t), s).unwrap();
    let es_sz_outer = cx.alloc(HirNode::ExprStmt(Some(sz_outer)), s).unwrap();
    let td_t_inner = cx
        .alloc(
            HirNode::TypeAlias {
                name: sym_t,
                ty: i8_t,
            },
            s,
        )
        .unwrap();
    let sz_inner = cx.alloc(HirNode::SizeofType(named_t), s).unwrap();
    let es_sz_inner = cx.alloc(HirNode::ExprStmt(Some(sz_inner)), s).unwrap();
    let inner_blk = cx
        .alloc(HirNode::Block(vec![td_t_inner, es_sz_inner]), s)
        .unwrap();

    // Switch on signed char (i8) with case -1 and case 255 (valid in C due to integer promotion)
    let sym_ch = cx.intern("ch").unwrap();
    let ref_ch = cx.alloc(HirNode::Name(sym_ch), s).unwrap();
    let cm1 = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
    let c255 = cx.alloc(HirNode::IntLiteral(255), s).unwrap();
    let brk = cx.alloc(HirNode::Break, s).unwrap();
    let case_m1 = cx
        .alloc(
            HirNode::Case {
                value: cm1,
                body: brk,
            },
            s,
        )
        .unwrap();
    let case_255 = cx
        .alloc(
            HirNode::Case {
                value: c255,
                body: brk,
            },
            s,
        )
        .unwrap();
    let sw_body = cx
        .alloc(HirNode::Block(vec![case_m1, case_255]), s)
        .unwrap();
    let sw_node = cx
        .alloc(
            HirNode::Switch {
                scrutinee: ref_ch,
                body: sw_body,
            },
            s,
        )
        .unwrap();

    let ret0 = cx.alloc(HirNode::Return(Some(z0)), s).unwrap();
    let fn_body = cx
        .alloc(
            HirNode::Block(vec![
                var_self_p,
                loc_ext_existing,
                loc_ext_new,
                loc_fn_decl,
                loc_fn_decl2,
                es_dot,
                es_arr,
                es_gen,
                td_t_outer,
                es_sz_outer,
                inner_blk,
                sw_node,
                ret0,
            ]),
            s,
        )
        .unwrap();
    let sym_test_fn = cx.intern("test_fn").unwrap();
    let test_fn = cx
        .alloc(
            HirNode::Function {
                name: sym_test_fn,
                params: vec![
                    Param {
                        name: Some(sym_vs_val),
                        ty: vol_vs,
                    },
                    Param {
                        name: Some(sym_vs_ptr),
                        ty: ptr_vol_vs,
                    },
                    Param {
                        name: Some(sym_ch),
                        ty: i8_t,
                    },
                ],
                ret: i32_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(fn_body),
            },
            s,
        )
        .unwrap();

    // Global var referencing const_ptr_i32 to test top-level vs pointee qualifiers
    let sym_g_cp = cx.intern("g_cp").unwrap();
    let var_cp = cx
        .alloc(
            HirNode::Var {
                name: sym_g_cp,
                ty: const_ptr_i32,
                flags: DeclFlags::default(),
                init: None,
            },
            s,
        )
        .unwrap();

    let root = cx
        .alloc(
            HirNode::Module(vec![
                td_v,
                fn_void_param,
                var_fpv,
                ext_arr,
                def_arr,
                var_bstr,
                var_ch_a,
                var_ch_c,
                var_2d_list,
                var_elide,
                var_nd,
                var_ca,
                rec_vs,
                enum_u,
                var_cp,
                test_fn,
            ]),
            s,
        )
        .unwrap();
    cx.set_root(root);

    let res = resolve(&cx).unwrap();
    assert!(
        !res.has_errors(),
        "unexpected errors: {:?}",
        res.diagnostics()
    );

    // Designated string-literal element on a static `char[]` initializes `char` with a pointer
    // address, so it is diagnosed as non-constant while still inferring length 1.
    let bad_ch_b_root = cx.alloc(HirNode::Module(vec![var_ch_b]), s).unwrap();
    cx.set_root(bad_ch_b_root);
    let bad_ch_b_res = resolve(&cx).unwrap();
    assert!(
        bad_ch_b_res
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("not a constant expression")),
        "expected non-constant initializer error for `char ch_b[] = {{ [0] = \"hello\" }}`, got: {:?}",
        bad_ch_b_res.diagnostics()
    );
    assert!(matches!(
        bad_ch_b_res.ty(bad_ch_b_res.node_type(var_ch_b).unwrap()),
        ResolvedType::Array {
            length: Some(1),
            ..
        }
    ));

    // Invalid field designator on an unsized char array is diagnosed while still inferring length.
    let bad_root = cx.alloc(HirNode::Module(vec![var_ch_d]), s).unwrap();
    cx.set_root(bad_root);
    let bad_res = resolve(&cx).unwrap();
    assert!(
        bad_res
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("field designator")),
        "expected field designator error, got: {:?}",
        bad_res.diagnostics()
    );
    cx.set_root(root);

    // Verify types_compatible preserves pointee qualifiers while ignoring top-level qualifiers
    let r_ptr = res.resolved_hir_type(ptr_i32).unwrap();
    let r_cptr = res.resolved_hir_type(const_ptr_i32).unwrap();
    let r_ptrc = res.resolved_hir_type(ptr_const_i32).unwrap();
    assert!(res.types_compatible(r_ptr, r_cptr));
    assert!(!res.types_compatible(r_ptr, r_ptrc));

    // Verify typedef void param normalized to 0 params
    let fv_sym = res.resolution(fn_void_param).unwrap();
    assert!(matches!(
        res.ty(res.symbol(fv_sym).ty),
        ResolvedType::Function { params, .. } if params.is_empty()
    ));
    let fpv_sym = res.resolution(var_fpv).unwrap();
    if let ResolvedType::Pointer(inner) = *res.ty(res.symbol(fpv_sym).ty) {
        assert!(matches!(
            res.ty(inner),
            ResolvedType::Function { params, .. } if params.is_empty()
        ));
    }

    // Verify extern int arr[]; int arr[4]; completed the symbol's array length
    let arr_sym = res.resolution(ext_arr).unwrap();
    assert_eq!(res.resolution(def_arr), Some(arr_sym));
    assert_eq!(res.resolution(loc_ext_existing), Some(arr_sym));
    assert!(matches!(
        res.ty(res.symbol(arr_sym).ty),
        ResolvedType::Array {
            length: Some(4),
            ..
        }
    ));

    // Verify array length inference fixes
    assert!(matches!(
        res.ty(res.node_type(var_bstr).unwrap()),
        ResolvedType::Array {
            length: Some(6),
            ..
        }
    ));
    assert!(matches!(
        res.ty(res.node_type(var_elide).unwrap()),
        ResolvedType::Array {
            length: Some(2),
            ..
        }
    ));
    assert!(matches!(
        res.ty(res.node_type(var_nd).unwrap()),
        ResolvedType::Array {
            length: Some(1),
            ..
        }
    ));

    // Verify volatile propagated onto struct member . and ->
    assert!(res.qualifiers(res.node_type(mem_dot).unwrap()).is_volatile);
    assert!(res.qualifiers(res.node_type(mem_arr).unwrap()).is_volatile);

    // Verify const array decayed to pointer to const int -> selected association 1 (`const int *`)
    assert_eq!(res.generic_selection(gen_e), Some(1));

    // Verify scope-specific target_type for reused HirTypeId
    assert!(matches!(
        res.ty(res.target_type(sz_outer).unwrap()),
        ResolvedType::Int {
            width: IntWidth::W32,
            ..
        }
    ));
    assert!(matches!(
        res.ty(res.target_type(sz_inner).unwrap()),
        ResolvedType::Int {
            width: IntWidth::W8,
            ..
        }
    ));

    // Verify unsigned constant evaluation
    assert_eq!(res.const_value(e_shr), Some(0x7FFF_FFFF));
    assert_eq!(res.const_value(e_ugt), Some(1));
    assert_eq!(res.const_value(e_wrap), Some(0));
    assert_eq!(res.const_value(e_udiv), Some(0x7FFF_FFFF));
    assert_eq!(res.const_value(e_urem), Some(1));
    assert_eq!(res.const_value(e_ult), Some(1));
    assert_eq!(res.const_value(e_ule), Some(1));
    assert_eq!(res.const_value(e_uge), Some(1));

    // 8. Non-void function with bare `return;` produces semantic error
    let mut cx2 = HirContext::new();
    let i32_t2 = cx2
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let ret_none = cx2.alloc(HirNode::Return(None), s).unwrap();
    let blk2 = cx2.alloc(HirNode::Block(vec![ret_none]), s).unwrap();
    let sym_bad_fn = cx2.intern("missing_ret_val").unwrap();
    let bad_fn = cx2
        .alloc(
            HirNode::Function {
                name: sym_bad_fn,
                params: Vec::new(),
                ret: i32_t2,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(blk2),
            },
            s,
        )
        .unwrap();
    let sym_missing_ty = cx2.intern("MissingTy").unwrap();
    let missing_ty = cx2.alloc_type(HirType::Named(sym_missing_ty)).unwrap();
    let ret_none2 = cx2.alloc(HirNode::Return(None), s).unwrap();
    let blk3 = cx2.alloc(HirNode::Block(vec![ret_none2]), s).unwrap();
    let sym_err_fn = cx2.intern("err_ret_fn").unwrap();
    let err_fn = cx2
        .alloc(
            HirNode::Function {
                name: sym_err_fn,
                params: Vec::new(),
                ret: missing_ty,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(blk3),
            },
            s,
        )
        .unwrap();
    let root2 = cx2.alloc(HirNode::Module(vec![bad_fn, err_fn]), s).unwrap();
    cx2.set_root(root2);
    let res2 = resolve(&cx2).unwrap();
    assert!(res2.has_errors());
    assert!(res2.diagnostics().iter().any(|d| {
        d.message()
            .contains("non-void function must return a value")
    }));
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "covers review regressions for layout-aware sema, for-init scopes, short-circuit const eval, array length exprs, and recursive records"
)]
fn review_regressions_layout_scopes_const_eval_and_records() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();

    // 1. ResolveLayout pointer widths (1, 2, 4, 8) select size_t & ptrdiff_t widths and evaluate
    //    sizeof/alignof across void, bool, ints, floats (32/64/128), pointers, enums, arrays,
    //    structs (with bit-fields, zero-width bit-fields, unnamed bit-fields, unit boundary),
    //    unions (with bit-fields), and error/incomplete types.
    for (ptr_bytes, expected_width) in [
        (1_u8, IntWidth::W8),
        (2, IntWidth::W16),
        (4, IntWidth::W32),
        (8, IntWidth::W64),
    ] {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let i8_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let bool_t = cx.alloc_type(HirType::Bool).unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let f128_t = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let arr_2 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(2),
            })
            .unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();

        let stag = cx.intern("S").unwrap();
        let f_a = cx.intern("a").unwrap();
        let f_b = cx.intern("b").unwrap();
        let f_c = cx.intern("c").unwrap();
        let f_d = cx.intern("d").unwrap();
        let bw1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let bw0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let bw30 = cx.alloc(HirNode::IntLiteral(30), s).unwrap();
        let bw5 = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let bw3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let s_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(stag),
                    fields: vec![
                        Field {
                            name: Some(f_a),
                            ty: i32_t,
                            bit_width: Some(bw1),
                        },
                        Field {
                            name: Some(f_b),
                            ty: i32_t,
                            bit_width: Some(bw30),
                        },
                        Field {
                            name: None,
                            ty: i32_t,
                            bit_width: Some(bw5),
                        },
                        Field {
                            name: None,
                            ty: i32_t,
                            bit_width: Some(bw0),
                        },
                        Field {
                            name: Some(f_c),
                            ty: i8_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(f_d),
                            ty: f64_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(stag),
            })
            .unwrap();

        let utag = cx.intern("U").unwrap();
        let u_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(utag),
                    fields: vec![
                        Field {
                            name: Some(f_a),
                            ty: f64_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(f_b),
                            ty: i32_t,
                            bit_width: Some(bw3),
                        },
                        Field {
                            name: None,
                            ty: i32_t,
                            bit_width: Some(bw3),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let u_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(utag),
            })
            .unwrap();

        let etag = cx.intern("E").unwrap();
        let e_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(etag),
            })
            .unwrap();

        let sz_ptr = cx.alloc(HirNode::SizeofType(ptr_i32), s).unwrap();
        let sz_sz = cx.alloc(HirNode::SizeofExpr(sz_ptr), s).unwrap();
        let al_f128 = cx.alloc(HirNode::AlignofType(f128_t), s).unwrap();
        let lit0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let al_expr = cx.alloc(HirNode::AlignofExpr(lit0), s).unwrap();
        let sz_bool = cx.alloc(HirNode::SizeofType(bool_t), s).unwrap();
        let sz_arr = cx.alloc(HirNode::SizeofType(arr_2), s).unwrap();
        let sz_s = cx.alloc(HirNode::SizeofType(s_ty), s).unwrap();
        let sz_u = cx.alloc(HirNode::SizeofType(u_ty), s).unwrap();
        let sz_e = cx.alloc(HirNode::SizeofType(e_ty), s).unwrap();
        // Short-circuit logical constants: 0 && (1/0), 1 && 2, 1 || (1/0), 0 || 2
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let div0 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Div,
                    lhs: one,
                    rhs: lit0,
                },
                s,
            )
            .unwrap();
        let sc_and_f = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs: lit0,
                    rhs: div0,
                },
                s,
            )
            .unwrap();
        let sc_and_t = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs: one,
                    rhs: two,
                },
                s,
            )
            .unwrap();
        let sc_or_t = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalOr,
                    lhs: one,
                    rhs: div0,
                },
                s,
            )
            .unwrap();
        let sc_or_f = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalOr,
                    lhs: lit0,
                    rhs: two,
                },
                s,
            )
            .unwrap();

        let v_names = [
            ("V_PTR", sz_ptr),
            ("V_SZ", sz_sz),
            ("V_AL128", al_f128),
            ("V_ALEXPR", al_expr),
            ("V_BOOL", sz_bool),
            ("V_ARR", sz_arr),
            ("V_S", sz_s),
            ("V_U", sz_u),
            ("V_ANDF", sc_and_f),
            ("V_ANDT", sc_and_t),
            ("V_ORT", sc_or_t),
            ("V_ORF", sc_or_f),
        ];
        let mut variants = Vec::new();
        for (nm, val_node) in v_names {
            let vsym = cx.intern(nm).unwrap();
            variants.push(EnumVariant {
                name: vsym,
                value: Some(val_node),
            });
        }
        let enum_decl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(etag),
                    variants,
                },
                s,
            )
            .unwrap();
        let ve_sym = cx.intern("V_E").unwrap();
        let enum_sz_decl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: ve_sym,
                        value: Some(sz_e),
                    }],
                },
                s,
            )
            .unwrap();

        // Array with constant expression bound `2 + 2` and explicit unsigned literal type
        let c2a = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        cx.set_int_literal_type(c2a, false, IntWidth::W32);
        let c2b = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let bound_expr = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: c2a,
                    rhs: c2b,
                },
                s,
            )
            .unwrap();
        let arr_expr_ty = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_expr_ty, bound_expr);
        let arr_var = alloc_var(&mut cx, "arr4", arr_expr_ty, None, s);

        // Multi-declarator `for` loop (`Block` init stays in loop scope!) + ptr-ptr diff type
        let init_i = alloc_var(&mut cx, "i", i32_t, Some(HirInit::Expr(lit0)), s);
        let init_j = alloc_var(&mut cx, "j", i32_t, Some(HirInit::Expr(lit0)), s);
        let init_blk = cx.alloc(HirNode::Block(vec![init_i, init_j]), s).unwrap();
        let cond_i = alloc_name(&mut cx, "i", s);
        let step_j = alloc_name(&mut cx, "j", s);
        let body_i = alloc_name(&mut cx, "i", s);
        let body_stmt = cx.alloc(HirNode::ExprStmt(Some(body_i)), s).unwrap();
        let for_stmt = cx
            .alloc(
                HirNode::For {
                    init: Some(init_blk),
                    cond: Some(cond_i),
                    step: Some(step_j),
                    body: body_stmt,
                },
                s,
            )
            .unwrap();
        let pv = alloc_var(&mut cx, "p", ptr_i32, None, s);
        let p1 = alloc_name(&mut cx, "p", s);
        let p2 = alloc_name(&mut cx, "p", s);
        let pdiff = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: p1,
                    rhs: p2,
                },
                s,
            )
            .unwrap();
        let pdiff_stmt = cx.alloc(HirNode::ExprStmt(Some(pdiff)), s).unwrap();
        let fn_body = cx
            .alloc(HirNode::Block(vec![for_stmt, pv, pdiff_stmt]), s)
            .unwrap();
        let fn_sym = cx.intern("f").unwrap();
        let fn_decl = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(fn_body),
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![
                    s_rec,
                    u_rec,
                    enum_decl,
                    enum_sz_decl,
                    arr_var,
                    fn_decl,
                ]),
                s,
            )
            .unwrap();
        cx.set_root(root);

        let rl = ResolveLayout {
            pointer_bytes: ptr_bytes,
            pointer_align: ptr_bytes.min(8),
            max_int_align: 8,
            f128_align: 16,
            int_width: IntWidth::W32,
        };
        let res = resolve_with_layout(&cx, Some(rl)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(
            res.ty(res.node_type(sz_ptr).unwrap()),
            &ResolvedType::Int {
                signed: false,
                width: expected_width
            }
        );
        assert_eq!(
            res.ty(res.node_type(pdiff).unwrap()),
            &ResolvedType::Int {
                signed: true,
                width: expected_width
            }
        );
        assert_eq!(res.const_value(sz_ptr), Some(i128::from(ptr_bytes)));
        assert_eq!(res.const_value(sz_sz), Some(i128::from(ptr_bytes)));
        assert_eq!(res.const_value(al_f128), Some(16));
        assert_eq!(res.const_value(al_expr), Some(4));
        assert_eq!(res.const_value(sz_bool), Some(1));
        assert_eq!(res.const_value(sz_arr), Some(8));
        assert_eq!(res.const_value(sz_e), Some(4));
        assert_eq!(res.const_value(sc_and_f), Some(0));
        assert_eq!(res.const_value(sc_and_t), Some(1));
        assert_eq!(res.const_value(sc_or_t), Some(1));
        assert_eq!(res.const_value(sc_or_f), Some(1));
        assert!(matches!(
            res.ty(res.node_type(arr_var).unwrap()),
            ResolvedType::Array {
                length: Some(4),
                ..
            }
        ));
        let _ = arr_unsized;
    }

    // 2. Negative diagnostics: recursive by-value struct, negative array length expr,
    //    sizeof(incomplete struct / unsized array / error type) in enum const.
    let mut cx = HirContext::new();
    let i32_t = cx
        .alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap();
    let rec_tag = cx.intern("SelfRec").unwrap();
    let rec_ty = cx
        .alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(rec_tag),
        })
        .unwrap();
    let arr_rec_ty = cx
        .alloc_type(HirType::Array {
            element: rec_ty,
            length: Some(2),
        })
        .unwrap();
    let f_m = cx.intern("member").unwrap();
    let rec_decl = cx
        .alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(rec_tag),
                fields: vec![Field {
                    name: Some(f_m),
                    ty: arr_rec_ty,
                    bit_width: None,
                }],
            },
            s,
        )
        .unwrap();
    let neg1 = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
    let neg_arr_ty = cx
        .alloc_type(HirType::Array {
            element: i32_t,
            length: None,
        })
        .unwrap();
    cx.set_array_length_expr(neg_arr_ty, neg1);
    let neg_arr = alloc_var(&mut cx, "neg_arr", neg_arr_ty, None, s);

    let miss_sym = cx.intern("MissingT").unwrap();
    let miss_ty = cx.alloc_type(HirType::Named(miss_sym)).unwrap();
    let sz_rec = cx.alloc(HirNode::SizeofType(rec_ty), s).unwrap();
    let sz_miss = cx.alloc(HirNode::SizeofType(miss_ty), s).unwrap();
    let inc_arr = cx
        .alloc_type(HirType::Array {
            element: i32_t,
            length: None,
        })
        .unwrap();
    let sz_inc_arr = cx.alloc(HirNode::SizeofType(inc_arr), s).unwrap();
    let v1 = cx.intern("E1").unwrap();
    let v2 = cx.intern("E2").unwrap();
    let v3 = cx.intern("E3").unwrap();
    let bad_enum = cx
        .alloc(
            HirNode::Enumeration {
                tag: None,
                variants: vec![
                    EnumVariant {
                        name: v1,
                        value: Some(sz_rec),
                    },
                    EnumVariant {
                        name: v2,
                        value: Some(sz_miss),
                    },
                    EnumVariant {
                        name: v3,
                        value: Some(sz_inc_arr),
                    },
                ],
            },
            s,
        )
        .unwrap();
    let root = cx
        .alloc(HirNode::Module(vec![rec_decl, neg_arr, bad_enum]), s)
        .unwrap();
    cx.set_root(root);
    let res = resolve_with_layout(
        &cx,
        Some(ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: IntWidth::W32,
        }),
    )
    .unwrap();
    assert!(res.has_errors());
    assert!(
        res.diagnostics()
            .iter()
            .any(|d| d.message().contains("incomplete record type"))
    );
    assert!(
        res.diagnostics()
            .iter()
            .any(|d| d.message().contains("array size cannot be negative"))
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "covers review batch 2 regressions for AVR16 promotions, array bounds, VLA params, bit-field promotions, and _Generic"
)]
fn review_batch2_avr16_promotions_bounds_vla_params_bitfields_and_generic() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let avr = ResolveLayout {
        pointer_bytes: 2,
        pointer_align: 1,
        max_int_align: 1,
        f128_align: 1,
        int_width: IntWidth::W16,
    };

    // 1. AVR16 integer promotion, enum size, ternary const type, and W8/W16 enum casts.
    {
        let mut cx = HirContext::new();
        let u16_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W16,
            })
            .unwrap();
        let i16_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W16,
            })
            .unwrap();
        let i8_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: one,
                    rhs: two,
                },
                s,
            )
            .unwrap();
        let sz_add = cx.alloc(HirNode::SizeofExpr(add), s).unwrap();

        let umax = cx.alloc(HirNode::IntLiteral(65535), s).unwrap();
        cx.set_int_literal_type(umax, false, IntWidth::W16);
        let uone = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        cx.set_int_literal_type(uone, false, IntWidth::W16);
        let wrap = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: umax,
                    rhs: uone,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let eq0 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: wrap,
                    rhs: zero,
                },
                s,
            )
            .unwrap();

        // Enum on AVR16 has size 2; ternary `1 ? -1 : 0U` converts -1 to u16 (65535)
        let neg1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Neg,
                    operand: one,
                },
                s,
            )
            .unwrap();
        let u0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        cx.set_int_literal_type(u0, false, IntWidth::W16);
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: one,
                    then_expr: neg1,
                    else_expr: u0,
                },
                s,
            )
            .unwrap();
        let e_tag = cx.intern("E").unwrap();
        let ea = cx.intern("EA").unwrap();
        let eb = cx.intern("EB").unwrap();
        let ec = cx.intern("EC").unwrap();
        let ed = cx.intern("ED").unwrap();
        let e_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(e_tag),
            })
            .unwrap();
        let sz_e = cx.alloc(HirNode::SizeofType(e_t), s).unwrap();
        let e_decl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_tag),
                    variants: vec![
                        EnumVariant {
                            name: ea,
                            value: Some(sz_add),
                        },
                        EnumVariant {
                            name: eb,
                            value: Some(eq0),
                        },
                        EnumVariant {
                            name: ec,
                            value: Some(tern),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let e2_decl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: ed,
                        value: Some(sz_e),
                    }],
                },
                s,
            )
            .unwrap();
        // Also cover int_literal_type fallback for values exceeding i16 on AVR16
        let big_i32 = cx.alloc(HirNode::IntLiteral(40000), s).unwrap();
        let cast_e = cx
            .alloc(
                HirNode::Cast {
                    ty: e_t,
                    operand: big_i32,
                },
                s,
            )
            .unwrap();
        let fn_n = cx.intern("f").unwrap();
        let stmt1 = cx.alloc(HirNode::ExprStmt(Some(cast_e)), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(one)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![stmt1, ret]), s).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: fn_n,
                    params: vec![
                        Param {
                            name: None,
                            ty: i8_t,
                        },
                        Param {
                            name: None,
                            ty: u16_t,
                        },
                    ],
                    ret: i16_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![e_decl, e2_decl, func]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(avr)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(res.int_width(), IntWidth::W16);
        assert_eq!(res.const_value(sz_add), Some(2));
        assert_eq!(res.const_value(eq0), Some(1));
        assert_eq!(res.const_value(tern), Some(65535));
        assert_eq!(res.const_value(sz_e), Some(2));
        // EC = 65535 exceeds signed i16::MAX on AVR16, so `enum E` has unsigned 16-bit underlying
        // type (`u16`), while an enum whose variants fit in `int` remains compatible with `i16`.
        assert!(res.types_compatible(
            res.resolved_hir_type(e_t).unwrap(),
            res.resolved_hir_type(u16_t).unwrap()
        ));
        assert!(!res.types_compatible(
            res.resolved_hir_type(e_t).unwrap(),
            res.resolved_hir_type(i16_t).unwrap()
        ));
    }

    // 2. VLA parameter bounds in prototype scope + nested array/struct/union bound inference +
    //    tentative vs authoritative _Generic + bit-field promotions (bool/signed/unsigned/wide).
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let u32_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        let u64_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W64,
            })
            .unwrap();
        let bool_t = cx.alloc_type(HirType::Bool).unwrap();
        let i8_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();

        // int f(int n, int a[n]) { return a[0]; }
        let n_sym = cx.intern("n").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let vla_ty = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(vla_ty, n_ref);
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let idx0 = cx
            .alloc(
                HirNode::Index {
                    base: a_ref,
                    index: z0,
                },
                s,
            )
            .unwrap();
        let ret_a0 = cx.alloc(HirNode::Return(Some(idx0)), s).unwrap();
        let f_body = cx.alloc(HirNode::Block(vec![ret_a0]), s).unwrap();
        let f_fn = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(n_sym),
                            ty: i32_t,
                        },
                        Param {
                            name: Some(a_sym),
                            ty: vla_ty,
                        },
                    ],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f_body),
                },
                s,
            )
            .unwrap();

        // Struct with bit-fields (bool:1, unsigned:3, unsigned:32, unsigned long:40, unnamed:3)
        // + union with unnamed bit-field + empty union + array bound inference cases.
        let s_tag = cx.intern("BF").unwrap();
        let u_tag = cx.intern("UBF").unwrap();
        let eu_tag = cx.intern("EU").unwrap();
        let f_b = cx.intern("b").unwrap();
        let f_a3 = cx.intern("a3").unwrap();
        let f_a32 = cx.intern("a32").unwrap();
        let f_a40 = cx.intern("a40").unwrap();
        let f_u = cx.intern("u").unwrap();
        let w1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let w3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let w32 = cx.alloc(HirNode::IntLiteral(32), s).unwrap();
        let w40 = cx.alloc(HirNode::IntLiteral(40), s).unwrap();
        let bf_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: u32_t,
                            bit_width: Some(w3),
                        },
                        Field {
                            name: Some(f_b),
                            ty: bool_t,
                            bit_width: Some(w1),
                        },
                        Field {
                            name: Some(f_a3),
                            ty: u32_t,
                            bit_width: Some(w3),
                        },
                        Field {
                            name: Some(f_a32),
                            ty: u32_t,
                            bit_width: Some(w32),
                        },
                        Field {
                            name: Some(f_a40),
                            ty: u64_t,
                            bit_width: Some(w40),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let ubf_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: u32_t,
                            bit_width: Some(w3),
                        },
                        Field {
                            name: Some(f_u),
                            ty: u32_t,
                            bit_width: Some(w3),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let eu_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(eu_tag),
                    fields: Vec::new(),
                },
                s,
            )
            .unwrap();
        let bf_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ubf_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(u_tag),
            })
            .unwrap();
        let eu_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(eu_tag),
            })
            .unwrap();

        // char lines[][4] = {"ab", "cd"};
        let char4 = cx
            .alloc_type(HirType::Array {
                element: i8_t,
                length: Some(4),
            })
            .unwrap();
        let lines_t = cx
            .alloc_type(HirType::Array {
                element: char4,
                length: None,
            })
            .unwrap();
        let sab = cx.intern("ab").unwrap();
        let scd = cx.intern("cd").unwrap();
        let e_ab = cx.alloc(HirNode::StringLiteral(sab), s).unwrap();
        let e_cd = cx.alloc(HirNode::StringLiteral(scd), s).unwrap();
        let lines_n = cx.intern("lines").unwrap();
        let lines_v = cx
            .alloc(
                HirNode::Var {
                    name: lines_n,
                    ty: lines_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(e_ab),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(e_cd),
                        },
                    ])),
                },
                s,
            )
            .unwrap();

        // Array of structs, unions, empty union, and designated subobject bound inference.
        let arr_bf_t = cx
            .alloc_type(HirType::Array {
                element: bf_t,
                length: None,
            })
            .unwrap();
        let arr_ubf_t = cx
            .alloc_type(HirType::Array {
                element: ubf_t,
                length: None,
            })
            .unwrap();
        let arr_eu_t = cx
            .alloc_type(HirType::Array {
                element: eu_t,
                length: None,
            })
            .unwrap();
        let n_abf = cx.intern("abf").unwrap();
        let n_aubf = cx.intern("aubf").unwrap();
        let n_aeu = cx.intern("aeu").unwrap();
        let v_abf = cx
            .alloc(
                HirNode::Var {
                    name: n_abf,
                    ty: arr_bf_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Index(z0), Designator::Field(f_a3)],
                            value: HirInit::Expr(w1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(w3),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(w1), Designator::Field(f_b)],
                            value: HirInit::Expr(w1),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let v_aubf = cx
            .alloc(
                HirNode::Var {
                    name: n_aubf,
                    ty: arr_ubf_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(w1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(w3),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let v_aeu = cx
            .alloc(
                HirNode::Var {
                    name: n_aeu,
                    ty: arr_eu_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::List(Vec::new()),
                    }])),
                },
                s,
            )
            .unwrap();

        // Tentative _Generic vs authoritative _Generic + bit-field member promotion expressions
        let g_sym = cx.intern("gbf").unwrap();
        let g_bf = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: bf_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref1 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let m_b = cx
            .alloc(
                HirNode::Member {
                    base: g_ref1,
                    field: f_b,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let g_ref2 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let m_a3 = cx
            .alloc(
                HirNode::Member {
                    base: g_ref2,
                    field: f_a3,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let g_ref3 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let m_a32 = cx
            .alloc(
                HirNode::Member {
                    base: g_ref3,
                    field: f_a32,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let g_ref4 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let m_a40 = cx
            .alloc(
                HirNode::Member {
                    base: g_ref4,
                    field: f_a40,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let p_b = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_b,
                },
                s,
            )
            .unwrap();
        let p_a3 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_a3,
                },
                s,
            )
            .unwrap();
        let p_a32 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_a32,
                },
                s,
            )
            .unwrap();
        let p_a40 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_a40,
                },
                s,
            )
            .unwrap();
        let asn_a3 = cx
            .alloc(
                HirNode::Assign {
                    op: None,
                    target: m_a3,
                    value: w1,
                },
                s,
            )
            .unwrap();
        let p_asn = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: asn_a3,
                },
                s,
            )
            .unwrap();
        let gen_t = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: m_a32,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(u32_t),
                            expr: w1,
                        },
                        GenericAssociation { ty: None, expr: w3 },
                    ],
                    selected: Some(1),
                },
                s,
            )
            .unwrap();
        cx.mark_generic_tentative(gen_t);
        let gen_auth = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: w1,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(i32_t),
                            expr: w1,
                        },
                        GenericAssociation { ty: None, expr: w3 },
                    ],
                    selected: Some(1),
                },
                s,
            )
            .unwrap();

        let h_sym = cx.intern("h").unwrap();
        let stmts = vec![
            cx.alloc(HirNode::ExprStmt(Some(p_b)), s).unwrap(),
            cx.alloc(HirNode::ExprStmt(Some(p_a3)), s).unwrap(),
            cx.alloc(HirNode::ExprStmt(Some(p_a32)), s).unwrap(),
            cx.alloc(HirNode::ExprStmt(Some(p_a40)), s).unwrap(),
            cx.alloc(HirNode::ExprStmt(Some(p_asn)), s).unwrap(),
            cx.alloc(HirNode::ExprStmt(Some(gen_t)), s).unwrap(),
            cx.alloc(HirNode::Return(Some(gen_auth)), s).unwrap(),
        ];
        let h_body = cx.alloc(HirNode::Block(stmts), s).unwrap();
        let h_fn = cx
            .alloc(
                HirNode::Function {
                    name: h_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(h_body),
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![
                    f_fn, bf_rec, ubf_rec, eu_rec, lines_v, v_abf, v_aubf, v_aeu, g_bf, h_fn,
                ]),
                s,
            )
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert!(matches!(
            res.ty(res.node_type(lines_v).unwrap()),
            ResolvedType::Array {
                length: Some(2),
                ..
            }
        ));
        assert!(matches!(
            res.ty(res.node_type(v_abf).unwrap()),
            ResolvedType::Array {
                length: Some(2),
                ..
            }
        ));
        assert!(matches!(
            res.ty(res.node_type(v_aubf).unwrap()),
            ResolvedType::Array {
                length: Some(2),
                ..
            }
        ));
        assert!(matches!(
            res.ty(res.node_type(v_aeu).unwrap()),
            ResolvedType::Array {
                length: Some(1),
                ..
            }
        ));
        assert_eq!(
            res.ty(res.node_type(p_b).unwrap()),
            &ResolvedType::Int {
                signed: true,
                width: IntWidth::W32
            }
        );
        assert_eq!(
            res.ty(res.node_type(p_a3).unwrap()),
            &ResolvedType::Int {
                signed: true,
                width: IntWidth::W32
            }
        );
        assert_eq!(
            res.ty(res.node_type(p_asn).unwrap()),
            &ResolvedType::Int {
                signed: true,
                width: IntWidth::W32
            }
        );
        assert_eq!(
            res.ty(res.node_type(p_a32).unwrap()),
            &ResolvedType::Int {
                signed: false,
                width: IntWidth::W32
            }
        );
        assert_eq!(
            res.ty(res.node_type(p_a40).unwrap()),
            &ResolvedType::Int {
                signed: false,
                width: IntWidth::W64
            }
        );
        assert_eq!(res.generic_selection(gen_t), Some(0));
        // Resolved typed association (`i32`) takes precedence over a frontend-selected `default`.
        assert_eq!(res.generic_selection(gen_auth), Some(0));

        // Additional coverage for sema.rs & sema_analyzer.rs edge cases:
        // - enum vs non-int width compatibility (sema.rs:466 false branch)
        // - backward designator, different-record braceless init, unnamed-only union,
        //   multi-level array/struct/union designators, bad designators, empty/unnamed-only structs,
        //   forward record completion + redefinition, enum/signed-32/unsigned-32/wide bit-field promotion,
        //   and enum constant cast under LP64 and AVR16.
        let mut cx2 = HirContext::new();
        let i32_2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let u32_2 = cx2
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        let i64_2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let bool_2 = cx2.alloc_type(HirType::Bool).unwrap();
        let e_tag = cx2.intern("CovE").unwrap();
        let e_vname = cx2.intern("COV_A").unwrap();
        let e_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(e_tag),
            })
            .unwrap();
        let five = cx2.alloc(HirNode::IntLiteral(5), s).unwrap();
        let cast_e = cx2
            .alloc(
                HirNode::Cast {
                    ty: e_t,
                    operand: five,
                },
                s,
            )
            .unwrap();
        let e_decl = cx2
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_tag),
                    variants: vec![EnumVariant {
                        name: e_vname,
                        value: Some(cast_e),
                    }],
                },
                s,
            )
            .unwrap();

        // Structs & unions for subobject bound inference and bit-field promotion
        let sb_tag = cx2.intern("SB").unwrap();
        let fx = cx2.intern("x").unwrap();
        let fy = cx2.intern("y").unwrap();
        let fz = cx2.intern("z").unwrap();
        let fb = cx2.intern("b").unwrap();
        let fmissing = cx2.intern("nope").unwrap();
        let sb_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(sb_tag),
                    fields: vec![
                        Field {
                            name: Some(fx),
                            ty: i32_2,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fy),
                            ty: i32_2,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let sb_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(sb_tag),
            })
            .unwrap();

        let sa_tag = cx2.intern("SA").unwrap();
        let sa_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(sa_tag),
                    fields: vec![
                        Field {
                            name: Some(fb),
                            ty: sb_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fz),
                            ty: i32_2,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let sa_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(sa_tag),
            })
            .unwrap();

        let uo_tag = cx2.intern("UOnly").unwrap();
        let bw3 = cx2.alloc(HirNode::IntLiteral(3), s).unwrap();
        let uo_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(uo_tag),
                    fields: vec![Field {
                        name: None,
                        ty: u32_2,
                        bit_width: Some(bw3),
                    }],
                },
                s,
            )
            .unwrap();
        let uo_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(uo_tag),
            })
            .unwrap();

        let u2_tag = cx2.intern("U2").unwrap();
        let u2_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u2_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: u32_2,
                            bit_width: Some(bw3),
                        },
                        Field {
                            name: Some(fx),
                            ty: i32_2,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let u2_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(u2_tag),
            })
            .unwrap();

        let emp_tag = cx2.intern("EmptyS").unwrap();
        let emp_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(emp_tag),
                    fields: Vec::new(),
                },
                s,
            )
            .unwrap();
        let emp_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(emp_tag),
            })
            .unwrap();

        let wrap_emp_tag = cx2.intern("WrapEmp").unwrap();
        let wrap_emp_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(wrap_emp_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: u32_2,
                            bit_width: Some(bw3),
                        },
                        Field {
                            name: Some(fb),
                            ty: emp_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fx),
                            ty: i32_2,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let wrap_emp_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(wrap_emp_tag),
            })
            .unwrap();

        // Forward-declared record completed, then redefined (covers existing.complete false & true)
        let fwd_tag = cx2.intern("FwdS").unwrap();
        let fwd_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(fwd_tag),
            })
            .unwrap();
        let fwd_p = cx2.alloc_type(HirType::Pointer(fwd_t)).unwrap();
        let fwd_var_sym = cx2.intern("fwd_p").unwrap();
        let fwd_var = cx2
            .alloc(
                HirNode::Var {
                    name: fwd_var_sym,
                    ty: fwd_p,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let fwd_def1 = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(fwd_tag),
                    fields: vec![Field {
                        name: Some(fx),
                        ty: i32_2,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let fwd_def2 = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(fwd_tag),
                    fields: vec![Field {
                        name: Some(fy),
                        ty: i32_2,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();

        // Bit-field struct with enum, bool, s32, u32, s40
        let bf2_tag = cx2.intern("BF2").unwrap();
        let bw1 = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let bw32 = cx2.alloc(HirNode::IntLiteral(32), s).unwrap();
        let bw40 = cx2.alloc(HirNode::IntLiteral(40), s).unwrap();
        let fe = cx2.intern("fe").unwrap();
        let fs32 = cx2.intern("fs32").unwrap();
        let fu32 = cx2.intern("fu32").unwrap();
        let fs40 = cx2.intern("fs40").unwrap();
        let bf2_decl = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(bf2_tag),
                    fields: vec![
                        Field {
                            name: Some(fe),
                            ty: e_t,
                            bit_width: Some(bw3),
                        },
                        Field {
                            name: Some(fb),
                            ty: bool_2,
                            bit_width: Some(bw1),
                        },
                        Field {
                            name: Some(fs32),
                            ty: i32_2,
                            bit_width: Some(bw32),
                        },
                        Field {
                            name: Some(fu32),
                            ty: u32_2,
                            bit_width: Some(bw32),
                        },
                        Field {
                            name: Some(fs40),
                            ty: i64_2,
                            bit_width: Some(bw40),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let bf2_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(bf2_tag),
            })
            .unwrap();

        // Global SB value for braceless different-record init
        let gb_sym = cx2.intern("g_sb").unwrap();
        let g_sb = cx2
            .alloc(
                HirNode::Var {
                    name: gb_sym,
                    ty: sb_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let gbf2_sym = cx2.intern("g_bf2").unwrap();
        let g_bf2 = cx2
            .alloc(
                HirNode::Var {
                    name: gbf2_sym,
                    ty: bf2_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();

        let n0 = cx2.alloc(HirNode::IntLiteral(0), s).unwrap();
        let n1 = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let n2 = cx2.alloc(HirNode::IntLiteral(2), s).unwrap();
        let n3 = cx2.alloc(HirNode::IntLiteral(3), s).unwrap();

        // Array types for bound inference edge cases
        let inc_i32 = cx2
            .alloc_type(HirType::Array {
                element: i32_2,
                length: None,
            })
            .unwrap();
        let arr2_i32 = cx2
            .alloc_type(HirType::Array {
                element: i32_2,
                length: Some(2),
            })
            .unwrap();
        let arr2x2_i32 = cx2
            .alloc_type(HirType::Array {
                element: arr2_i32,
                length: Some(2),
            })
            .unwrap();
        let inc_2x2 = cx2
            .alloc_type(HirType::Array {
                element: arr2x2_i32,
                length: None,
            })
            .unwrap();
        let inc_2 = cx2
            .alloc_type(HirType::Array {
                element: arr2_i32,
                length: None,
            })
            .unwrap();
        let inc_sa = cx2
            .alloc_type(HirType::Array {
                element: sa_t,
                length: None,
            })
            .unwrap();
        let inc_uo = cx2
            .alloc_type(HirType::Array {
                element: uo_t,
                length: None,
            })
            .unwrap();
        let inc_u2 = cx2
            .alloc_type(HirType::Array {
                element: u2_t,
                length: None,
            })
            .unwrap();
        let arr2_emp = cx2
            .alloc_type(HirType::Array {
                element: emp_t,
                length: Some(2),
            })
            .unwrap();
        let inc_emp2 = cx2
            .alloc_type(HirType::Array {
                element: arr2_emp,
                length: None,
            })
            .unwrap();
        let inc_wrap_emp = cx2
            .alloc_type(HirType::Array {
                element: wrap_emp_t,
                length: None,
            })
            .unwrap();

        // 1) Backward designator: int a[] = { [3]=1, [0]=2, 3 };
        let sym_v_back = cx2.intern("v_back").unwrap();
        let v_back = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_back,
                    ty: inc_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Index(n3)],
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n0)],
                            value: HirInit::Expr(n2),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n3),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        // 2) Different-record braceless init: struct SA v[] = { g_sb, 1 };
        let sb_ref = cx2.alloc(HirNode::Name(gb_sym), s).unwrap();
        let sym_v_diffrec = cx2.intern("v_diffrec").unwrap();
        let v_diffrec = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_diffrec,
                    ty: inc_sa,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(sb_ref),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n1),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        // 3) Multi-level array designators + non-index designator on array + tail break on designator
        let sym_v_a3 = cx2.intern("v_a3").unwrap();
        let v_a3 = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_a3,
                    ty: inc_2x2,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![
                                Designator::Index(n0),
                                Designator::Index(n0),
                                Designator::Index(n1),
                            ],
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n2),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n1), Designator::Index(n0)],
                            value: HirInit::Expr(n3),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let sym_v_bad_ad = cx2.intern("v_bad_ad").unwrap();
        let v_bad_arr_desig = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_bad_ad,
                    ty: inc_2,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Index(n0), Designator::Field(fx)],
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n0), Designator::Index(n0)],
                            value: HirInit::Expr(n2),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n1), Designator::Index(n0)],
                            value: HirInit::Expr(n3),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        // 4) Nested struct designators + bad field/index designators + union designators + excess scalar designator
        let sym_v_sa_d = cx2.intern("v_sa_d").unwrap();
        let v_sa_desig = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_sa_d,
                    ty: inc_sa,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![
                                Designator::Index(n0),
                                Designator::Field(fb),
                                Designator::Field(fx),
                            ],
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n2),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n0), Designator::Index(n0)],
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n0), Designator::Field(fmissing)],
                            value: HirInit::Expr(n1),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let sym_v_uo = cx2.intern("v_uo").unwrap();
        let v_uo = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_uo,
                    ty: inc_uo,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(n1),
                    }])),
                },
                s,
            )
            .unwrap();
        let sym_v_u2 = cx2.intern("v_u2").unwrap();
        let v_u2 = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_u2,
                    ty: inc_u2,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n1), Designator::Field(fx)],
                            value: HirInit::Expr(n2),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let sym_v_sc_d = cx2.intern("v_sc_d").unwrap();
        let v_sc_desig = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_sc_d,
                    ty: inc_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(n0), Designator::Index(n0)],
                        value: HirInit::Expr(n1),
                    }])),
                },
                s,
            )
            .unwrap();
        let sym_v_emp = cx2.intern("v_emp").unwrap();
        let v_emp = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_emp,
                    ty: inc_emp2,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(n1),
                    }])),
                },
                s,
            )
            .unwrap();
        let sym_v_wemp = cx2.intern("v_wemp").unwrap();
        let v_wemp = cx2
            .alloc(
                HirNode::Var {
                    name: sym_v_wemp,
                    ty: inc_wrap_emp,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(n1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(n1)],
                            value: HirInit::Expr(n2),
                        },
                    ])),
                },
                s,
            )
            .unwrap();

        // Function exercising enum/bit-field promotion + enum vs i64 _Generic incompatibility
        let bf2_r1 = cx2.alloc(HirNode::Name(gbf2_sym), s).unwrap();
        let bf2_r2 = cx2.alloc(HirNode::Name(gbf2_sym), s).unwrap();
        let bf2_r3 = cx2.alloc(HirNode::Name(gbf2_sym), s).unwrap();
        let bf2_r4 = cx2.alloc(HirNode::Name(gbf2_sym), s).unwrap();
        let bf2_r5 = cx2.alloc(HirNode::Name(gbf2_sym), s).unwrap();
        let m_e = cx2
            .alloc(
                HirNode::Member {
                    base: bf2_r1,
                    field: fe,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let m_b = cx2
            .alloc(
                HirNode::Member {
                    base: bf2_r2,
                    field: fb,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let m_s32 = cx2
            .alloc(
                HirNode::Member {
                    base: bf2_r3,
                    field: fs32,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let m_u32 = cx2
            .alloc(
                HirNode::Member {
                    base: bf2_r4,
                    field: fu32,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let m_s40 = cx2
            .alloc(
                HirNode::Member {
                    base: bf2_r5,
                    field: fs40,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let use_e = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_e,
                },
                s,
            )
            .unwrap();
        let use_b = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_b,
                },
                s,
            )
            .unwrap();
        let use_s32 = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_s32,
                },
                s,
            )
            .unwrap();
        let use_u32 = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_u32,
                },
                s,
            )
            .unwrap();
        let use_s40 = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand: m_s40,
                },
                s,
            )
            .unwrap();
        let e_ref = cx2.alloc(HirNode::Name(e_vname), s).unwrap();
        let e_cast_c = cx2
            .alloc(
                HirNode::Cast {
                    ty: e_t,
                    operand: e_ref,
                },
                s,
            )
            .unwrap();
        let gen_enum_i64 = cx2
            .alloc(
                HirNode::GenericSelection {
                    controlling: e_cast_c,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(i64_2),
                            expr: n1,
                        },
                        GenericAssociation { ty: None, expr: n2 },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let f2_stmts = vec![
            cx2.alloc(HirNode::ExprStmt(Some(use_e)), s).unwrap(),
            cx2.alloc(HirNode::ExprStmt(Some(use_b)), s).unwrap(),
            cx2.alloc(HirNode::ExprStmt(Some(use_s32)), s).unwrap(),
            cx2.alloc(HirNode::ExprStmt(Some(use_u32)), s).unwrap(),
            cx2.alloc(HirNode::ExprStmt(Some(use_s40)), s).unwrap(),
            cx2.alloc(HirNode::Return(Some(gen_enum_i64)), s).unwrap(),
        ];
        let f2_body = cx2.alloc(HirNode::Block(f2_stmts), s).unwrap();
        let f2_sym = cx2.intern("f2").unwrap();
        let f2 = cx2
            .alloc(
                HirNode::Function {
                    name: f2_sym,
                    params: Vec::new(),
                    ret: i32_2,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f2_body),
                },
                s,
            )
            .unwrap();
        let root2 = cx2
            .alloc(
                HirNode::Module(vec![
                    e_decl,
                    sb_decl,
                    sa_decl,
                    uo_decl,
                    u2_decl,
                    emp_decl,
                    wrap_emp_decl,
                    fwd_var,
                    fwd_def1,
                    fwd_def2,
                    bf2_decl,
                    g_sb,
                    g_bf2,
                    v_back,
                    v_diffrec,
                    v_a3,
                    v_bad_arr_desig,
                    v_sa_desig,
                    v_uo,
                    v_u2,
                    v_sc_desig,
                    v_emp,
                    v_wemp,
                    f2,
                ]),
                s,
            )
            .unwrap();
        cx2.set_root(root2);
        let res2 = resolve(&cx2).unwrap();
        assert_eq!(res2.generic_selection(gen_enum_i64), Some(1));
        assert!(res2.has_errors());
        let res2_avr = resolve_with_layout(
            &cx2,
            Some(ResolveLayout {
                int_width: IntWidth::W16,
                pointer_bytes: 2,
                pointer_align: 1,
                max_int_align: 1,
                f128_align: 1,
            }),
        )
        .unwrap();
        assert_eq!(res2_avr.const_value(cast_e), Some(5));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies HIR semantic regressions for designators, bit-fields, redeclarations, compound literals, and ranks"
)]
fn review_batch3_sema_regressions() {
    let s = make_span();

    // Unresolved sizeof designator without layout must emit an error.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr8 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(8),
            })
            .unwrap();
        let sz_i32 = cx.alloc(HirNode::SizeofType(i32_t), s).unwrap();
        let v42 = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
        let a_sym = cx.intern("a").unwrap();
        let var_a = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr8,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(sz_i32)],
                        value: HirInit::Expr(v42),
                    }])),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var_a]), s).unwrap();
        cx.set_root(root);
        let no_layout = resolve(&cx).unwrap();
        assert!(no_layout.has_errors());
        let with_layout = crate::resolve_with_layout(
            &cx,
            Some(crate::ResolveLayout {
                pointer_bytes: 8,
                pointer_align: 8,
                max_int_align: 8,
                f128_align: 16,
                int_width: IntWidth::W32,
            }),
        )
        .unwrap();
        assert!(!with_layout.has_errors());
        assert_eq!(with_layout.const_value(sz_i32), Some(4));
    }

    // Unresolved bit-field width without layout must emit an error and stay a bit-field.
    {
        let mut cx = HirContext::new();
        let u32_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        let sz_u32 = cx.alloc(HirNode::SizeofType(u32_t), s).unwrap();
        let s_sym = cx.intern("S").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: u32_t,
                        bit_width: Some(sz_u32),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec]), s).unwrap();
        cx.set_root(root);
        let no_layout = resolve(&cx).unwrap();
        assert!(no_layout.has_errors());
        let rid = no_layout.record_for_node(rec).unwrap();
        assert!(
            no_layout
                .record(rid)
                .fields
                .first()
                .unwrap()
                .bit_width
                .is_some()
        );
    }

    // Global array redeclaration preserves complete bound; compound literal infers bound.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr4 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let arr_inc = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let v1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let v2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let v3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let decl1 = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr4,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let decl2 = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_inc,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(v1),
                    }])),
                },
                s,
            )
            .unwrap();
        let cl = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: arr_inc,
                    init: HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(v1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(v2),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(v3),
                        },
                    ]),
                },
                s,
            )
            .unwrap();
        let sz_cl = cx.alloc(HirNode::SizeofExpr(cl), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(sz_cl)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![decl1, decl2, f_node]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(!res.has_errors());
        let sym = res.resolution(decl2).unwrap();
        assert!(matches!(
            res.ty(res.symbol(sym).ty),
            ResolvedType::Array {
                length: Some(4),
                ..
            }
        ));
        let cl_ty = res.node_type(cl).unwrap();
        assert!(matches!(
            res.ty(cl_ty),
            ResolvedType::Array {
                length: Some(3),
                ..
            }
        ));
    }

    // Equal-width IntRank metadata distinguishes long vs long long in tentative _Generic.
    {
        let mut cx = HirContext::new();
        let long_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        cx.set_int_type_rank(long_ty, crate::IntRank::Long);
        let wide_long_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        cx.set_int_type_rank(wide_long_ty, crate::IntRank::LongLong);
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let var_x = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: wide_long_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let gen_node = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: x_ref,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(long_ty),
                            expr: e1,
                        },
                        GenericAssociation {
                            ty: Some(wide_long_ty),
                            expr: e2,
                        },
                        GenericAssociation { ty: None, expr: e3 },
                    ],
                    selected: Some(2),
                },
                s,
            )
            .unwrap();
        cx.mark_generic_tentative(gen_node);
        let ret = cx.alloc(HirNode::Return(Some(gen_node)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![var_x, ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![f_node]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(!res.has_errors());
        assert_eq!(res.generic_selection(gen_node), Some(1));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 4 sema regressions for size_t _Generic rank, conflicting globals, and tentative incomplete arrays"
)]
fn review_batch4_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();

    // 1. size_t / _Alignof rank in _Generic must not depend on association order (LP64 & LLP64).
    for (size_rank, want_ull_first, want_ul_first) in [
        (crate::IntRank::Long, Some(1), Some(0)),
        (crate::IntRank::LongLong, Some(0), Some(1)),
    ] {
        let mut cx = HirContext::new();
        cx.set_size_type_rank(size_rank);
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ulong_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W64,
            })
            .unwrap();
        cx.set_int_type_rank(ulong_t, crate::IntRank::Long);
        let wide_ulong_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W64,
            })
            .unwrap();
        cx.set_int_type_rank(wide_ulong_t, crate::IntRank::LongLong);

        let sz1 = cx.alloc(HirNode::SizeofType(i32_t), s).unwrap();
        let sz2 = cx.alloc(HirNode::AlignofType(i32_t), s).unwrap();
        let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let gen_wide_first = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: sz1,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(wide_ulong_t),
                            expr: e1,
                        },
                        GenericAssociation {
                            ty: Some(ulong_t),
                            expr: e2,
                        },
                        GenericAssociation { ty: None, expr: e3 },
                    ],
                    selected: Some(2),
                },
                s,
            )
            .unwrap();
        cx.mark_generic_tentative(gen_wide_first);
        let gen_long_first = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: sz2,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ulong_t),
                            expr: e2,
                        },
                        GenericAssociation {
                            ty: Some(wide_ulong_t),
                            expr: e1,
                        },
                        GenericAssociation { ty: None, expr: e3 },
                    ],
                    selected: Some(2),
                },
                s,
            )
            .unwrap();
        cx.mark_generic_tentative(gen_long_first);
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: gen_wide_first,
                    rhs: gen_long_first,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(add)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_fn = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![f_fn]), s).unwrap();
        cx.set_root(root);

        let lp64 = ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: IntWidth::W32,
        };
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(res.generic_selection(gen_wide_first), want_ull_first);
        assert_eq!(res.generic_selection(gen_long_first), want_ul_first);
    }

    // 2. Duplicate initialized global definitions and conflicting global types are diagnosed.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let x = cx.intern("x").unwrap();
        let y = cx.intern("y").unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let x1 = cx
            .alloc(
                HirNode::Var {
                    name: x,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(one)),
                },
                s,
            )
            .unwrap();
        let x2 = cx
            .alloc(
                HirNode::Var {
                    name: x,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(two)),
                },
                s,
            )
            .unwrap();
        let y1 = cx
            .alloc(
                HirNode::Var {
                    name: y,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let y2 = cx
            .alloc(
                HirNode::Var {
                    name: y,
                    ty: f64_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![x1, x2, y1, y2]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(res.has_errors());
        let msgs: Vec<&str> = res
            .diagnostics()
            .iter()
            .map(stratum_diagnostics::Diagnostic::message)
            .collect();
        assert!(
            msgs.iter().any(|m| m.contains("redefinition of `x`")),
            "expected redefinition error for x, got: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("conflicting types for `y`")),
            "expected conflicting types error for y, got: {msgs:?}"
        );
    }

    // 3. Tentative incomplete arrays: external linkage completes to [T; 1], extern stays incomplete,
    //    and static tentative incomplete array is rejected.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let c_sym = cx.intern("c").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_unsized,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: arr_unsized,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let c_var = cx
            .alloc(
                HirNode::Var {
                    name: c_sym,
                    ty: arr_unsized,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![a_var, b_var, c_var]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        let a_id = res.resolution(a_var).unwrap();
        let b_id = res.resolution(b_var).unwrap();
        assert!(
            matches!(
                res.ty(res.symbol(a_id).ty),
                ResolvedType::Array {
                    length: Some(1),
                    ..
                }
            ),
            "tentative external array `a` must complete to length 1"
        );
        assert!(
            matches!(
                res.ty(res.symbol(b_id).ty),
                ResolvedType::Array { length: None, .. }
            ),
            "declaration-only extern array `b` must remain incomplete"
        );
        assert!(
            res.diagnostics()
                .iter()
                .any(|d| d.message().contains("incomplete array type")),
            "static tentative incomplete array `c` must be diagnosed: {:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 5 HIR sema fixes: generic defaults, ternary pointers, generic bit-field width, flexible array layout, extern scoping/refinement, unprototyped calls, function redeclarations, and modifiable lvalues"
)]
fn review_batch5_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    use stratum_diagnostics::Diagnostic;

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // 1. #4: Resolved typed generic match overrides a non-tentative frontend default, while a
    //    frontend default is retained when semantic resolution finds no typed match.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let u32_t = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let one_f = cx.intern("1.0").unwrap();
        let flit = cx.alloc(HirNode::FloatLiteral(one_f), s).unwrap();
        let not_flit = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Not,
                    operand: flit,
                },
                s,
            )
            .unwrap();
        let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let c2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let g_match = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: not_flit,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(i32_t),
                            expr: c1,
                        },
                        GenericAssociation { ty: None, expr: c2 },
                    ],
                    selected: Some(1),
                },
                s,
            )
            .unwrap();
        let g_default = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: not_flit,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(u32_t),
                            expr: c1,
                        },
                        GenericAssociation {
                            ty: Some(f64_t),
                            expr: c1,
                        },
                        GenericAssociation { ty: None, expr: c2 },
                    ],
                    selected: Some(2),
                },
                s,
            )
            .unwrap();
        let sum = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: g_match,
                    rhs: g_default,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(sum)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let main_sym = cx.intern("main").unwrap();
        let f = cx
            .alloc(
                HirNode::Function {
                    name: main_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![f]), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(res.generic_selection(g_match), Some(0));
        assert_eq!(res.generic_selection(g_default), Some(2));
    }

    // 2. #6: Conditional composite pointer types (null pointer constants, qualifier merging, void *).
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32_t = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let ptr_void = cx.alloc_type(HirType::Pointer(void_t)).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let ptr_const_i32 = cx.alloc_type(HirType::Pointer(const_i32_t)).unwrap();

        let p_sym = cx.intern("p").unwrap();
        let cp_sym = cx.intern("cp").unwrap();
        let vp_sym = cx.intern("vp").unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let null_void = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_void,
                    operand: zero,
                },
                s,
            )
            .unwrap();
        let p_ref1 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let t_null_first = cx
            .alloc(
                HirNode::Ternary {
                    cond: zero,
                    then_expr: null_void,
                    else_expr: p_ref1,
                },
                s,
            )
            .unwrap();
        let p_ref2 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let cp_ref1 = cx.alloc(HirNode::Name(cp_sym), s).unwrap();
        let t_merge_quals = cx
            .alloc(
                HirNode::Ternary {
                    cond: zero,
                    then_expr: p_ref2,
                    else_expr: cp_ref1,
                },
                s,
            )
            .unwrap();
        let vp_ref = cx.alloc(HirNode::Name(vp_sym), s).unwrap();
        let cp_ref2 = cx.alloc(HirNode::Name(cp_sym), s).unwrap();
        let t_void_const = cx
            .alloc(
                HirNode::Ternary {
                    cond: zero,
                    then_expr: vp_ref,
                    else_expr: cp_ref2,
                },
                s,
            )
            .unwrap();
        let s1 = cx.alloc(HirNode::ExprStmt(Some(t_null_first)), s).unwrap();
        let s2 = cx.alloc(HirNode::ExprStmt(Some(t_merge_quals)), s).unwrap();
        let s3 = cx.alloc(HirNode::ExprStmt(Some(t_void_const)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![s1, s2, s3]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(p_sym),
                            ty: ptr_i32,
                        },
                        Param {
                            name: Some(cp_sym),
                            ty: ptr_const_i32,
                        },
                        Param {
                            name: Some(vp_sym),
                            ty: ptr_void,
                        },
                    ],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![f]), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        // `(void *)0 : int *` -> `int *`
        let ty1 = res.node_type(t_null_first).unwrap();
        assert!(matches!(
            res.ty(res.unqualified(ty1)),
            ResolvedType::Pointer(p) if res.ty(*p) == &ResolvedType::Int {
                signed: true,
                width: IntWidth::W32
            }
        ));
        // `int * : const int *` -> `const int *`
        let ty2 = res.node_type(t_merge_quals).unwrap();
        assert!(matches!(
            res.ty(res.unqualified(ty2)),
            ResolvedType::Pointer(p) if res.qualifiers(*p).is_const
        ));
        // `void * : const int *` -> `const void *`
        let ty3 = res.node_type(t_void_const).unwrap();
        assert!(matches!(
            res.ty(res.unqualified(ty3)),
            ResolvedType::Pointer(p) if res.qualifiers(*p).is_const && res.is_void(*p)
        ));
    }

    // 3. #12: Flexible array member layout in constant evaluation (size 0, element alignment).
    {
        let mut cx = HirContext::new();
        let i8_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let flex_i32 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let s_tag = cx.intern("Flex").unwrap();
        let f_c = cx.intern("c").unwrap();
        let f_d = cx.intern("data").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(f_c),
                            ty: i8_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(f_d),
                            ty: flex_i32,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let sz_node = cx.alloc(HirNode::SizeofType(s_ty), s).unwrap();
        let al_node = cx.alloc(HirNode::AlignofType(s_ty), s).unwrap();
        let e_sz = cx.intern("SZ").unwrap();
        let e_al = cx.intern("AL").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: e_sz,
                            value: Some(sz_node),
                        },
                        EnumVariant {
                            name: e_al,
                            value: Some(al_node),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec, en]), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let ed = res.enum_def(res.enum_for_node(en).unwrap());
        // `struct Flex { char c; int data[]; }` has size 4 and align 4 on LP64.
        assert_eq!(ed.variants.first().map(|v| v.value), Some(4));
        assert_eq!(ed.variants.get(1).map(|v| v.value), Some(4));
    }

    // 4. #13 & #14: Block-scope extern refines type locally without mutating outer scope, and
    //    newly declared block-scope externs/functions do not leak to file scope.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let arr_3 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(3),
            })
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let ext_flags = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };
        let g_file = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: arr_unsized,
                    flags: ext_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_local = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: arr_3,
                    flags: ext_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref_in = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let x_local = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_t,
                    flags: ext_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let x_ref_in = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let sz_g_in = cx.alloc(HirNode::SizeofExpr(g_ref_in), s).unwrap();
        let sum_f1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: sz_g_in,
                    rhs: x_ref_in,
                },
                s,
            )
            .unwrap();
        let ret_f1 = cx.alloc(HirNode::Return(Some(sum_f1)), s).unwrap();
        let f1_body = cx
            .alloc(HirNode::Block(vec![g_local, x_local, ret_f1]), s)
            .unwrap();
        let f1_sym = cx.intern("f1").unwrap();
        let f1 = cx
            .alloc(
                HirNode::Function {
                    name: f1_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f1_body),
                },
                s,
            )
            .unwrap();
        // Second function: `g` is still incomplete (`int[]`), and `x` is undeclared.
        let g_ref_out = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let x_ref_out = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let g_stmt_out = cx.alloc(HirNode::ExprStmt(Some(g_ref_out)), s).unwrap();
        let ret_f2 = cx.alloc(HirNode::Return(Some(x_ref_out)), s).unwrap();
        let f2_body = cx
            .alloc(HirNode::Block(vec![g_stmt_out, ret_f2]), s)
            .unwrap();
        let f2_sym = cx.intern("f2").unwrap();
        let f2 = cx
            .alloc(
                HirNode::Function {
                    name: f2_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f2_body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![g_file, f1, f2]), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert_eq!(res.resolution(g_ref_in), res.resolution(g_file));
        assert!(matches!(
            res.ty(res.node_type(g_ref_in).unwrap()),
            ResolvedType::Array {
                length: Some(3),
                ..
            }
        ));
        assert!(matches!(
            res.ty(res.node_type(g_ref_out).unwrap()),
            ResolvedType::Array { length: None, .. }
        ));
        assert!(
            res.diagnostics()
                .iter()
                .any(|d| d.message().contains("undeclared identifier `x`")),
            "block-scope extern `x` must not leak to f2: {:?}",
            res.diagnostics()
        );
    }

    // 5. #16 & #17: Incompatible function redeclarations and non-modifiable lvalues diagnosed.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let bad_sym = cx.intern("bad_fn").unwrap();
        let decl1 = cx
            .alloc(
                HirNode::Function {
                    name: bad_sym,
                    params: vec![Param {
                        name: None,
                        ty: i32_t,
                    }],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let decl2_ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let decl2_body = cx.alloc(HirNode::Block(vec![decl2_ret]), s).unwrap();
        let decl2 = cx
            .alloc(
                HirNode::Function {
                    name: bad_sym,
                    params: vec![Param {
                        name: None,
                        ty: i32_t,
                    }],
                    ret: f64_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(decl2_body),
                },
                s,
            )
            .unwrap();
        let c_sym = cx.intern("c").unwrap();
        let c_var = cx
            .alloc(
                HirNode::Var {
                    name: c_sym,
                    ty: const_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(zero)),
                },
                s,
            )
            .unwrap();
        let c_ref1 = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let c_ref2 = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let c_ref3 = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let assign_const = cx
            .alloc(
                HirNode::Assign {
                    op: Some(BinaryOp::Add),
                    target: c_ref1,
                    value: one,
                },
                s,
            )
            .unwrap();
        let inc_const = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::PreInc,
                    operand: c_ref2,
                },
                s,
            )
            .unwrap();
        let post_const = cx
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Inc,
                    operand: c_ref3,
                },
                s,
            )
            .unwrap();
        let rval_sum = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: zero,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let assign_rval = cx
            .alloc(
                HirNode::Assign {
                    op: None,
                    target: rval_sum,
                    value: one,
                },
                s,
            )
            .unwrap();
        let st_assign_const = cx.alloc(HirNode::ExprStmt(Some(assign_const)), s).unwrap();
        let st_inc_const = cx.alloc(HirNode::ExprStmt(Some(inc_const)), s).unwrap();
        let st_post_const = cx.alloc(HirNode::ExprStmt(Some(post_const)), s).unwrap();
        let st_assign_rval = cx.alloc(HirNode::ExprStmt(Some(assign_rval)), s).unwrap();
        let st_ret_zero = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = cx
            .alloc(
                HirNode::Block(vec![
                    c_var,
                    st_assign_const,
                    st_inc_const,
                    st_post_const,
                    st_assign_rval,
                    st_ret_zero,
                ]),
                s,
            )
            .unwrap();
        let main_sym = cx.intern("main").unwrap();
        let main_fn = cx
            .alloc(
                HirNode::Function {
                    name: main_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![decl1, decl2, main_fn]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        let msgs: Vec<&str> = res.diagnostics().iter().map(Diagnostic::message).collect();
        assert!(
            msgs.iter()
                .any(|m| m.contains("conflicting types for `bad_fn`")),
            "expected conflicting function declaration error, got {msgs:?}"
        );
        assert_eq!(
            msgs.iter()
                .filter(|m| m.contains("const-qualified lvalue"))
                .count(),
            3,
            "expected 3 const-lvalue errors, got {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("not assignable")),
            "expected rvalue assignment error, got {msgs:?}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 6 HIR sema regressions: unresolved array bounds, float precision in ICE, plain-char signedness, string literal encodings, and _Decimal128 literals"
)]
fn review_batch6_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    use crate::{FloatRank, StringEncoding};
    use core::ops::Index as _;
    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // 1. Unresolved explicit array bounds without layout must NOT be mistaken for omitted [] bounds
    //    (neither tentative completion to [1] nor flexible array member in a struct).
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let sz_i32 = cx.alloc(HirNode::SizeofType(i32_t), s).unwrap();
        let arr_sz = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_sz, sz_i32);
        let global_a = alloc_var(&mut cx, "a", arr_sz, None, s);

        let x_sym = cx.intern("x").unwrap();
        let mem_sym = cx.intern("arr").unwrap();
        let s_tag = cx.intern("S").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(x_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(mem_sym),
                            ty: arr_sz,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![global_a, rec]), s).unwrap();
        cx.set_root(root);

        let no_layout = resolve(&cx).unwrap();
        assert!(no_layout.has_errors());
        let a_sym = no_layout.resolution(global_a).unwrap();
        assert!(no_layout.symbol_has_unresolved_array_bound(a_sym));
        assert!(matches!(
            no_layout.ty(no_layout.symbol(a_sym).ty),
            ResolvedType::Array { length: None, .. }
        ));
        let rec_id = no_layout.record_for_node(rec).unwrap();
        assert!(no_layout.field_has_unresolved_array_bound(rec_id, 1));

        let with_layout = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!with_layout.has_errors(), "{:?}", with_layout.diagnostics());
        let a_sym = with_layout.resolution(global_a).unwrap();
        assert!(!with_layout.symbol_has_unresolved_array_bound(a_sym));
        assert!(matches!(
            with_layout.ty(with_layout.symbol(a_sym).ty),
            ResolvedType::Array {
                length: Some(4),
                ..
            }
        ));
        let rec_id = with_layout.record_for_node(rec).unwrap();
        assert!(!with_layout.field_has_unresolved_array_bound(rec_id, 1));
        assert!(matches!(
            with_layout.ty(with_layout.record(rec_id).fields.index(1).ty),
            ResolvedType::Array {
                length: Some(4),
                ..
            }
        ));
    }

    // 2. Single-precision floating literal in ICE rounds at f32 precision before integer cast.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let fl_sym = cx.intern("0x1.ffffff8p0f").unwrap();
        let fl = cx.alloc(HirNode::FloatLiteral(fl_sym), s).unwrap();
        let cast = cx
            .alloc(
                HirNode::Cast {
                    ty: i32_t,
                    operand: fl,
                },
                s,
            )
            .unwrap();
        let e_sym = cx.intern("E").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e_sym,
                        value: Some(cast),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_def(eid).variants.index(0).value, 2);
    }

    // 3. Narrow character constant respects plain-char signedness in constant evaluation.
    for (plain_signed, expected) in [(true, -1_i128), (false, 255_i128)] {
        let mut cx = HirContext::new();
        cx.set_plain_char_signed(plain_signed);
        let ch = cx
            .alloc(
                HirNode::CharLiteral {
                    value: 0xff,
                    encoding: crate::CharEncoding::Narrow,
                },
                s,
            )
            .unwrap();
        let c_sym = cx.intern("C").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: c_sym,
                        value: Some(ch),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_def(eid).variants.index(0).value, expected);
    }

    // 4. UTF-32/UTF-16/Wide string literals resolve to their proper element width and sizeof.
    {
        let mut cx = HirContext::new();
        let xy = cx.intern("xy").unwrap();
        let u32_str = cx.alloc(HirNode::StringLiteral(xy), s).unwrap();
        cx.set_string_literal_encoding(u32_str, StringEncoding::Utf32);
        cx.set_string_literal_units(u32_str, vec![u32::from(b'x'), u32::from(b'y')]);
        let sz_u32 = cx.alloc(HirNode::SizeofExpr(u32_str), s).unwrap();
        let s_sym = cx.intern("SZ_U32").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: s_sym,
                        value: Some(sz_u32),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_def(eid).variants.index(0).value, 12);
    }

    // 5. `_Decimal128` literal `1.0dl` resolves to 128-bit float (`sizeof == 16`) and matches `_Generic`.
    {
        let mut cx = HirContext::new();
        let dl_sym = cx.intern("1.0dl").unwrap();
        let dl_lit = cx.alloc(HirNode::FloatLiteral(dl_sym), s).unwrap();
        let sz_dl = cx.alloc(HirNode::SizeofExpr(dl_lit), s).unwrap();
        let f128_t = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
        cx.set_float_type_rank(f128_t, FloatRank::Decimal128);
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let dl_lit2 = cx.alloc(HirNode::FloatLiteral(dl_sym), s).unwrap();
        let v1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let v2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_dl = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: dl_lit2,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(f64_t),
                            expr: v2,
                        },
                        GenericAssociation {
                            ty: Some(f128_t),
                            expr: v1,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let e1 = cx.intern("SZ_DL").unwrap();
        let e2 = cx.intern("GEN_DL").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: e1,
                            value: Some(sz_dl),
                        },
                        EnumVariant {
                            name: e2,
                            value: Some(gen_dl),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_def(eid).variants.index(0).value, 16);
        assert_eq!(res.enum_def(eid).variants.index(1).value, 1);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 7 HIR semantic analyzer fixes: cycles, anon records, qualifiers, shifts, linkage, and C11 constraints"
)]
fn review_batch7_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // 1. Tag redefinition with self-referencing field does not stack overflow; emits duplicate tag error.
    {
        let mut cx = HirContext::new();
        let tag = cx.intern("S").unwrap();
        let f1 = cx.intern("x").unwrap();
        let f2 = cx.intern("self_s").unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let tag_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })
            .unwrap();
        let rec1 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields: vec![Field {
                        name: Some(f1),
                        ty: i32_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let rec2 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields: vec![Field {
                        name: Some(f2),
                        ty: tag_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec1, rec2]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(res.has_errors(), "redefined tag S must produce diagnostic");
    }

    // 2. Empty record in unsized array initializer terminates without infinite loop.
    {
        let mut cx = HirContext::new();
        let tag = cx.intern("Empty").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields: Vec::new(),
                },
                s,
            )
            .unwrap();
        let tag_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })
            .unwrap();
        let arr_t = cx
            .alloc_type(HirType::Array {
                element: tag_t,
                length: None,
            })
            .unwrap();
        let z = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let v = alloc_var(
            &mut cx,
            "a",
            arr_t,
            Some(HirInit::List(vec![InitEntry {
                designators: Vec::new(),
                value: HirInit::Expr(z),
            }])),
            s,
        );
        let root = cx.alloc(HirNode::Module(vec![rec, v]), s).unwrap();
        cx.set_root(root);
        let _ = resolve_with_layout(&cx, Some(lp64)).unwrap();
    }

    // 3. C11 anonymous struct/union member lookup records member_field_path and preserves sibling init cursor.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let y_sym = cx.intern("y").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let inner = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![
                        Field {
                            name: Some(x_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(y_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let anon_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let s_tag = cx.intern("Outer").unwrap();
        let outer = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: anon_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let outer_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let o_sym = cx.intern("o").unwrap();
        let v10 = cx.alloc(HirNode::IntLiteral(10), s).unwrap();
        let v20 = cx.alloc(HirNode::IntLiteral(20), s).unwrap();
        let o_var = cx
            .alloc(
                HirNode::Var {
                    name: o_sym,
                    ty: outer_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Field(x_sym)],
                            value: HirInit::Expr(v10),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(v20),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let o_ref = cx.alloc(HirNode::Name(o_sym), s).unwrap();
        let mem_y = cx
            .alloc(
                HirNode::Member {
                    base: o_ref,
                    field: y_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(mem_y)), s).unwrap();
        let blk = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(blk),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![inner, outer, o_var, func]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let path = res.member_field_path(mem_y).unwrap();
        assert_eq!(path.len(), 2);
        assert_eq!(path.first().map(|p| p.1), Some(1));
        assert_eq!(path.get(1).map(|p| p.1), Some(1));
    }

    // 4. Array qualifier normalization, constant shift validation, constexpr, and inf float literal rank.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ci32_t = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let arr_i32 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let q_arr = cx
            .alloc_type(HirType::Qualified {
                inner: arr_i32,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let const_elem_arr = cx
            .alloc_type(HirType::Array {
                element: ci32_t,
                length: Some(4),
            })
            .unwrap();
        let v_qarr = alloc_var(&mut cx, "qa", q_arr, None, s);
        let v_arrq = alloc_var(&mut cx, "aq", const_elem_arr, None, s);

        // constexpr variable usable in ICE
        let ce_init = cx.alloc(HirNode::IntLiteral(7), s).unwrap();
        let ce_sym = cx.intern("CE").unwrap();
        let ce_var = cx
            .alloc(
                HirNode::Var {
                    name: ce_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Constexpr),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(ce_init)),
                },
                s,
            )
            .unwrap();
        let ce_ref = cx.alloc(HirNode::Name(ce_sym), s).unwrap();
        // valid shift 1 << 4 == 16; invalid shift 1 << -1 rejected as non-ICE
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let ok_sh = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Shl,
                    lhs: one,
                    rhs: four,
                },
                s,
            )
            .unwrap();
        let e_ce = cx.intern("E_CE").unwrap();
        let e_sh = cx.intern("E_SH").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: e_ce,
                            value: Some(ce_ref),
                        },
                        EnumVariant {
                            name: e_sh,
                            value: Some(ok_sh),
                        },
                    ],
                },
                s,
            )
            .unwrap();

        // "inf" FloatLiteral resolves to Double (64-bit), not Float (32-bit).
        let inf_sym = cx.intern("inf").unwrap();
        let inf_lit = cx.alloc(HirNode::FloatLiteral(inf_sym), s).unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let f32_t = cx.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let n1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let n2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_inf = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: inf_lit,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(f32_t),
                            expr: n1,
                        },
                        GenericAssociation {
                            ty: Some(f64_t),
                            expr: n2,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let e_inf = cx.intern("E_INF").unwrap();
        let en2 = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e_inf,
                        value: Some(gen_inf),
                    }],
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(HirNode::Module(vec![v_qarr, v_arrq, ce_var, en, en2]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(
            res.symbol(res.resolution(v_qarr).unwrap()).ty,
            res.symbol(res.resolution(v_arrq).unwrap()).ty
        );
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_def(eid).variants.first().map(|v| v.value), Some(7));
        assert_eq!(res.enum_def(eid).variants.get(1).map(|v| v.value), Some(16));
        let eid2 = res.enum_for_node(en2).unwrap();
        assert_eq!(
            res.enum_def(eid2).variants.first().map(|v| v.value),
            Some(2)
        );
    }

    // 5. C11 constraints: shift out-of-range ICE, goto past VLA, sizeof(void), named 0-width bitfield,
    //    block-scope static function, static-after-non-static linkage conflict, _Generic duplicate default.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();

        // Named 0-width bitfield
        let bf_tag = cx.intern("BadBf").unwrap();
        let bf_name = cx.intern("b").unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let bad_bf = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(bf_tag),
                    fields: vec![Field {
                        name: Some(bf_name),
                        ty: i32_t,
                        bit_width: Some(z0),
                    }],
                },
                s,
            )
            .unwrap();

        // Linkage conflict: non-static then static function
        let fn_sym = cx.intern("clash").unwrap();
        let fn_ext = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let fn_stat = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    body: None,
                },
                s,
            )
            .unwrap();

        // Function body containing: sizeof(void), block-scope static fn, goto into VLA scope, duplicate _Generic default
        let sz_void = cx.alloc(HirNode::SizeofType(void_t), s).unwrap();
        let es1 = cx.alloc(HirNode::ExprStmt(Some(sz_void)), s).unwrap();
        let inner_fn_sym = cx.intern("inner_s").unwrap();
        let inner_stat_fn = cx
            .alloc(
                HirNode::Function {
                    name: inner_fn_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    body: None,
                },
                s,
            )
            .unwrap();
        let n_sym = cx.intern("n").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let vla_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(vla_t, n_ref);
        let lbl = cx.intern("done").unwrap();
        let gto = cx.alloc(HirNode::Goto(lbl), s).unwrap();
        let vla_var = alloc_var(&mut cx, "vla", vla_t, None, s);
        let empty = cx.alloc(HirNode::ExprStmt(None), s).unwrap();
        let labeled = cx
            .alloc(
                HirNode::Label {
                    name: lbl,
                    body: empty,
                },
                s,
            )
            .unwrap();
        let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let d1 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let d2 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let dup_gen = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: c1,
                    associations: vec![
                        GenericAssociation { ty: None, expr: d1 },
                        GenericAssociation { ty: None, expr: d2 },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let es2 = cx.alloc(HirNode::ExprStmt(Some(dup_gen)), s).unwrap();
        // Invalid shift count in enum ICE
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let neg1 = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
        let bad_sh = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Shl,
                    lhs: one,
                    rhs: neg1,
                },
                s,
            )
            .unwrap();
        let bad_e = cx.intern("BAD_SH").unwrap();
        let bad_en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: bad_e,
                        value: Some(bad_sh),
                    }],
                },
                s,
            )
            .unwrap();
        let blk = cx
            .alloc(
                HirNode::Block(vec![es1, inner_stat_fn, gto, vla_var, labeled, es2, bad_en]),
                s,
            )
            .unwrap();
        let test_fn = cx.intern("test_bad").unwrap();
        let fnode = cx
            .alloc(
                HirNode::Function {
                    name: test_fn,
                    params: vec![Param {
                        name: Some(n_sym),
                        ty: i32_t,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(blk),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![bad_bf, fn_ext, fn_stat, fnode]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.diagnostics().len() >= 7,
            "expected at least 7 diagnostics, got {}: {:?}",
            res.diagnostics().len(),
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all batch-8 HIR semantic analysis regressions (R-2, R-3, R-4, R-12..R-21, R-25)"
)]
fn review_batch8_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let avr16 = ResolveLayout {
        pointer_bytes: 2,
        pointer_align: 1,
        max_int_align: 1,
        f128_align: 1,
        int_width: IntWidth::W16,
    };

    // R-2: Cyclic `array_length_expr` referencing its own `HirTypeId` must diagnose cleanly
    // instead of overflowing the stack.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let sz = cx.alloc(HirNode::SizeofType(arr_t), s).unwrap();
        cx.set_array_length_expr(arr_t, sz);
        let x = cx.intern("x").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: x,
                    ty: arr_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.has_errors(),
            "cyclic array_length_expr must report an error"
        );
    }

    // R-3: Enum bit-field integer promotions and usual arithmetic conversions.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let i64_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        cx.set_int_type_rank(i64_t, crate::IntRank::LongLong);
        let e_tag = cx.intern("E").unwrap();
        let a_var = cx.intern("A").unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let enum_node = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_tag),
                    variants: vec![EnumVariant {
                        name: a_var,
                        value: Some(one),
                    }],
                },
                s,
            )
            .unwrap();
        let enum_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(e_tag),
            })
            .unwrap();
        let s_tag = cx.intern("S").unwrap();
        let e_fld = cx.intern("e").unwrap();
        let w3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let rec_node = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(e_fld),
                        ty: enum_t,
                        bit_width: Some(w3),
                    }],
                },
                s,
            )
            .unwrap();
        let s_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let sv = cx.intern("s").unwrap();
        let s_ref = cx.alloc(HirNode::Name(sv), s).unwrap();
        let mem = cx
            .alloc(
                HirNode::Member {
                    base: s_ref,
                    field: e_fld,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let one_ll = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        cx.set_int_literal_type(one_ll, true, IntWidth::W64);
        cx.set_int_literal_rank(one_ll, crate::IntRank::LongLong);
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: mem,
                    rhs: one_ll,
                },
                s,
            )
            .unwrap();
        let sz_add = cx.alloc(HirNode::SizeofExpr(add), s).unwrap();
        let g1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let g2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_expr = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: add,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(i64_t),
                            expr: g1,
                        },
                        GenericAssociation { ty: None, expr: g2 },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let es1 = cx.alloc(HirNode::ExprStmt(Some(sz_add)), s).unwrap();
        let es2 = cx.alloc(HirNode::Return(Some(gen_expr)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![es1, es2]), s).unwrap();
        let fn_sym = cx.intern("f").unwrap();
        let fnode = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: vec![Param {
                        name: Some(sv),
                        ty: s_t,
                    }],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![enum_node, rec_node, fnode]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(
            *res.ty(res.node_type(add).unwrap()),
            ResolvedType::Int {
                signed: true,
                width: IntWidth::W64
            }
        );
        assert_eq!(res.generic_selection(gen_expr), Some(0));
    }

    // R-4: Incomplete record/array in sizeof, array element, function def, and compound literal.
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("IncS").unwrap();
        let inc_s_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let inc_arr_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let arr_of_inc = cx
            .alloc_type(HirType::Array {
                element: inc_s_t,
                length: Some(4),
            })
            .unwrap();
        let arr_of_void = cx
            .alloc_type(HirType::Array {
                element: void_t,
                length: Some(4),
            })
            .unwrap();
        let arr_of_inc_arr = cx
            .alloc_type(HirType::Array {
                element: inc_arr_t,
                length: Some(2),
            })
            .unwrap();
        let ret_arr_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(2),
            })
            .unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let sz_s = cx.alloc(HirNode::SizeofType(inc_s_t), s).unwrap();
        let sz_a = cx.alloc(HirNode::SizeofType(inc_arr_t), s).unwrap();
        let cl_s = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: inc_s_t,
                    init: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(z0),
                    }]),
                },
                s,
            )
            .unwrap();
        let cl_v = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: void_t,
                    init: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(z0),
                    }]),
                },
                s,
            )
            .unwrap();
        let es1 = cx.alloc(HirNode::ExprStmt(Some(sz_s)), s).unwrap();
        let es2 = cx.alloc(HirNode::ExprStmt(Some(sz_a)), s).unwrap();
        let es3 = cx.alloc(HirNode::ExprStmt(Some(cl_s)), s).unwrap();
        let es4 = cx.alloc(HirNode::ExprStmt(Some(cl_v)), s).unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![es1, es2, es3, es4]), s)
            .unwrap();
        let f_bad_param = cx.intern("f_bad_param").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let f1 = cx
            .alloc(
                HirNode::Function {
                    name: f_bad_param,
                    params: vec![Param {
                        name: Some(p_sym),
                        ty: inc_s_t,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let f_bad_ret = cx.intern("f_bad_ret").unwrap();
        let f2 = cx
            .alloc(
                HirNode::Function {
                    name: f_bad_ret,
                    params: Vec::new(),
                    ret: ret_arr_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let a1_sym = cx.intern("a1").unwrap();
        let v1 = cx
            .alloc(
                HirNode::Var {
                    name: a1_sym,
                    ty: arr_of_inc,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let a2_sym = cx.intern("a2").unwrap();
        let v2 = cx
            .alloc(
                HirNode::Var {
                    name: a2_sym,
                    ty: arr_of_void,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let a3_sym = cx.intern("a3").unwrap();
        let v3 = cx
            .alloc(
                HirNode::Var {
                    name: a3_sym,
                    ty: arr_of_inc_arr,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![f1, f2, v1, v2, v3]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.diagnostics().len() >= 8,
            "expected >= 8 incomplete-type diagnostics, got {}: {:?}",
            res.diagnostics().len(),
            res.diagnostics()
        );
    }

    // R-12 + R-25: `constexpr` values persisted on `ResolvedHir`, braced scalar init,
    // `static constexpr`, and non-constant diagnostic.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let v7 = cx.alloc(HirNode::IntLiteral(7), s).unwrap();
        let n_sym = cx.intern("N").unwrap();
        let var_n = cx
            .alloc(
                HirNode::Var {
                    name: n_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(v7),
                    }])),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var_n]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let sym_id = res.resolution(var_n).unwrap();
        assert_eq!(res.constexpr_value(sym_id), Some(7));
    }

    // R-16: Redefining an errored struct must not overwrite its fields or panic in `expr_bit_width`.
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("BadRec").unwrap();
        let fa = cx.intern("a").unwrap();
        let fbad = cx.intern("bad").unwrap();
        let fb = cx.intern("b").unwrap();
        let w3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let rec1 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(fa),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fbad),
                            ty: void_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fb),
                            ty: i32_t,
                            bit_width: Some(w3),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let tag_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_tag = cx.alloc_type(HirType::Pointer(tag_t)).unwrap();
        let p_sym = cx.intern("p").unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let mem_b = cx
            .alloc(
                HirNode::Member {
                    base: p_ref,
                    field: fb,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let es = cx.alloc(HirNode::ExprStmt(Some(mem_b)), s).unwrap();
        let f_body = cx.alloc(HirNode::Block(vec![es]), s).unwrap();
        let use_bad_sym = cx.intern("use_bad").unwrap();
        let fn_use = cx
            .alloc(
                HirNode::Function {
                    name: use_bad_sym,
                    params: vec![Param {
                        name: Some(p_sym),
                        ty: ptr_tag,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f_body),
                },
                s,
            )
            .unwrap();
        let only_one_sym = cx.intern("only_one").unwrap();
        let rec2 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(only_one_sym),
                        ty: i32_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec1, fn_use, rec2]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(res.has_errors());
        assert_eq!(res.expr_bit_width(&cx, mem_b), Some(3));
    }

    // R-17: Valid pointer-to-VLA subscripting, increment, and compound assignment succeed.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let n_sym = cx.intern("n").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let inner_vla = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(inner_vla, n_ref);
        let outer_arr = cx
            .alloc_type(HirType::Array {
                element: inner_vla,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let a_ref1 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let a_ref2 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let a_ref3 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let i1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let inc = cx
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Inc,
                    operand: a_ref1,
                },
                s,
            )
            .unwrap();
        let add_eq = cx
            .alloc(
                HirNode::Assign {
                    op: Some(BinaryOp::Add),
                    target: a_ref2,
                    value: i1,
                },
                s,
            )
            .unwrap();
        let row = cx
            .alloc(
                HirNode::Index {
                    base: a_ref3,
                    index: z0,
                },
                s,
            )
            .unwrap();
        let cell = cx
            .alloc(
                HirNode::Index {
                    base: row,
                    index: i1,
                },
                s,
            )
            .unwrap();
        let s1 = cx.alloc(HirNode::ExprStmt(Some(inc)), s).unwrap();
        let s2 = cx.alloc(HirNode::ExprStmt(Some(add_eq)), s).unwrap();
        let s3 = cx.alloc(HirNode::Return(Some(cell)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![s1, s2, s3]), s).unwrap();
        let vla_fn_sym = cx.intern("vla_ptr_ops").unwrap();
        let fnode = cx
            .alloc(
                HirNode::Function {
                    name: vla_fn_sym,
                    params: vec![
                        Param {
                            name: Some(n_sym),
                            ty: i32_t,
                        },
                        Param {
                            name: Some(a_sym),
                            ty: outer_arr,
                        },
                    ],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![fnode]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
    }

    // R-18: Non-integer Ternary (`0 ? 1.5 : 2`, `0 ? (void *)0 : 0`) rejected as ICE.
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let ptr_void = cx.alloc_type(HirType::Pointer(void_t)).unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let f15_sym = cx.intern("1.5").unwrap();
        let f15 = cx.alloc(HirNode::FloatLiteral(f15_sym), s).unwrap();
        let i2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let tern_f = cx
            .alloc(
                HirNode::Ternary {
                    cond: z0,
                    then_expr: f15,
                    else_expr: i2,
                },
                s,
            )
            .unwrap();
        let null_cast = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_void,
                    operand: z0,
                },
                s,
            )
            .unwrap();
        let tern_p = cx
            .alloc(
                HirNode::Ternary {
                    cond: z0,
                    then_expr: null_cast,
                    else_expr: z0,
                },
                s,
            )
            .unwrap();
        let enum_float_sym = cx.intern("EA").unwrap();
        let enum_ptr_sym = cx.intern("EB").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: enum_float_sym,
                            value: Some(tern_f),
                        },
                        EnumVariant {
                            name: enum_ptr_sym,
                            value: Some(tern_p),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.diagnostics().len() >= 2,
            "non-integer ternary must fail ICE: {:?}",
            res.diagnostics()
        );
    }

    // R-19: Non-ICE bounds in block-scope `extern` redecl, file-scope redecl, and file-scope `typedef`.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let n_sym = cx.intern("n").unwrap();
        let i5 = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let var_n = cx
            .alloc(
                HirNode::Var {
                    name: n_sym,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(i5)),
                },
                s,
            )
            .unwrap();
        let n_ref1 = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let n_ref2 = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let n_ref3 = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let arr_n1 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_n1, n_ref1);
        let arr_n2 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_n2, n_ref2);
        let arr_n3 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_n3, n_ref3);
        let arr_4 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let arr_inc = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let a1 = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_4,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let a2 = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_n1,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx.intern("Bad").unwrap();
        let td_bad = cx
            .alloc(
                HirNode::TypeAlias {
                    name: bad_sym,
                    ty: arr_n2,
                },
                s,
            )
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_ext = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: arr_inc,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_blk_ext = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: arr_n3,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![g_blk_ext]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let fnode = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(
                HirNode::Module(vec![var_n, a1, a2, td_bad, g_ext, fnode]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.diagnostics().len() >= 3,
            "expected >= 3 non-ICE bound diagnostics, got {}: {:?}",
            res.diagnostics().len(),
            res.diagnostics()
        );
    }

    // R-20: `sizeof` overflow does not saturate and respects target `size_t` maximum.
    {
        let mut cx = HirContext::new();
        let i8_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let inner = cx
            .alloc_type(HirType::Array {
                element: i8_t,
                length: Some(1_u64 << 40),
            })
            .unwrap();
        let huge_lp64 = cx
            .alloc_type(HirType::Array {
                element: inner,
                length: Some(1_u64 << 40),
            })
            .unwrap();
        let huge_avr = cx
            .alloc_type(HirType::Array {
                element: i8_t,
                length: Some(65_536),
            })
            .unwrap();
        let sz_lp64 = cx.alloc(HirNode::SizeofType(huge_lp64), s).unwrap();
        let sz_avr = cx.alloc(HirNode::SizeofType(huge_avr), s).unwrap();
        let e_lp64_sym = cx.intern("E_LP64").unwrap();
        let en1 = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e_lp64_sym,
                        value: Some(sz_lp64),
                    }],
                },
                s,
            )
            .unwrap();
        let e_avr_sym = cx.intern("E_AVR").unwrap();
        let en2 = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e_avr_sym,
                        value: Some(sz_avr),
                    }],
                },
                s,
            )
            .unwrap();
        let root1 = cx.alloc(HirNode::Module(vec![en1]), s).unwrap();
        cx.set_root(root1);
        let r1 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(r1.has_errors(), "1<<80 must overflow LP64 size_t");

        let root2 = cx.alloc(HirNode::Module(vec![en2]), s).unwrap();
        cx.set_root(root2);
        let r2 = resolve_with_layout(&cx, Some(avr16)).unwrap();
        assert!(r2.has_errors(), "65536 must overflow AVR16 size_t");
    }

    // R-21: `sizeof(s.bf = 1)`, `sizeof(++s.bf)`, `sizeof(s.bf++)` succeed while `sizeof(s.bf)` fails.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("SBf").unwrap();
        let bf_sym = cx.intern("bf").unwrap();
        let w3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(bf_sym),
                        ty: i32_t,
                        bit_width: Some(w3),
                    }],
                },
                s,
            )
            .unwrap();
        let s_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let sv = cx.intern("s").unwrap();
        let mk_mem = |cx: &mut HirContext| {
            let sr = cx.alloc(HirNode::Name(sv), s).unwrap();
            cx.alloc(
                HirNode::Member {
                    base: sr,
                    field: bf_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap()
        };
        let m1 = mk_mem(&mut cx);
        let i1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let asn = cx
            .alloc(
                HirNode::Assign {
                    op: None,
                    target: m1,
                    value: i1,
                },
                s,
            )
            .unwrap();
        let sz_asn = cx.alloc(HirNode::SizeofExpr(asn), s).unwrap();
        let m2 = mk_mem(&mut cx);
        let pre = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::PreInc,
                    operand: m2,
                },
                s,
            )
            .unwrap();
        let sz_pre = cx.alloc(HirNode::SizeofExpr(pre), s).unwrap();
        let m3 = mk_mem(&mut cx);
        let post = cx
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Inc,
                    operand: m3,
                },
                s,
            )
            .unwrap();
        let sz_post = cx.alloc(HirNode::SizeofExpr(post), s).unwrap();
        let es_asn = cx.alloc(HirNode::ExprStmt(Some(sz_asn)), s).unwrap();
        let es_pre = cx.alloc(HirNode::ExprStmt(Some(sz_pre)), s).unwrap();
        let es_post = cx.alloc(HirNode::ExprStmt(Some(sz_post)), s).unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![es_asn, es_pre, es_post]), s)
            .unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let bf_sz_sym = cx.intern("bf_sz").unwrap();
        let fnode = cx
            .alloc(
                HirNode::Function {
                    name: bf_sz_sym,
                    params: vec![Param {
                        name: Some(sv),
                        ty: s_t,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec, fnode]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "covers batch-9 HIR sema regressions (R-4, R-5, R-10..R-17, R-19, R-21)"
)]
fn review_batch9_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let ilp32_x86 = ResolveLayout {
        pointer_bytes: 4,
        pointer_align: 4,
        max_int_align: 4,
        f128_align: 4,
        int_width: IntWidth::W32,
    };
    let avr16 = ResolveLayout {
        pointer_bytes: 2,
        pointer_align: 1,
        max_int_align: 1,
        f128_align: 1,
        int_width: IntWidth::W16,
    };

    // R-4: Mutually recursive anonymous records with designated initializers must not stack overflow.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let a_sym = cx.intern("A").unwrap();
        let b_sym = cx.intern("B").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let a_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(a_sym),
            })
            .unwrap();
        let b_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(b_sym),
            })
            .unwrap();
        let rec_a = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(a_sym),
                    fields: vec![
                        Field {
                            name: None,
                            ty: b_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(x_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let rec_b = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(b_sym),
                    fields: vec![
                        Field {
                            name: None,
                            ty: a_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(x_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let var_a = alloc_var(
            &mut cx,
            "a",
            a_t,
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(x_sym)],
                value: HirInit::Expr(one),
            }])),
            s,
        );
        let arr_a_t = cx
            .alloc_type(HirType::Array {
                element: a_t,
                length: None,
            })
            .unwrap();
        let idx0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let one2 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let var_arr = alloc_var(
            &mut cx,
            "arr",
            arr_a_t,
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(idx0), Designator::Field(x_sym)],
                value: HirInit::Expr(one2),
            }])),
            s,
        );
        let root = cx
            .alloc(HirNode::Module(vec![rec_a, rec_b, var_a, var_arr]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(res.has_errors());
    }

    // R-5: Out-of-int-range enumerator gets wide underlying type (`u32`/`i64`/`u64`), and overflow
    // past `u64::MAX` is diagnosed.
    {
        let mut cx = HirContext::new();
        let e_sym = cx.intern("E").unwrap();
        let c_sym = cx.intern("C").unwrap();
        let big_u32 = cx.alloc(HirNode::IntLiteral(0xFFFF_FFFF), s).unwrap();
        cx.set_int_literal_type(big_u32, false, IntWidth::W32);
        let edecl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_sym),
                    variants: vec![EnumVariant {
                        name: c_sym,
                        value: Some(big_u32),
                    }],
                },
                s,
            )
            .unwrap();
        let c_ref = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Gt,
                    lhs: c_ref,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        let e2_sym = cx.intern("E2").unwrap();
        let gt_sym = cx.intern("GT").unwrap();
        let e2decl = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e2_sym),
                    variants: vec![EnumVariant {
                        name: gt_sym,
                        value: Some(cmp),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![edecl, e2decl]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        let eid = res.enum_for_node(edecl).unwrap();
        assert_eq!(res.enum_underlying(eid), (false, IntWidth::W32));
        let e2id = res.enum_for_node(e2decl).unwrap();
        assert_eq!(res.enum_def(e2id).variants.first().unwrap().value, 1);

        // Overflowing `next_val` past `u64::MAX` must diagnose.
        let mut cx2 = HirContext::new();
        let umax = cx2
            .alloc(HirNode::IntLiteral(i128::from(u64::MAX)), s)
            .unwrap();
        cx2.set_int_literal_type(umax, false, IntWidth::W64);
        let ov_a = cx2.intern("OV_A").unwrap();
        let ov_b = cx2.intern("OV_B").unwrap();
        let ov_enum = cx2
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: ov_a,
                            value: Some(umax),
                        },
                        EnumVariant {
                            name: ov_b,
                            value: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root2 = cx2.alloc(HirNode::Module(vec![ov_enum]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve_with_layout(&cx2, Some(lp64)).unwrap();
        assert!(res2.has_errors());
    }

    // R-10: Evaluating `*void_ptr`, `*nullptr`, `(void)*void_ptr`, incomplete call return/arg, and
    // incomplete ternary must diagnose, while `&*void_ptr` remains valid.
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let ptr_void_t = cx.alloc_type(HirType::Pointer(void_t)).unwrap();
        let inc_sym = cx.intern("Inc").unwrap();
        let inc_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(inc_sym),
            })
            .unwrap();
        let ptr_inc_t = cx.alloc_type(HirType::Pointer(inc_t)).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();

        let p_sym = cx.intern("p").unwrap();
        let ip_sym = cx.intern("ip").unwrap();
        let c_sym = cx.intern("c").unwrap();
        let make_inc_sym = cx.intern("make_inc").unwrap();
        let variadic_sym = cx.intern("vfn").unwrap();

        let decl_make = cx
            .alloc(
                HirNode::Function {
                    name: make_inc_sym,
                    params: vec![],
                    ret: inc_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let decl_vfn = cx
            .alloc(
                HirNode::Function {
                    name: variadic_sym,
                    params: vec![Param {
                        name: None,
                        ty: i32_t,
                    }],
                    ret: void_t,
                    variadic: true,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();

        let p1 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let deref_p1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: p1,
                },
                s,
            )
            .unwrap();
        let st1 = cx.alloc(HirNode::ExprStmt(Some(deref_p1)), s).unwrap();

        let p2 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let deref_p2 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: p2,
                },
                s,
            )
            .unwrap();
        let cast_void = cx
            .alloc(
                HirNode::Cast {
                    ty: void_t,
                    operand: deref_p2,
                },
                s,
            )
            .unwrap();
        let st2 = cx.alloc(HirNode::ExprStmt(Some(cast_void)), s).unwrap();

        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let deref_np = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: np,
                },
                s,
            )
            .unwrap();
        let st3 = cx.alloc(HirNode::ExprStmt(Some(deref_np)), s).unwrap();

        let fn_ref = cx.alloc(HirNode::Name(make_inc_sym), s).unwrap();
        let call_inc = cx
            .alloc(
                HirNode::Call {
                    callee: fn_ref,
                    args: vec![],
                },
                s,
            )
            .unwrap();
        let st4 = cx.alloc(HirNode::ExprStmt(Some(call_inc)), s).unwrap();

        let vfn_ref = cx.alloc(HirNode::Name(variadic_sym), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ip1 = cx.alloc(HirNode::Name(ip_sym), s).unwrap();
        let deref_ip1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: ip1,
                },
                s,
            )
            .unwrap();
        let call_vfn = cx
            .alloc(
                HirNode::Call {
                    callee: vfn_ref,
                    args: vec![zero, deref_ip1],
                },
                s,
            )
            .unwrap();
        let st5 = cx.alloc(HirNode::ExprStmt(Some(call_vfn)), s).unwrap();

        let c_ref = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let ip2 = cx.alloc(HirNode::Name(ip_sym), s).unwrap();
        let dip2 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: ip2,
                },
                s,
            )
            .unwrap();
        let ip3 = cx.alloc(HirNode::Name(ip_sym), s).unwrap();
        let dip3 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: ip3,
                },
                s,
            )
            .unwrap();
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: c_ref,
                    then_expr: dip2,
                    else_expr: dip3,
                },
                s,
            )
            .unwrap();
        let st6 = cx.alloc(HirNode::ExprStmt(Some(tern)), s).unwrap();

        // Valid `&*p` must NOT produce an error.
        let p3 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let deref_p3 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: p3,
                },
                s,
            )
            .unwrap();
        let addr_deref_p3 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: deref_p3,
                },
                s,
            )
            .unwrap();
        let st7 = cx.alloc(HirNode::ExprStmt(Some(addr_deref_p3)), s).unwrap();

        let body = cx
            .alloc(HirNode::Block(vec![st1, st2, st3, st4, st5, st6, st7]), s)
            .unwrap();
        let f_sym = cx.intern("test_r10").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(p_sym),
                            ty: ptr_void_t,
                        },
                        Param {
                            name: Some(ip_sym),
                            ty: ptr_inc_t,
                        },
                        Param {
                            name: Some(c_sym),
                            ty: i32_t,
                        },
                    ],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![decl_make, decl_vfn, func]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        // Expect errors for st1..st6 and none for st7 (`&*p`).
        assert!(res.diagnostics().len() >= 6, "{:?}", res.diagnostics());
    }

    // R-11 (`%` on floats), R-12 (non-integer array length), R-13 (initialized VLA), R-15
    // (`INT_MIN / -1` and `INT_MIN % -1`), R-17 (`typedef` strict redefinition).
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();

        // R-11: `1.5 % 2.0`
        let f1_sym = cx.intern("1.5").unwrap();
        let f2_sym = cx.intern("2.0").unwrap();
        let f1 = cx.alloc(HirNode::FloatLiteral(f1_sym), s).unwrap();
        let f2 = cx.alloc(HirNode::FloatLiteral(f2_sym), s).unwrap();
        let frem = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Rem,
                    lhs: f1,
                    rhs: f2,
                },
                s,
            )
            .unwrap();
        let st_rem = cx.alloc(HirNode::ExprStmt(Some(frem)), s).unwrap();

        // R-12: `double d; int a[d];`
        let d_sym = cx.intern("d").unwrap();
        let d_var = alloc_var(&mut cx, "d", f64_t, None, s);
        let d_ref = cx.alloc(HirNode::Name(d_sym), s).unwrap();
        let bad_arr_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(bad_arr_t, d_ref);
        let bad_arr_var = alloc_var(&mut cx, "bad_a", bad_arr_t, None, s);

        // R-13: `int vla[n] = { 1 };`
        let n_sym = cx.intern("n").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let vla_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(vla_t, n_ref);
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let vla_var = alloc_var(
            &mut cx,
            "vla",
            vla_t,
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
            s,
        );

        let body = cx
            .alloc(HirNode::Block(vec![st_rem, d_var, bad_arr_var, vla_var]), s)
            .unwrap();
        let fn_sym = cx.intern("fn_11_12_13").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: vec![Param {
                        name: Some(n_sym),
                        ty: i32_t,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();

        // R-15: `INT_MIN / -1` and `INT_MIN % -1` in enum ICEs
        let imin = cx
            .alloc(HirNode::IntLiteral(i128::from(i32::MIN)), s)
            .unwrap();
        cx.set_int_literal_type(imin, true, IntWidth::W32);
        let m1 = cx.alloc(HirNode::IntLiteral(-1), s).unwrap();
        let div_ov = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Div,
                    lhs: imin,
                    rhs: m1,
                },
                s,
            )
            .unwrap();
        let rem_ov = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Rem,
                    lhs: imin,
                    rhs: m1,
                },
                s,
            )
            .unwrap();
        let ev_a = cx.intern("DIV_OV").unwrap();
        let ev_b = cx.intern("REM_OV").unwrap();
        let ov_enum = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: ev_a,
                            value: Some(div_ov),
                        },
                        EnumVariant {
                            name: ev_b,
                            value: Some(rem_ov),
                        },
                    ],
                },
                s,
            )
            .unwrap();

        // R-17: `typedef int A[]; typedef int A[4];` and `typedef int T; typedef enum E T;`
        let td_a_sym = cx.intern("TDA").unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let arr_4 = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let td1 = cx
            .alloc(
                HirNode::TypeAlias {
                    name: td_a_sym,
                    ty: arr_unsized,
                },
                s,
            )
            .unwrap();
        let td2 = cx
            .alloc(
                HirNode::TypeAlias {
                    name: td_a_sym,
                    ty: arr_4,
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(HirNode::Module(vec![func, ov_enum, td1, td2]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        let msgs: Vec<&str> = res
            .diagnostics()
            .iter()
            .map(stratum_diagnostics::Diagnostic::message)
            .collect();
        assert!(
            msgs.iter().any(|m| m.contains("integer operands")),
            "R-11 missing: {msgs:?}"
        );
        assert!(
            msgs.iter()
                .any(|m| m.contains("array size must have integer type")),
            "R-12 missing: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("variable-length array")),
            "R-13 missing: {msgs:?}"
        );
        assert!(
            msgs.iter()
                .filter(|m| m.contains("enumerator value is not an integer constant expression"))
                .count()
                == 2,
            "R-15 missing: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("redefinition of typedef")),
            "R-17 missing: {msgs:?}"
        );
    }

    // R-14: Block-scope `extern` array bounds and function prototypes must not leak to sibling
    // blocks or file scope.
    {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr4_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let arr_inc_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let h_sym = cx.intern("h").unwrap();
        let extern_flags = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };

        let f_ext_a = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr4_t,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let f_decl_h = cx
            .alloc(
                HirNode::Function {
                    name: h_sym,
                    params: vec![Param {
                        name: None,
                        ty: i32_t,
                    }],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let f_body = cx
            .alloc(HirNode::Block(vec![f_ext_a, f_decl_h]), s)
            .unwrap();
        let f_sym = cx.intern("f").unwrap();
        let fn_f = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f_body),
                },
                s,
            )
            .unwrap();

        let g_ext_a = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_inc_t,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let g_sz_a = cx.alloc(HirNode::SizeofExpr(g_a_ref), s).unwrap();
        let g_st_sz = cx.alloc(HirNode::ExprStmt(Some(g_sz_a)), s).unwrap();
        let g_decl_h = cx
            .alloc(
                HirNode::Function {
                    name: h_sym,
                    params: vec![],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        cx.mark_unprototyped_function(g_decl_h);
        let g_h_ref = cx.alloc(HirNode::Name(h_sym), s).unwrap();
        let arg1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let arg2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let g_call_h = cx
            .alloc(
                HirNode::Call {
                    callee: g_h_ref,
                    args: vec![arg1, arg2],
                },
                s,
            )
            .unwrap();
        let g_st_call = cx.alloc(HirNode::ExprStmt(Some(g_call_h)), s).unwrap();
        let g_body = cx
            .alloc(
                HirNode::Block(vec![g_ext_a, g_st_sz, g_decl_h, g_st_call]),
                s,
            )
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let fn_g = cx
            .alloc(
                HirNode::Function {
                    name: g_sym,
                    params: vec![],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(g_body),
                },
                s,
            )
            .unwrap();

        let root = cx.alloc(HirNode::Module(vec![fn_f, fn_g]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        let msgs: Vec<&str> = res
            .diagnostics()
            .iter()
            .map(stratum_diagnostics::Diagnostic::message)
            .collect();
        // `sizeof(a)` in `g` must fail (incomplete `a[]`), while `h(1, 2)` must succeed.
        assert_eq!(msgs.len(), 1, "R-14 unexpected diagnostics: {msgs:?}");
        assert!(msgs.first().unwrap().contains("incomplete"));
    }

    // R-16: `constexpr` array-decay address constant accepted; `&_Thread_local`, `1 / 0`, and
    // block-scope `extern constexpr` rejected.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32_t = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let arr4_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: Some(4),
            })
            .unwrap();
        let arr_sym = cx.intern("arr").unwrap();
        let arr_var = cx
            .alloc(
                HirNode::Var {
                    name: arr_sym,
                    ty: arr4_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let arr_ref = cx.alloc(HirNode::Name(arr_sym), s).unwrap();
        let p_sym = cx.intern("p").unwrap();
        let ce_flags = DeclFlags {
            storage: Some(StorageClass::Constexpr),
            constexpr: true,
            ..DeclFlags::default()
        };
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i32_t,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(arr_ref)),
                },
                s,
            )
            .unwrap();
        let root_ok = cx.alloc(HirNode::Module(vec![arr_var, p_var]), s).unwrap();
        cx.set_root(root_ok);
        let res_ok = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res_ok.has_errors(),
            "R-16 array decay failed: {:?}",
            res_ok.diagnostics()
        );

        // Invalid cases: `&_Thread_local`, `constexpr double d = 1 / 0`, `extern constexpr int N;`
        let mut cx2 = HirContext::new();
        let void_t2 = cx2.alloc_type(HirType::Void).unwrap();
        let i32_t2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_t2 = cx2.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let ptr_i32_t2 = cx2.alloc_type(HirType::Pointer(i32_t2)).unwrap();
        let tls_sym = cx2.intern("tls").unwrap();
        let tls_var = cx2
            .alloc(
                HirNode::Var {
                    name: tls_sym,
                    ty: i32_t2,
                    flags: DeclFlags {
                        storage: Some(StorageClass::ThreadLocal),
                        thread_local: true,
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let tls_ref = cx2.alloc(HirNode::Name(tls_sym), s).unwrap();
        let addr_tls = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: tls_ref,
                },
                s,
            )
            .unwrap();
        let bad_p_sym = cx2.intern("bad_p").unwrap();
        let bad_p = cx2
            .alloc(
                HirNode::Var {
                    name: bad_p_sym,
                    ty: ptr_i32_t2,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(addr_tls)),
                },
                s,
            )
            .unwrap();
        let one = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let zero = cx2.alloc(HirNode::IntLiteral(0), s).unwrap();
        let div0 = cx2
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Div,
                    lhs: one,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        let bad_d_sym = cx2.intern("bad_d").unwrap();
        let bad_d = cx2
            .alloc(
                HirNode::Var {
                    name: bad_d_sym,
                    ty: f64_t2,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(div0)),
                },
                s,
            )
            .unwrap();
        let n_sym = cx2.intern("N").unwrap();
        let ext_ce = cx2
            .alloc(
                HirNode::Var {
                    name: n_sym,
                    ty: i32_t2,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let fbody = cx2.alloc(HirNode::Block(vec![ext_ce]), s).unwrap();
        let f_sym = cx2.intern("f").unwrap();
        let fnode = cx2
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![],
                    ret: void_t2,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(fbody),
                },
                s,
            )
            .unwrap();
        let root_bad = cx2
            .alloc(HirNode::Module(vec![tls_var, bad_p, bad_d, fnode]), s)
            .unwrap();
        cx2.set_root(root_bad);
        let res_bad = resolve_with_layout(&cx2, Some(lp64)).unwrap();
        assert_eq!(
            res_bad.diagnostics().len(),
            3,
            "{:?}",
            res_bad.diagnostics()
        );
    }

    // R-19: Bit-field layout uses ABI alignment (`f_align * 8`) rather than `f_size * 8` when
    // `alignof(field) < sizeof(field)`.
    {
        // ilp32-x86: `struct S { i32 a; i64 b : 40; }` -> sizeof == 12 (not 16)
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let i64_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let s_sym = cx.intern("S").unwrap();
        let w40 = cx.alloc(HirNode::IntLiteral(40), s).unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b_sym),
                            ty: i64_t,
                            bit_width: Some(w40),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let sz_s = cx.alloc(HirNode::SizeofType(s_t), s).unwrap();
        let sz_sym = cx.intern("SZ").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: sz_sym,
                        value: Some(sz_s),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec, en]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(ilp32_x86)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(res.const_value(sz_s), Some(12));

        // avr16: `struct S2 { i8 a; i16 b : 12; }` -> sizeof == 3 (not 4)
        let mut cx2 = HirContext::new();
        let i8_t = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let i16_t = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W16,
            })
            .unwrap();
        let s2_sym = cx2.intern("S2").unwrap();
        let w12 = cx2.alloc(HirNode::IntLiteral(12), s).unwrap();
        let a2_sym = cx2.intern("a").unwrap();
        let b2_sym = cx2.intern("b").unwrap();
        let rec2 = cx2
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s2_sym),
                    fields: vec![
                        Field {
                            name: Some(a2_sym),
                            ty: i8_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b2_sym),
                            ty: i16_t,
                            bit_width: Some(w12),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s2_t = cx2
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s2_sym),
            })
            .unwrap();
        let sz_s2 = cx2.alloc(HirNode::SizeofType(s2_t), s).unwrap();
        let sz2_sym = cx2.intern("SZ2").unwrap();
        let en2 = cx2
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: sz2_sym,
                        value: Some(sz_s2),
                    }],
                },
                s,
            )
            .unwrap();
        let root2 = cx2.alloc(HirNode::Module(vec![rec2, en2]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve_with_layout(&cx2, Some(avr16)).unwrap();
        assert!(!res2.has_errors(), "{:?}", res2.diagnostics());
        assert_eq!(res2.const_value(sz_s2), Some(3));
    }

    // R-21: Non-empty flexible array member initializers are diagnosed in HIR sema.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let fam_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        let s_sym = cx.intern("Fam").unwrap();
        let n_field = cx.intern("n").unwrap();
        let arr_field = cx.intern("arr").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![
                        Field {
                            name: Some(n_field),
                            ty: i32_t,
                            bit_width: None,
                        },
                        Field {
                            name: Some(arr_field),
                            ty: fam_t,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_t = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let five = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let var = alloc_var(
            &mut cx,
            "g",
            s_t,
            Some(HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(five),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(one),
                    }]),
                },
            ])),
            s,
        );
        let root = cx.alloc(HirNode::Module(vec![rec, var]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.diagnostics()
                .iter()
                .any(|d| d.message().contains("flexible array member")),
            "{:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests O(N) memoized record sizing and anonymous field lookup plus cycle guards across all HIR semantic helpers"
)]
fn review_batch10_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-16 (a): 36-level nested struct chain `S0..S35` `sizeof(struct S35)` finishes in O(N).
    {
        let mut cx = HirContext::new();
        let char_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let fa = cx.intern("a").unwrap();
        let fb = cx.intern("b").unwrap();
        let mut items = Vec::new();
        let mut prev_ty = char_t;
        for i in 0..36_u32 {
            let tag = cx.intern(&format!("S{i}")).unwrap();
            let rec = cx
                .alloc(
                    HirNode::Record {
                        kind: RecordKind::Struct,
                        tag: Some(tag),
                        fields: vec![
                            Field {
                                name: Some(fa),
                                ty: prev_ty,
                                bit_width: None,
                            },
                            Field {
                                name: Some(fb),
                                ty: prev_ty,
                                bit_width: None,
                            },
                        ],
                    },
                    s,
                )
                .unwrap();
            items.push(rec);
            prev_ty = cx
                .alloc_type(HirType::Tag {
                    kind: TagKind::Struct,
                    name: Some(tag),
                })
                .unwrap();
        }
        let sz_s35 = cx.alloc(HirNode::SizeofType(prev_ty), s).unwrap();
        let x_sym = cx.intern("X").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: x_sym,
                        value: Some(sz_s35),
                    }],
                },
                s,
            )
            .unwrap();
        items.push(en);
        let root = cx.alloc(HirNode::Module(items), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(res.const_value(sz_s35), Some(1_i128 << 36));
    }

    // R-16 (b): 36-level anonymous-record DAG missing-field lookup finishes in O(N).
    {
        let mut cx = HirContext::new();
        let char_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let leaf_name = cx.intern("leaf").unwrap();
        let leaf_tag = cx.intern("D0").unwrap();
        let mut items = Vec::new();
        items.push(
            cx.alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(leaf_tag),
                    fields: vec![Field {
                        name: Some(leaf_name),
                        ty: char_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap(),
        );
        let mut prev_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(leaf_tag),
            })
            .unwrap();
        for i in 1..36_u32 {
            let tag = cx.intern(&format!("D{i}")).unwrap();
            items.push(
                cx.alloc(
                    HirNode::Record {
                        kind: RecordKind::Struct,
                        tag: Some(tag),
                        fields: vec![
                            Field {
                                name: None,
                                ty: prev_ty,
                                bit_width: None,
                            },
                            Field {
                                name: None,
                                ty: prev_ty,
                                bit_width: None,
                            },
                        ],
                    },
                    s,
                )
                .unwrap(),
            );
            prev_ty = cx
                .alloc_type(HirType::Tag {
                    kind: TagKind::Struct,
                    name: Some(tag),
                })
                .unwrap();
        }
        let d_var = alloc_var(&mut cx, "d", prev_ty, None, s);
        let d_ref = alloc_name(&mut cx, "d", s);
        let missing = cx.intern("does_not_exist").unwrap();
        let mem = cx
            .alloc(
                HirNode::Member {
                    base: d_ref,
                    field: missing,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let stmt = cx.alloc(HirNode::ExprStmt(Some(mem)), s).unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let body = cx.alloc(HirNode::Block(vec![d_var, stmt]), s).unwrap();
        let owner_fn_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: owner_fn_sym,
                    params: vec![],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        items.push(func);
        let root = cx.alloc(HirNode::Module(items), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(res.has_errors());
    }

    // R-17: Cyclic HIR graphs (cyclic HirType, self-cyclic GenericSelection, cyclic Unary inside
    // Cast ICE, cyclic constexpr expr, cyclic Block stmt) must terminate cleanly without stack
    // overflow or infinite loop.
    {
        // (1) Cyclic HirType: Pointer(HirTypeId(0)) on a variable triggers hir_type_has_invalid_bound.
        let mut cx = HirContext::new();
        let cyc_ty = cx
            .alloc_type(HirType::Pointer(HirTypeId::from_raw(0)))
            .unwrap();
        let v = alloc_var(&mut cx, "p", cyc_ty, None, s);
        let root = cx.alloc(HirNode::Module(vec![v]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(res.has_errors());

        // (2) Cyclic GenericSelection (g0 selecting g0) + expr_bit_width / is_bit_field_designator.
        let mut cx2 = HirContext::new();
        let i32_t = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let one = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let g0_id = HirNodeId::from_raw(1);
        let g0 = cx2
            .alloc(
                HirNode::GenericSelection {
                    controlling: one,
                    associations: vec![GenericAssociation {
                        ty: Some(i32_t),
                        expr: g0_id,
                    }],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        assert_eq!(g0, g0_id);
        let ptr_v = cx2.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let pv = alloc_var(&mut cx2, "p", ptr_v, Some(HirInit::Expr(g0)), s);
        let root2 = cx2.alloc(HirNode::Module(vec![pv]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve(&cx2).unwrap();
        assert!(res2.has_errors());
        assert_eq!(res2.expr_bit_width(&cx2, g0), None);
        assert!(!res2.is_bit_field_designator(&cx2, g0));

        // (3) Cyclic Unary(Neg, e0) inside Cast ICE (triggers eval_immediate_float_const).
        let mut cx3 = HirContext::new();
        let i32_t3 = cx3
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let cyc_neg = cx3
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Neg,
                    operand: HirNodeId::from_raw(0),
                },
                s,
            )
            .unwrap();
        let cast_node = cx3
            .alloc(
                HirNode::Cast {
                    ty: i32_t3,
                    operand: cyc_neg,
                },
                s,
            )
            .unwrap();
        let ev_sym = cx3.intern("E0").unwrap();
        let en = cx3
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: ev_sym,
                        value: Some(cast_node),
                    }],
                },
                s,
            )
            .unwrap();
        cx3.set_root(en);
        let res3 = resolve(&cx3).unwrap();
        assert!(res3.has_errors());

        // (4) Cyclic constexpr initializer (triggers is_const_expr / is_static_address_expr).
        let mut cx4 = HirContext::new();
        let f64_t4 = cx4.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let cyc_add = cx4
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: HirNodeId::from_raw(0),
                    rhs: HirNodeId::from_raw(0),
                },
                s,
            )
            .unwrap();
        let ce_sym = cx4.intern("c").unwrap();
        let ce_var = cx4
            .alloc(
                HirNode::Var {
                    name: ce_sym,
                    ty: f64_t4,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(cyc_add)),
                },
                s,
            )
            .unwrap();
        let root4 = cx4.alloc(HirNode::Module(vec![ce_var]), s).unwrap();
        cx4.set_root(root4);
        let res4 = resolve(&cx4).unwrap();
        assert!(res4.has_errors());

        // (5) Cyclic Block statement (triggers resolve_stmt cycle guard).
        let mut cx5 = HirContext::new();
        let cyc_blk = cx5
            .alloc(HirNode::Block(vec![HirNodeId::from_raw(0)]), s)
            .unwrap();
        cx5.set_root(cyc_blk);
        let res5 = resolve(&cx5).unwrap();
        assert!(res5.has_errors());
    }
}

#[test]
fn round4_float_lit_and_char_encoding_unit_tests() {
    // R-11: Exact f128 hex rounding (`1 + 15/16 ULP`) and decimal precision/range.
    let one = crate::float_lit::parse_c_float_f128_bits("1.0dl").unwrap();
    let hex_up =
        crate::float_lit::parse_c_float_f128_bits("0x1.0000000000000000000000000000fp0L").unwrap();
    assert_eq!(hex_up, one + 1);
    assert!(
        crate::float_lit::parse_c_float_f128_bits("0x1.0000000000000000000000000000fp0dl")
            .is_none(),
        "decimal-float suffix on hex float must be rejected per ISO C23 §6.4.4.2"
    );
    let dec_small = crate::float_lit::parse_c_float_f128_bits("1.00000000000000000001dl").unwrap();
    assert!(dec_small > one);
    let dec_big = crate::float_lit::parse_c_float_f128_bits("1e400dl").unwrap();
    let biased_exp = (dec_big >> 112) & 0x7fff;
    assert!(biased_exp > 16383 && biased_exp < 0x7fff);

    // R-26: Prefixed char literals in HIR sema do not sign-extend 0xff and receive C types.
    let s = make_span();
    for (enc, expected_val, expected_width, expected_signed) in [
        (crate::CharEncoding::Narrow, -1_i128, IntWidth::W32, true),
        (crate::CharEncoding::Utf8, 255_i128, IntWidth::W8, false),
        (crate::CharEncoding::Utf16, 255_i128, IntWidth::W16, false),
        (crate::CharEncoding::Utf32, 255_i128, IntWidth::W32, false),
        (crate::CharEncoding::Wide, 255_i128, IntWidth::W32, true),
    ] {
        let mut cx = HirContext::new();
        cx.set_plain_char_signed(true);
        let ch = cx
            .alloc(
                HirNode::CharLiteral {
                    value: 0xff,
                    encoding: enc,
                },
                s,
            )
            .unwrap();
        let c_sym = cx.intern("C").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: c_sym,
                        value: Some(ch),
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "unexpected errors for {enc:?}: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.const_value(ch), Some(expected_val));
        let ch_ty = res.ty(res.node_type(ch).unwrap());
        assert_eq!(
            *ch_ty,
            ResolvedType::Int {
                signed: expected_signed,
                width: expected_width,
            }
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 11 HIR semantic analysis regressions (R-6, R-7, R-8, R-9, R-10, R-14)"
)]
fn review_batch11_hir_sema_regressions() {
    let s = make_span();

    // R-6: Return type resolves in enclosing scope before parameter prototype scope.
    {
        let mut cx = HirContext::new();
        let foo_sym = cx.intern("Foo").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let foo_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(foo_sym),
            })
            .unwrap();
        let foo_ptr = cx.alloc_type(HirType::Pointer(foo_ty)).unwrap();
        let proto = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(p_sym),
                        ty: foo_ptr,
                    }],
                    ret: foo_ptr,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let def_foo = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(foo_sym),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let ret_p = cx.alloc(HirNode::Return(Some(p_ref)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret_p]), s).unwrap();
        let def_f = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(p_sym),
                        ty: foo_ptr,
                    }],
                    ret: foo_ptr,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![proto, def_foo, def_f]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-6 forward-tag return+param prototype should succeed: {:?}",
            res.diagnostics()
        );
    }

    // R-7: Out-of-int-range enumerator retains initializer type during enumerator-list evaluation.
    {
        let mut cx = HirContext::new();
        let e_sym = cx.intern("E").unwrap();
        let a_sym = cx.intern("A").unwrap();
        let b_sym = cx.intern("B").unwrap();
        let a_init = cx.alloc(HirNode::IntLiteral(4_294_967_295), s).unwrap();
        cx.set_int_literal_type(a_init, true, IntWidth::W64);
        cx.set_int_literal_rank(a_init, crate::IntRank::LongLong);
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let b_init = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: a_ref,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_sym),
                    variants: vec![
                        EnumVariant {
                            name: a_sym,
                            value: Some(a_init),
                        },
                        EnumVariant {
                            name: b_sym,
                            value: Some(b_init),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-7 enum should resolve cleanly: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.const_value(b_init), Some(4_294_967_296));
        let eid = res.enum_for_node(en).unwrap();
        assert_eq!(res.enum_underlying(eid), (true, IntWidth::W64));
    }

    // R-8: `_Thread_local constexpr` rejected and automatic `constexpr` array decay rejected.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let tls_sym = cx.intern("tls_ce").unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let tls_var = cx
            .alloc(
                HirNode::Var {
                    name: tls_sym,
                    ty: int_ty,
                    flags: DeclFlags {
                        storage: None,
                        thread_local: true,
                        constexpr: true,
                        inline: false,
                        noreturn: false,
                    },
                    init: Some(HirInit::Expr(one)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![tls_var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-8 `_Thread_local constexpr` must produce an error"
        );
    }

    // R-9: Malformed `HirNode::FloatLiteral` spellings emit spanned HIR semantic diagnostics.
    for bad in ["0x1.0", "1.2.3", "1.0e", "1.0ff"] {
        let mut cx = HirContext::new();
        let sym = cx.intern(bad).unwrap();
        let lit = cx.alloc(HirNode::FloatLiteral(sym), s).unwrap();
        let d_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let g_sym = cx.intern("g").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: d_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(lit)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-9 malformed float literal `{bad}` must produce a diagnostic"
        );
    }

    // R-10: External tentative definitions of incomplete structs deferred until end-of-TU.
    {
        let mut cx = HirContext::new();
        let s_sym = cx.intern("S").unwrap();
        let g_sym = cx.intern("g").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let fwd = cx
            .alloc(
                HirNode::ForwardRecord {
                    kind: RecordKind::Struct,
                    tag: s_sym,
                },
                s,
            )
            .unwrap();
        let tent = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: s_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let def_s = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![fwd, tent, def_s]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-10 external tentative struct completed later must pass: {:?}",
            res.diagnostics()
        );
        assert!(cx.dump_root().contains("forward struct S"));
    }

    // R-10 negative: never-completed external tentative struct fails at end-of-TU.
    {
        let mut cx = HirContext::new();
        let s_sym = cx.intern("S").unwrap();
        let g_sym = cx.intern("g").unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let fwd = cx
            .alloc(
                HirNode::ForwardRecord {
                    kind: RecordKind::Struct,
                    tag: s_sym,
                },
                s,
            )
            .unwrap();
        let tent = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: s_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![fwd, tent]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 uncompleted external tentative struct must fail at end-of-TU"
        );
    }

    // R-14: ForwardRecord establishes tag scope identity across nested blocks.
    {
        let mut cx = HirContext::new();
        let s_sym = cx.intern("S").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let ptr_s_ty = cx.alloc_type(HirType::Pointer(s_ty)).unwrap();
        let fwd = cx
            .alloc(
                HirNode::ForwardRecord {
                    kind: RecordKind::Struct,
                    tag: s_sym,
                },
                s,
            )
            .unwrap();
        let ext_flags = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };
        let p1 = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_s_ty,
                    flags: ext_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let inner_blk = cx.alloc(HirNode::Block(vec![p1]), s).unwrap();
        let def_s = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![Field {
                        name: Some(a_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let p2 = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_s_ty,
                    flags: ext_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![fwd, inner_blk, def_s, p2, ret]), s)
            .unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-14 ForwardRecord must establish tag identity across nested blocks: {:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 12 HIR semantic regressions for short-circuit const-exprs, incomplete enums, zero-len brace elision, constexpr bool, empty incomplete array init, and C11 static VM pointer rules"
)]
fn review_batch12_hir_sema_regressions() {
    let s = make_span();

    // R-4 (C11 §6.7.6.2p2 & §6.2.2p6 invariant): block-scope `static int (*p)[n]` has no linkage
    // and pointer (not VLA) type so it is valid ISO C11, while `static int a[2][n]` (VLA) and
    // `extern int (*p)[n]` (external linkage) must be rejected.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let n_sym = cx.intern("n").unwrap();
        let n_ref1 = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let vla_n1 = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(vla_n1, n_ref1);
        let ptr_vla = cx.alloc_type(HirType::Pointer(vla_n1)).unwrap();
        let p_sym = cx.intern("p").unwrap();
        let static_flags = DeclFlags {
            storage: Some(StorageClass::Static),
            ..DeclFlags::default()
        };
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_vla,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![p_var, ret]), s).unwrap();
        let f_sym = cx.intern("ok_static_vm_ptr").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(n_sym),
                        ty: int_ty,
                    }],
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "C11 block-scope `static int (*p)[n]` must be accepted: {:?}",
            res.diagnostics()
        );

        // Multi-dimensional `static int a[2][n]` IS a VLA and must be rejected.
        let mut cx2 = HirContext::new();
        let int2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let n2 = cx2.intern("n").unwrap();
        let n_ref2 = cx2.alloc(HirNode::Name(n2), s).unwrap();
        let inner_vla = cx2
            .alloc_type(HirType::Array {
                element: int2,
                length: None,
            })
            .unwrap();
        cx2.set_array_length_expr(inner_vla, n_ref2);
        let outer_arr = cx2
            .alloc_type(HirType::Array {
                element: inner_vla,
                length: Some(2),
            })
            .unwrap();
        let a_sym = cx2.intern("a").unwrap();
        let a_var = cx2
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: outer_arr,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let z2 = cx2.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret2 = cx2.alloc(HirNode::Return(Some(z2)), s).unwrap();
        let body2 = cx2.alloc(HirNode::Block(vec![a_var, ret2]), s).unwrap();
        let fn2_sym = cx2.intern("bad_static_2d_vla").unwrap();
        let func2 = cx2
            .alloc(
                HirNode::Function {
                    name: fn2_sym,
                    params: vec![Param {
                        name: Some(n2),
                        ty: int2,
                    }],
                    ret: int2,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body2),
                },
                s,
            )
            .unwrap();
        let root2 = cx2.alloc(HirNode::Module(vec![func2]), s).unwrap();
        cx2.set_root(root2);
        let resolved2 = resolve(&cx2).unwrap();
        assert!(
            resolved2.has_errors(),
            "block-scope `static int a[2][n]` must be rejected as a static VLA"
        );
    }

    // R-5: Untaken branches of `&&`, `||`, `?:` must be structurally validated in ICEs and
    // constant initializers while still permitting unevaluated UB like `0 && (1 / 0)`.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let div0 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Div,
                    lhs: one,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        let ok_and = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs: zero,
                    rhs: div0,
                },
                s,
            )
            .unwrap();
        let ok_or = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalOr,
                    lhs: one,
                    rhs: div0,
                },
                s,
            )
            .unwrap();
        let ok_tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: one,
                    then_expr: four,
                    else_expr: div0,
                },
                s,
            )
            .unwrap();
        let v1 = cx.intern("OK_AND").unwrap();
        let v2 = cx.intern("OK_OR").unwrap();
        let v3 = cx.intern("OK_TERN").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: v1,
                            value: Some(ok_and),
                        },
                        EnumVariant {
                            name: v2,
                            value: Some(ok_or),
                        },
                        EnumVariant {
                            name: v3,
                            value: Some(ok_tern),
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![en]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-5 unevaluated arithmetic UB in short-circuited ICE must remain valid: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.const_value(ok_and), Some(0));
        assert_eq!(res.const_value(ok_or), Some(1));
        assert_eq!(res.const_value(ok_tern), Some(4));

        // Non-constant untaken branch in `enum` and `static` pointer initializer must be rejected.
        let mut cx2 = HirContext::new();
        let int2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_int2 = cx2.alloc_type(HirType::Pointer(int2)).unwrap();
        let x_var = alloc_var(&mut cx2, "x", int2, None, s);
        let x_ref = alloc_name(&mut cx2, "x", s);
        let zero2 = cx2.alloc(HirNode::IntLiteral(0), s).unwrap();
        let one2 = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let bad_and = cx2
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs: zero2,
                    rhs: x_ref,
                },
                s,
            )
            .unwrap();
        let bad_ev = cx2.intern("BAD_A").unwrap();
        let bad_enum = cx2
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: bad_ev,
                        value: Some(bad_and),
                    }],
                },
                s,
            )
            .unwrap();
        let loc_var = alloc_var(&mut cx2, "local", int2, None, s);
        let loc_ref = alloc_name(&mut cx2, "local", s);
        let addr_loc = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: loc_ref,
                },
                s,
            )
            .unwrap();
        let bad_ptr_init = cx2
            .alloc(
                HirNode::Ternary {
                    cond: one2,
                    then_expr: zero2,
                    else_expr: addr_loc,
                },
                s,
            )
            .unwrap();
        let p_sym = cx2.intern("p").unwrap();
        let static_p = cx2
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_int2,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(bad_ptr_init)),
                },
                s,
            )
            .unwrap();
        let body2 = cx2
            .alloc(HirNode::Block(vec![loc_var, static_p]), s)
            .unwrap();
        let g_sym = cx2.intern("g").unwrap();
        let g_fn = cx2
            .alloc(
                HirNode::Function {
                    name: g_sym,
                    params: Vec::new(),
                    ret: int2,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body2),
                },
                s,
            )
            .unwrap();
        let root2 = cx2
            .alloc(HirNode::Module(vec![x_var, bad_enum, g_fn]), s)
            .unwrap();
        cx2.set_root(root2);
        let res2 = resolve(&cx2).unwrap();
        assert!(
            res2.diagnostics().len() >= 2,
            "R-5 must reject `0 && x` ICE and `1 ? 0 : &local` static init: {:?}",
            res2.diagnostics()
        );
        let _ = int_ty;
    }

    // R-6: Incomplete forward-declared `enum` must not be compatible with `int`.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let e_tag = cx.intern("IncE").unwrap();
        let e_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(e_tag),
            })
            .unwrap();
        let ptr_e = cx.alloc_type(HirType::Pointer(e_ty)).unwrap();
        let ptr_i = cx.alloc_type(HirType::Pointer(int_ty)).unwrap();
        let ext = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };
        let p_sym = cx.intern("p").unwrap();
        let d1 = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_e,
                    flags: ext,
                    init: None,
                },
                s,
            )
            .unwrap();
        let d2 = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i,
                    flags: ext,
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d1, d2]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-6 incomplete `enum IncE *` must conflict with `int *`"
        );
    }

    // R-7: Zero-length array member in brace-elided aggregate initializer must infer length 2
    // without spurious assignability diagnostics.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let z_arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: Some(0),
            })
            .unwrap();
        let s_tag = cx.intern("ZeroArrS").unwrap();
        let fz = cx.intern("z").unwrap();
        let fx = cx.intern("x").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(fz),
                            ty: z_arr_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(fx),
                            ty: int_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: s_ty,
                length: None,
            })
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let init = HirInit::List(vec![
            InitEntry {
                designators: Vec::new(),
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: Vec::new(),
                value: HirInit::Expr(two),
            },
        ]);
        let a_var = alloc_var(&mut cx, "a", arr_unsized, Some(init), s);
        let root = cx.alloc(HirNode::Module(vec![rec, a_var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-7 zero-length array member brace elision must not error: {:?}",
            res.diagnostics()
        );
        let a_ty = res.node_type(a_var).unwrap();
        assert!(
            matches!(
                res.ty(res.unqualified(a_ty)),
                ResolvedType::Array {
                    length: Some(2),
                    ..
                }
            ),
            "R-7 expected inferred length 2, got {:?}",
            res.ty(res.unqualified(a_ty))
        );
    }

    // R-8: C23 `constexpr bool` initialized from `nullptr`, floats, `(void *)0`, and `(bool)nullptr`.
    {
        let mut cx = HirContext::new();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let void_ptr = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();
        let ce_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };
        let np1 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let f15_sym = cx.intern("1.5").unwrap();
        let f15 = cx.alloc(HirNode::FloatLiteral(f15_sym), s).unwrap();
        let f00_sym = cx.intern("0.0").unwrap();
        let f00 = cx.alloc(HirNode::FloatLiteral(f00_sym), s).unwrap();
        let z0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let vp0 = cx
            .alloc(
                HirNode::Cast {
                    ty: void_ptr,
                    operand: z0,
                },
                s,
            )
            .unwrap();
        let np2 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let bnp = cx
            .alloc(
                HirNode::Cast {
                    ty: bool_ty,
                    operand: np2,
                },
                s,
            )
            .unwrap();
        let mut vars = Vec::new();
        for (nm, expr) in [
            ("b1", np1),
            ("b2", f15),
            ("b3", f00),
            ("b4", vp0),
            ("b5", bnp),
        ] {
            let sym = cx.intern(nm).unwrap();
            let v = cx
                .alloc(
                    HirNode::Var {
                        name: sym,
                        ty: bool_ty,
                        flags: ce_flags,
                        init: Some(HirInit::Expr(expr)),
                    },
                    s,
                )
                .unwrap();
            vars.push(v);
        }
        let root = cx.alloc(HirNode::Module(vars.clone()), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-8 constexpr bool initializers must succeed: {:?}",
            res.diagnostics()
        );
        let expected = [0_i128, 1, 0, 0, 0];
        for (v, exp) in vars.iter().zip(expected) {
            let sid = res.resolution(*v).unwrap();
            assert_eq!(res.constexpr_value(sid), Some(exp));
        }
        assert_eq!(res.const_value(bnp), Some(0));
    }

    // R-9: Empty `{}` initializer on incomplete array must diagnose incomplete array type, while
    // explicit `T[0] = {}` continues to succeed.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let inc_arr = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: None,
            })
            .unwrap();
        let a_bad = alloc_var(&mut cx, "a", inc_arr, Some(HirInit::List(Vec::new())), s);
        let root = cx.alloc(HirNode::Module(vec![a_bad]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-9 `int a[] = {{}};` must report incomplete array diagnostic"
        );

        let mut cx_ok = HirContext::new();
        let int_ok = cx_ok
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let zero_arr = cx_ok
            .alloc_type(HirType::Array {
                element: int_ok,
                length: Some(0),
            })
            .unwrap();
        let a_ok = alloc_var(
            &mut cx_ok,
            "a",
            zero_arr,
            Some(HirInit::List(Vec::new())),
            s,
        );
        let root_ok = cx_ok.alloc(HirNode::Module(vec![a_ok]), s).unwrap();
        cx_ok.set_root(root_ok);
        let res_ok = resolve(&cx_ok).unwrap();
        assert!(
            !res_ok.has_errors(),
            "R-9 explicit `int a[0] = {{}};` must remain valid: {:?}",
            res_ok.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 4 HIR semantic regressions for 64-bit wchar, cyclic hoisted items, wide string signedness, and constexpr bool/float-to-bool"
)]
fn review_batch2_round4_hir_sema_regressions() {
    use crate::{CharEncoding, IntRank, StringEncoding};
    let s = make_span();

    // R-5: 64-bit `wchar_t` must not overflow shift-left when validating `CharEncoding::Wide`.
    {
        let mut cx = HirContext::new();
        cx.set_int_width(IntWidth::W64);
        cx.set_wchar_type(true, IntWidth::W64, IntRank::Int);
        let wchar_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let ch = cx
            .alloc(
                HirNode::CharLiteral {
                    value: u32::from(b'A'),
                    encoding: CharEncoding::Wide,
                },
                s,
            )
            .unwrap();
        let v = alloc_var(&mut cx, "w", wchar_ty, Some(HirInit::Expr(ch)), s);
        let root = cx.alloc(HirNode::Module(vec![v]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-5 64-bit wchar_t literal must succeed: {:?}",
            res.diagnostics()
        );
    }

    // R-6: Cyclic `var_init_hoisted` and `func_param_hoisted` must diagnose cleanly without stack overflow.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let v = alloc_var(&mut cx, "v", i32_ty, None, s);
        cx.set_var_init_hoisted(v, vec![v]);
        let root = cx.alloc(HirNode::Module(vec![v]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-6 cyclic var_init_hoisted must produce a diagnostic"
        );

        let mut cx2 = HirContext::new();
        let i32_ty2 = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let fname = cx2.intern("f").unwrap();
        let pname = cx2.intern("p").unwrap();
        let f = cx2
            .alloc(
                HirNode::Function {
                    name: fname,
                    params: vec![Param {
                        name: Some(pname),
                        ty: i32_ty2,
                    }],
                    ret: i32_ty2,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        cx2.set_func_param_hoisted(f, 0, vec![f]);
        let root2 = cx2.alloc(HirNode::Module(vec![f]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve(&cx2).unwrap();
        assert!(
            res2.has_errors(),
            "R-6 cyclic func_param_hoisted must produce a diagnostic"
        );
    }

    // R-7: Wide/UTF-16/UTF-32 string array initializers require matching element signedness.
    {
        for (enc, elem_signed, elem_width, expect_ok) in [
            (StringEncoding::Utf32, true, IntWidth::W32, false),
            (StringEncoding::Utf32, false, IntWidth::W32, true),
            (StringEncoding::Wide, false, IntWidth::W32, false),
            (StringEncoding::Wide, true, IntWidth::W32, true),
            (StringEncoding::Utf16, true, IntWidth::W16, false),
            (StringEncoding::Utf16, false, IntWidth::W16, true),
            (StringEncoding::Narrow, false, IntWidth::W8, true),
            (StringEncoding::Utf8, true, IntWidth::W8, true),
        ] {
            let mut cx = HirContext::new();
            let elem_ty = cx
                .alloc_type(HirType::Int {
                    signed: elem_signed,
                    width: elem_width,
                })
                .unwrap();
            let arr_ty = cx
                .alloc_type(HirType::Array {
                    element: elem_ty,
                    length: None,
                })
                .unwrap();
            let sym = cx.intern("hi").unwrap();
            let lit = cx.alloc(HirNode::StringLiteral(sym), s).unwrap();
            cx.set_string_literal_encoding(lit, enc);
            let v = alloc_var(&mut cx, "a", arr_ty, Some(HirInit::Expr(lit)), s);
            let root = cx.alloc(HirNode::Module(vec![v]), s).unwrap();
            cx.set_root(root);
            let res = resolve(&cx).unwrap();
            assert_eq!(
                !res.has_errors(),
                expect_ok,
                "R-7 encoding={enc:?} signed={elem_signed} width={elem_width:?} expected ok={expect_ok}, diags={:?}",
                res.diagnostics()
            );
        }
    }

    // R-8: Constant float-to-_Bool handles inf/NaN (f64 and f128), and `constexpr bool` folds
    // constant float arithmetic, comparisons, and `constexpr` float variables (never silently
    // accepting without recording `constexpr_values`).
    {
        let mut cx = HirContext::new();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let f128_ty = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ce_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };

        let inf_sym = cx.intern("1e999").unwrap();
        let inf_lit = cx.alloc(HirNode::FloatLiteral(inf_sym), s).unwrap();
        let inf128_sym = cx.intern("1e9999dl").unwrap();
        let inf128_lit = cx.alloc(HirNode::FloatLiteral(inf128_sym), s).unwrap();
        let one_sym = cx.intern("1.0").unwrap();
        let two_sym = cx.intern("2.0").unwrap();
        let nan_sym = cx.intern("nan").unwrap();

        let cast_inf = cx
            .alloc(
                HirNode::Cast {
                    ty: bool_ty,
                    operand: inf_lit,
                },
                s,
            )
            .unwrap();
        let cast_inf128 = cx
            .alloc(
                HirNode::Cast {
                    ty: bool_ty,
                    operand: inf128_lit,
                },
                s,
            )
            .unwrap();
        let e1 = cx.intern("E_INF").unwrap();
        let e2 = cx.intern("E_INF128").unwrap();
        let en = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![
                        EnumVariant {
                            name: e1,
                            value: Some(cast_inf),
                        },
                        EnumVariant {
                            name: e2,
                            value: Some(cast_inf128),
                        },
                    ],
                },
                s,
            )
            .unwrap();

        // constexpr double d_inf = 1e999; constexpr bool b_inf = d_inf;
        let inf_lit2 = cx.alloc(HirNode::FloatLiteral(inf_sym), s).unwrap();
        let d_inf_sym = cx.intern("d_inf").unwrap();
        let d_inf = cx
            .alloc(
                HirNode::Var {
                    name: d_inf_sym,
                    ty: f64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(inf_lit2)),
                },
                s,
            )
            .unwrap();
        let d_inf_ref = cx.alloc(HirNode::Name(d_inf_sym), s).unwrap();
        let b_inf_sym = cx.intern("b_inf").unwrap();
        let b_inf = cx
            .alloc(
                HirNode::Var {
                    name: b_inf_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(d_inf_ref)),
                },
                s,
            )
            .unwrap();

        // constexpr bool b_cmp = (1.0 == 1.0);
        let l1 = cx.alloc(HirNode::FloatLiteral(one_sym), s).unwrap();
        let l2 = cx.alloc(HirNode::FloatLiteral(one_sym), s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: l1,
                    rhs: l2,
                },
                s,
            )
            .unwrap();
        let b_cmp_sym = cx.intern("b_cmp").unwrap();
        let b_cmp = cx
            .alloc(
                HirNode::Var {
                    name: b_cmp_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();

        // constexpr bool b_add = 1.0 + 2.0;
        let a1 = cx.alloc(HirNode::FloatLiteral(one_sym), s).unwrap();
        let a2 = cx.alloc(HirNode::FloatLiteral(two_sym), s).unwrap();
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: a1,
                    rhs: a2,
                },
                s,
            )
            .unwrap();
        let b_add_sym = cx.intern("b_add").unwrap();
        let b_add = cx
            .alloc(
                HirNode::Var {
                    name: b_add_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(add)),
                },
                s,
            )
            .unwrap();

        // constexpr bool b_nan = nan; (MIR-raised NaN literal converts to true)
        let nan_lit = cx.alloc(HirNode::FloatLiteral(nan_sym), s).unwrap();
        let b_nan_sym = cx.intern("b_nan").unwrap();
        let b_nan = cx
            .alloc(
                HirNode::Var {
                    name: b_nan_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(nan_lit)),
                },
                s,
            )
            .unwrap();

        // constexpr _Decimal128 d128_inf = 1e9999dl; constexpr bool b_128 = d128_inf;
        let inf128_lit2 = cx.alloc(HirNode::FloatLiteral(inf128_sym), s).unwrap();
        let d128_sym = cx.intern("d128_inf").unwrap();
        let d128_var = cx
            .alloc(
                HirNode::Var {
                    name: d128_sym,
                    ty: f128_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(inf128_lit2)),
                },
                s,
            )
            .unwrap();
        let d128_ref = cx.alloc(HirNode::Name(d128_sym), s).unwrap();
        let b_128_sym = cx.intern("b_128").unwrap();
        let b_128 = cx
            .alloc(
                HirNode::Var {
                    name: b_128_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(d128_ref)),
                },
                s,
            )
            .unwrap();

        // Use all constexpr bools in ICE contexts (enum variants).
        let use_syms = [b_inf_sym, b_cmp_sym, b_add_sym, b_nan_sym, b_128_sym];
        let mut variants = Vec::new();
        for (idx, bsym) in use_syms.into_iter().enumerate() {
            let r = cx.alloc(HirNode::Name(bsym), s).unwrap();
            let vname = cx.intern(&format!("USE_{idx}")).unwrap();
            variants.push(EnumVariant {
                name: vname,
                value: Some(r),
            });
        }
        let use_enum = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants,
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![
                    en, d_inf, b_inf, b_cmp, b_add, b_nan, d128_var, b_128, use_enum,
                ]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-8 constexpr bool and inf-to-bool must succeed: {:?}",
            res.diagnostics()
        );
        for node in [b_inf, b_cmp, b_add, b_nan, b_128] {
            let sid = res.resolution(node).unwrap();
            assert_eq!(res.constexpr_value(sid), Some(1));
        }

        // Unfoldable `constexpr bool b = (&g1 == &g2);` must diagnose instead of silently
        // succeeding with no recorded `constexpr_values` entry.
        let mut cx_bad = HirContext::new();
        let bool_bad = cx_bad.alloc_type(HirType::Bool).unwrap();
        let i32_bad = cx_bad
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let g1 = alloc_var(&mut cx_bad, "g1", i32_bad, None, s);
        let g2 = alloc_var(&mut cx_bad, "g2", i32_bad, None, s);
        let g1_s = cx_bad.intern("g1").unwrap();
        let g2_s = cx_bad.intern("g2").unwrap();
        let g1_r = cx_bad.alloc(HirNode::Name(g1_s), s).unwrap();
        let g2_r = cx_bad.alloc(HirNode::Name(g2_s), s).unwrap();
        let a1 = cx_bad
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g1_r,
                },
                s,
            )
            .unwrap();
        let a2 = cx_bad
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g2_r,
                },
                s,
            )
            .unwrap();
        let ptr_eq = cx_bad
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: a1,
                    rhs: a2,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx_bad.intern("b_bad").unwrap();
        let bad_var = cx_bad
            .alloc(
                HirNode::Var {
                    name: bad_sym,
                    ty: bool_bad,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ptr_eq)),
                },
                s,
            )
            .unwrap();
        let _ = i32_ty;
        let root_bad = cx_bad
            .alloc(HirNode::Module(vec![g1, g2, bad_var]), s)
            .unwrap();
        cx_bad.set_root(root_bad);
        let res_bad = resolve(&cx_bad).unwrap();
        assert!(
            res_bad.has_errors(),
            "R-8 unfoldable constexpr bool initializer must be diagnosed"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "consolidated batch 3 round 3 HIR sema regression suite"
)]
fn review_batch3_round3_hir_sema_regressions() {
    let s = make_span();

    // R-2: Cyclic `HirType::Qualified` graphs terminate cleanly in `resolve` instead of looping
    // infinitely inside `strip_hir_type_qualifiers`.
    {
        let mut cx = HirContext::new();
        // Self-referential Qualified cycle: HirTypeId(0) -> HirTypeId(0).
        let cyc_q = cx
            .alloc_type(HirType::Qualified {
                inner: HirTypeId::from_raw(0),
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        assert_eq!(cyc_q, HirTypeId::from_raw(0));
        let placeholder = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let v_sym = cx.intern("v").unwrap();
        let td_sym = cx.intern("T").unwrap();
        let var_node = cx
            .alloc(
                HirNode::Var {
                    name: v_sym,
                    ty: cyc_q,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let td_node = cx
            .alloc(
                HirNode::TypeAlias {
                    name: td_sym,
                    ty: cyc_q,
                },
                s,
            )
            .unwrap();
        let sz_node = cx.alloc(HirNode::SizeofType(cyc_q), s).unwrap();
        let lit0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let cast_node = cx
            .alloc(
                HirNode::Cast {
                    ty: cyc_q,
                    operand: lit0,
                },
                s,
            )
            .unwrap();
        let fn_sym = cx.intern("f").unwrap();
        let e1 = cx.alloc(HirNode::ExprStmt(Some(sz_node)), s).unwrap();
        let e2 = cx.alloc(HirNode::ExprStmt(Some(cast_node)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![e1, e2]), s).unwrap();
        let fn_node = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: placeholder,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![var_node, td_node, fn_node]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-2 cyclic HirType::Qualified must be diagnosed without hanging"
        );
    }

    // R-3: Cyclic expression graphs across `eval_const_bool_guarded`,
    // `is_known_nonnull_static_addr_guarded`, and `is_const_expr_mode_inner` terminate cleanly
    // without stack overflow.
    {
        // (3a) `constexpr bool b = a;` where `a = AddressOf(d)` and `d = Deref(a)`.
        let mut cx = HirContext::new();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let d_id = HirNodeId::from_raw(1);
        let a_node = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: d_id,
                },
                s,
            )
            .unwrap();
        let d_node = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: a_node,
                },
                s,
            )
            .unwrap();
        assert_eq!(d_node, d_id);
        let b_sym = cx.intern("b").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(a_node)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![b_var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-3(3a) AddressOf/Deref cycle must diagnose cleanly"
        );

        // (3b) File-scope `int x = and_node;` where `and_node = LogicalAnd(AddressOf(cl), 0)`
        // and `cl = CompoundLiteral(i32, Expr(and_node))`.
        let mut cx2 = HirContext::new();
        let i32_ty = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let zero = cx2.alloc(HirNode::IntLiteral(0), s).unwrap();
        let and_id = HirNodeId::from_raw(3);
        let cl_node = cx2
            .alloc(
                HirNode::CompoundLiteral {
                    ty: i32_ty,
                    init: HirInit::Expr(and_id),
                },
                s,
            )
            .unwrap();
        let addr_cl = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: cl_node,
                },
                s,
            )
            .unwrap();
        let and_node = cx2
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs: addr_cl,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        assert_eq!(and_node, and_id);
        let x_sym = cx2.intern("x").unwrap();
        let x_var = cx2
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(and_node)),
                },
                s,
            )
            .unwrap();
        let root2 = cx2.alloc(HirNode::Module(vec![x_var]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve(&cx2).unwrap();
        assert!(
            res2.has_errors(),
            "R-3(3b) LogicalAnd/AddressOf/CompoundLiteral cycle must diagnose cleanly"
        );
    }

    // R-4: `is_known_nonnull_static_addr_guarded` handles `Member { arrow: true }`, accepting
    // `constexpr int *q = &p->y;` and `constexpr bool b = (&p->y != nullptr);`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let s_tag = cx.intern("S").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let y_sym = cx.intern("y").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(x_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(y_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_s = cx.alloc_type(HirType::Pointer(s_ty)).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: s_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let addr_g = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref,
                },
                s,
            )
            .unwrap();
        let ce_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };
        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_s,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(addr_g)),
                },
                s,
            )
            .unwrap();
        let p_ref1 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let p_arrow_y1 = cx
            .alloc(
                HirNode::Member {
                    base: p_ref1,
                    field: y_sym,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let addr_py1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: p_arrow_y1,
                },
                s,
            )
            .unwrap();
        let q_sym = cx.intern("q").unwrap();
        let q_var = cx
            .alloc(
                HirNode::Var {
                    name: q_sym,
                    ty: ptr_i32,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(addr_py1)),
                },
                s,
            )
            .unwrap();
        let p_ref2 = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let p_arrow_y2 = cx
            .alloc(
                HirNode::Member {
                    base: p_ref2,
                    field: y_sym,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let addr_py2 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: p_arrow_y2,
                },
                s,
            )
            .unwrap();
        let null_node = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne_node = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: addr_py2,
                    rhs: null_node,
                },
                s,
            )
            .unwrap();
        let b_sym = cx.intern("b").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ne_node)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, g_var, p_var, q_var, b_var]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-4 &p->y in constexpr pointer/bool initializers must succeed, got: {:?}",
            res.diagnostics()
        );
        let b_sym_id = res.resolution(b_var).unwrap();
        assert_eq!(res.constexpr_value(b_sym_id), Some(1));
    }

    // R-10 (HIR side): `HirContext::mark_register_param` diagnoses `&param` in `resolve`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let addr_x = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: x_ref,
                },
                s,
            )
            .unwrap();
        let es = cx.alloc(HirNode::ExprStmt(Some(addr_x)), s).unwrap();
        let ret0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(ret0)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![es, ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let fn_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(x_sym),
                        ty: i32_ty,
                    }],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        cx.mark_register_param(fn_node, 0);
        let root = cx.alloc(HirNode::Module(vec![fn_node]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.diagnostics()
                .iter()
                .any(|d| d.message().contains("register")),
            "R-10 expected register-address diagnostic on &param, got: {:?}",
            res.diagnostics()
        );
    }

    // R-12 (HIR float_lit): reject decimal suffixes on hex floats and suffixes on non-numeric
    // spellings (`inff`, `nanl`, `infdl`).
    {
        for bad in [
            "0x1.0p0df",
            "0x1.0p0dd",
            "0x1.0p0dl",
            "0x1.0p0DF",
            "0x1.0p0DD",
            "0x1.0p0DL",
            "inff",
            "nanl",
            "infdl",
            "-inff",
            "+nanf",
            "infinityf",
            "1.0dF",
            "1.0Dd",
            "1.0Dl",
        ] {
            assert!(
                crate::float_lit::parse_c_float_f32(bad).is_none(),
                "R-12 parse_c_float_f32 must reject `{bad}`"
            );
            assert!(
                crate::float_lit::parse_c_float_f64(bad).is_none(),
                "R-12 parse_c_float_f64 must reject `{bad}`"
            );
            assert!(
                crate::float_lit::parse_c_float_f128_bits(bad).is_none(),
                "R-12 parse_c_float_f128_bits must reject `{bad}`"
            );
        }
        assert!(crate::float_lit::parse_c_float_f64("inf").is_some());
        assert!(crate::float_lit::parse_c_float_f64("-inf").is_some());
        assert!(crate::float_lit::parse_c_float_f64("nan").is_some());
        assert_eq!(crate::float_lit::parse_c_float_f32("0x1.0p0f"), Some(1.0));
        assert_eq!(crate::float_lit::parse_c_float_f32("1.0df"), Some(1.0));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "constructs full HIR graphs covering R-3 qualified array ternary and R-4 constexpr pointer validation"
)]
fn review_batch3_round4_sema_regressions() {
    let s = make_span();

    // R-3: `compute_expr_rank_shape` for `Ternary` peels array-element qualifiers when checking
    // pointee compatibility so `_Static_assert(sizeof(*(c ? b : a)) == 3 * sizeof(int))` succeeds
    // when `b: const int (*)[n]` and `a: int (*)[3]`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
                inner: i32_ty,
            })
            .unwrap();
        let c_sym = cx.intern("c").unwrap();
        let n_sym = cx.intern("n").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();

        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let vla_const_arr = cx
            .alloc_type(HirType::Array {
                element: const_i32,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(vla_const_arr, n_ref);
        let ptr_vla_const = cx.alloc_type(HirType::Pointer(vla_const_arr)).unwrap();

        let fixed_arr = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let ptr_fixed = cx.alloc_type(HirType::Pointer(fixed_arr)).unwrap();

        let c_ref = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let b_ref = cx.alloc(HirNode::Name(b_sym), s).unwrap();
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: c_ref,
                    then_expr: b_ref,
                    else_expr: a_ref,
                },
                s,
            )
            .unwrap();
        let deref = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: tern,
                },
                s,
            )
            .unwrap();
        let sz_deref = cx.alloc(HirNode::SizeofExpr(deref), s).unwrap();
        let twelve = cx.alloc(HirNode::IntLiteral(12), s).unwrap();
        let eq = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: sz_deref,
                    rhs: twelve,
                },
                s,
            )
            .unwrap();
        let sa = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: eq,
                    message: None,
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![sa]), s).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(c_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(n_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(b_sym),
                            ty: ptr_vla_const,
                        },
                        Param {
                            name: Some(a_sym),
                            ty: ptr_fixed,
                        },
                    ],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 qualified pointer-to-array ternary must form composite ICE rank shape: {:?}",
            res.diagnostics()
        );
    }

    // R-4: Constant pointer initializer validation accepts valid C23 `constexpr` negative pointer
    // offset and pointer-equality ternary, while rejecting non-zero integer pointer initializers.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let arr4_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let ce_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };
        let arr_sym = cx.intern("arr").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let q_sym = cx.intern("q").unwrap();
        let g_sym = cx.intern("g").unwrap();
        let r_sym = cx.intern("r").unwrap();

        let arr_var = alloc_var(&mut cx, "arr", arr4_ty, None, s);
        let arr_ref = cx.alloc(HirNode::Name(arr_sym), s).unwrap();
        let idx2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let arr2 = cx
            .alloc(
                HirNode::Index {
                    base: arr_ref,
                    index: idx2,
                },
                s,
            )
            .unwrap();
        let addr_arr2 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: arr2,
                },
                s,
            )
            .unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i32,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(addr_arr2)),
                },
                s,
            )
            .unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let p_sub_1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: p_ref,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let q_var = cx
            .alloc(
                HirNode::Var {
                    name: q_sym,
                    ty: ptr_i32,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(p_sub_1)),
                },
                s,
            )
            .unwrap();
        let g_var = alloc_var(&mut cx, "g", i32_ty, None, s);
        let g_ref1 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let g_ref2 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let g_ref3 = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let ag1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref1,
                },
                s,
            )
            .unwrap();
        let ag2 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref2,
                },
                s,
            )
            .unwrap();
        let ag3 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref3,
                },
                s,
            )
            .unwrap();
        let eq_g = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: ag1,
                    rhs: ag2,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: eq_g,
                    then_expr: ag3,
                    else_expr: np,
                },
                s,
            )
            .unwrap();
        let r_var = cx
            .alloc(
                HirNode::Var {
                    name: r_sym,
                    ty: ptr_i32,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(tern)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(
                HirNode::Module(vec![arr_var, p_var, q_var, g_var, r_var]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-4 valid constexpr pointer initializers must pass HIR sema: {:?}",
            res.diagnostics()
        );

        // Invalid: `static int *sp = 1;` and `constexpr int *cp = 1;` must both produce errors.
        for flags in [
            DeclFlags {
                storage: Some(StorageClass::Static),
                ..DeclFlags::default()
            },
            ce_flags,
        ] {
            let mut bad_cx = HirContext::new();
            let bi32 = bad_cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let bptr = bad_cx.alloc_type(HirType::Pointer(bi32)).unwrap();
            let bname = bad_cx.intern("bad_p").unwrap();
            let one_lit = bad_cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let bvar = bad_cx
                .alloc(
                    HirNode::Var {
                        name: bname,
                        ty: bptr,
                        flags,
                        init: Some(HirInit::Expr(one_lit)),
                    },
                    s,
                )
                .unwrap();
            let broot = bad_cx.alloc(HirNode::Module(vec![bvar]), s).unwrap();
            bad_cx.set_root(broot);
            let bres = resolve(&bad_cx).unwrap();
            assert!(
                bres.has_errors(),
                "R-4 non-zero integer pointer initializer with flags {flags:?} must fail HIR sema"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 1 HIR sema regressions R-3 (file-scope constexpr linkage and flag merging) and R-4 (for-loop init declaration constraints)"
)]
fn review_batch4_round1_r3_r4_hir_sema_regressions() {
    let s = make_span();

    // R-3(a): `static const int x; constexpr int x = 5; int a[x];` where the second declaration
    // uses `StorageClass::Constexpr` directly must succeed and preserve `is_constexpr()` on the
    // merged symbol so `int a[x]` resolves as a constant-length array `[i32; 5]`.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let d1 = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: const_i32,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let five = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let d2 = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: const_i32,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Constexpr),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(five)),
                },
                s,
            )
            .unwrap();
        let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let arr_t = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_t, x_ref);
        let a_decl = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d1, d2, a_decl]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 `static const int x; constexpr int x = 5; int a[x];` must pass: {:?}",
            res.diagnostics()
        );
        let sym_id = res.resolution(d2).unwrap();
        assert_eq!(res.constexpr_value(sym_id), Some(5));
        assert!(matches!(
            res.symbol(sym_id).kind,
            HirSymbolKind::GlobalVar { flags, .. } if flags.is_constexpr()
        ));
    }

    // R-3(b): Redeclaration merging with `StorageClass::ThreadLocal` preserves `is_thread_local()`.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let t_sym = cx.intern("t").unwrap();
        let d1 = cx
            .alloc(
                HirNode::Var {
                    name: t_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        thread_local: true,
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let d2 = cx
            .alloc(
                HirNode::Var {
                    name: t_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        thread_local: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(one)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d1, d2]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 TLS redeclaration must pass: {:?}",
            res.diagnostics()
        );
        let sym_id = res.resolution(d2).unwrap();
        assert!(matches!(
            res.symbol(sym_id).kind,
            HirSymbolKind::GlobalVar { flags, .. } if flags.is_thread_local()
        ));
    }

    // R-3(c): Invalid linkage conflicts: `extern const int y; constexpr int y = 5;` and
    // `constexpr int z = 5; const int z;` must be rejected.
    for (first_flags, first_init, second_flags, second_init, label) in [
        (
            DeclFlags {
                storage: Some(StorageClass::Extern),
                ..DeclFlags::default()
            },
            false,
            DeclFlags {
                constexpr: true,
                ..DeclFlags::default()
            },
            true,
            "extern then constexpr",
        ),
        (
            DeclFlags {
                constexpr: true,
                ..DeclFlags::default()
            },
            true,
            DeclFlags::default(),
            false,
            "constexpr then external-linkage tentative",
        ),
    ] {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let name = cx.intern("v").unwrap();
        let lit1 = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let lit2 = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let d1 = cx
            .alloc(
                HirNode::Var {
                    name,
                    ty: const_i32,
                    flags: first_flags,
                    init: first_init.then_some(HirInit::Expr(lit1)),
                },
                s,
            )
            .unwrap();
        let d2 = cx
            .alloc(
                HirNode::Var {
                    name,
                    ty: const_i32,
                    flags: second_flags,
                    init: second_init.then_some(HirInit::Expr(lit2)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d1, d2]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(res.has_errors(), "R-3 expected linkage error for {label}");
    }

    // R-3(d): Block-scope `extern` shadowed by a local variable must NOT link to a file-scope
    // `constexpr` object (since file-scope `constexpr` has internal linkage per C23 §6.2.2p3/p4).
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_t,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let five = cx.alloc(HirNode::IntLiteral(5), s).unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: const_i32,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(five)),
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let local_x = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(one)),
                },
                s,
            )
            .unwrap();
        let ext_x = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: const_i32,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let inner_blk = cx.alloc(HirNode::Block(vec![ext_x]), s).unwrap();
        let ret0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret_stmt = cx.alloc(HirNode::Return(Some(ret0)), s).unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![local_x, inner_blk, ret_stmt]), s)
            .unwrap();
        let fn_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![g_var, fn_node]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 shadowed extern over file-scope constexpr must pass: {:?}",
            res.diagnostics()
        );
        assert_ne!(
            res.resolution(g_var),
            res.resolution(ext_x),
            "R-3 shadowed block-scope `extern` must create a distinct external symbol, not link to file-scope internal `constexpr`"
        );
    }

    // R-4: `resolve_for` rejects non-automatic variables, `typedef`, and function declarations in
    // `for` init (both direct and wrapped in `HirNode::Block`), while accepting automatic
    // variables (`auto`, `register`, unqualified, automatic `constexpr`), tags, `StaticAssert`,
    // and `ExprStmt`.
    let run_for_init = |build_init: &dyn Fn(&mut HirContext, HirTypeId) -> HirNodeId| -> bool {
        let mut cx = HirContext::new();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let init = build_init(&mut cx, i32_t);
        let empty = cx.alloc(HirNode::Block(Vec::new()), s).unwrap();
        let for_node = cx
            .alloc(
                HirNode::For {
                    init: Some(init),
                    cond: None,
                    step: None,
                    body: empty,
                },
                s,
            )
            .unwrap();
        let f_sym = cx.intern("f").unwrap();
        let body = cx.alloc(HirNode::Block(vec![for_node]), s).unwrap();
        let fn_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![fn_node]), s).unwrap();
        cx.set_root(root);
        resolve(&cx).unwrap().has_errors()
    };

    // Rejected `for`-init forms:
    for (label, flags) in [
        (
            "static",
            DeclFlags {
                storage: Some(StorageClass::Static),
                ..DeclFlags::default()
            },
        ),
        (
            "extern",
            DeclFlags {
                storage: Some(StorageClass::Extern),
                ..DeclFlags::default()
            },
        ),
        (
            "static _Thread_local",
            DeclFlags {
                storage: Some(StorageClass::Static),
                thread_local: true,
                ..DeclFlags::default()
            },
        ),
        (
            "static constexpr",
            DeclFlags {
                storage: Some(StorageClass::Static),
                constexpr: true,
                ..DeclFlags::default()
            },
        ),
    ] {
        let has_err = run_for_init(&|cx, i32_t| {
            let n = cx.intern("i").unwrap();
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            let init = if flags.storage == Some(StorageClass::Extern) {
                None
            } else {
                Some(HirInit::Expr(zero))
            };
            cx.alloc(
                HirNode::Var {
                    name: n,
                    ty: i32_t,
                    flags,
                    init,
                },
                s,
            )
            .unwrap()
        });
        assert!(has_err, "R-4 `for` init with {label} var must be rejected");
    }

    assert!(
        run_for_init(&|cx, i32_t| {
            let n = cx.intern("T").unwrap();
            cx.alloc(HirNode::TypeAlias { name: n, ty: i32_t }, s)
                .unwrap()
        }),
        "R-4 `for` init with typedef must be rejected"
    );
    assert!(
        run_for_init(&|cx, i32_t| {
            let n = cx.intern("g").unwrap();
            cx.alloc(
                HirNode::Function {
                    name: n,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap()
        }),
        "R-4 `for` init with function declaration must be rejected"
    );
    assert!(
        run_for_init(&|cx, i32_t| {
            let i_n = cx.intern("i").unwrap();
            let j_n = cx.intern("j").unwrap();
            let z1 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            let z2 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let v1 = cx
                .alloc(
                    HirNode::Var {
                        name: i_n,
                        ty: i32_t,
                        flags: DeclFlags {
                            storage: Some(StorageClass::Static),
                            ..DeclFlags::default()
                        },
                        init: Some(HirInit::Expr(z1)),
                    },
                    s,
                )
                .unwrap();
            let v2 = cx
                .alloc(
                    HirNode::Var {
                        name: j_n,
                        ty: i32_t,
                        flags: DeclFlags {
                            storage: Some(StorageClass::Static),
                            ..DeclFlags::default()
                        },
                        init: Some(HirInit::Expr(z2)),
                    },
                    s,
                )
                .unwrap();
            cx.alloc(HirNode::Block(vec![v1, v2]), s).unwrap()
        }),
        "R-4 `for` init Block containing static vars must be rejected"
    );

    // Accepted `for`-init forms:
    for (label, flags) in [
        ("unqualified", DeclFlags::default()),
        (
            "auto",
            DeclFlags {
                storage: Some(StorageClass::Auto),
                ..DeclFlags::default()
            },
        ),
        (
            "register",
            DeclFlags {
                storage: Some(StorageClass::Register),
                ..DeclFlags::default()
            },
        ),
        (
            "automatic constexpr",
            DeclFlags {
                constexpr: true,
                ..DeclFlags::default()
            },
        ),
    ] {
        let has_err = run_for_init(&|cx, i32_t| {
            let n = cx.intern("i").unwrap();
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            cx.alloc(
                HirNode::Var {
                    name: n,
                    ty: i32_t,
                    flags,
                    init: Some(HirInit::Expr(zero)),
                },
                s,
            )
            .unwrap()
        });
        assert!(!has_err, "R-4 `for` init with {label} var must be accepted");
    }
    assert!(
        !run_for_init(&|cx, _| {
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            cx.alloc(
                HirNode::StaticAssert {
                    cond: one,
                    message: None,
                },
                s,
            )
            .unwrap()
        }),
        "R-4 `for` init with StaticAssert must be accepted"
    );
    assert!(
        !run_for_init(&|cx, _| {
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            cx.alloc(HirNode::ExprStmt(Some(zero)), s).unwrap()
        }),
        "R-4 `for` init with ExprStmt must be accepted"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies R-2 unnamed record members, R-4 layout-free constant array bounds, and R-5 target pointer-width round-trips"
)]
fn review_batch4_round2_r2_r4_r5_hir_regressions() {
    let s = make_span();

    // R-2: Unnamed non-bitfield non-record field must be diagnosed by HIR sema.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let tag = cx.intern("Bad").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields: vec![Field {
                        name: None,
                        ty: i32_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-2 unnamed non-bitfield non-record member must fail HIR sema"
        );
    }

    // R-4: Layout-dependent constant array bounds (`int a[sizeof(int)]`) must NOT be treated as
    // VLAs in layout-free resolution (`resolve(&cx)`), while real runtime VLAs (`int a[n]`) still
    // produce VLA diagnostics.
    {
        let mut cx = HirContext::new();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let sz_int = cx.alloc(HirNode::SizeofType(i32_t), s).unwrap();
        let arr_sz = cx
            .alloc_type(HirType::Array {
                element: i32_t,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_sz, sz_int);

        // `_Static_assert(sizeof(int[sizeof(int)]) > 0, "");`
        let sz_arr = cx.alloc(HirNode::SizeofType(arr_sz), s).unwrap();
        let zero_sa = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let cond_sa = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Gt,
                    lhs: sz_arr,
                    rhs: zero_sa,
                },
                s,
            )
            .unwrap();
        let sa = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: cond_sa,
                    message: None,
                },
                s,
            )
            .unwrap();

        // `static int s = sizeof(int[sizeof(int)]);`
        let sz_arr_s = cx.alloc(HirNode::SizeofType(arr_sz), s).unwrap();
        let s_sym = cx.intern("s").unwrap();
        let static_s = cx
            .alloc(
                HirNode::Var {
                    name: s_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(sz_arr_s)),
                },
                s,
            )
            .unwrap();

        // `int f(void) { goto done; int a[sizeof(int)] = { 1, 2 }; int *p = (int[sizeof(int)]){ 3 }; done: return _Generic(0, int[sizeof(int)]: 1, default: 2); }`
        let done_lbl = cx.intern("done").unwrap();
        let goto_done = cx.alloc(HirNode::Goto(done_lbl), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let a_sym = cx.intern("a").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_sz,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(one),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(two),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let three = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let cl = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: arr_sz,
                    init: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(three),
                    }]),
                },
                s,
            )
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(cl)),
                },
                s,
            )
            .unwrap();
        let ctrl = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let g1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let g2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_sel = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: ctrl,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(arr_sz),
                            expr: g1,
                        },
                        GenericAssociation { ty: None, expr: g2 },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(gen_sel)), s).unwrap();
        let lbl = cx
            .alloc(
                HirNode::Label {
                    name: done_lbl,
                    body: ret,
                },
                s,
            )
            .unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![goto_done, a_var, p_var, lbl]), s)
            .unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![sa, static_s, func]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-4 layout-free resolution must accept layout-dependent ICE array bounds: {:?}",
            res.diagnostics()
        );
    }

    // R-5: Pointer-to-int round-trip static initializer must use `cx.pointer_width()` in
    // layout-free mode rather than hardcoding 64 bits.
    for (ptr_w, cast_w, expect_ok) in [
        (IntWidth::W32, IntWidth::W32, true),
        (IntWidth::W16, IntWidth::W16, true),
        (IntWidth::W32, IntWidth::W16, false),
    ] {
        let mut cx = HirContext::new();
        cx.set_pointer_width(ptr_w);
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_t)).unwrap();
        let uint_cast = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: cast_w,
            })
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: i32_t,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let addr_g = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref,
                },
                s,
            )
            .unwrap();
        let to_int = cx
            .alloc(
                HirNode::Cast {
                    ty: uint_cast,
                    operand: addr_g,
                },
                s,
            )
            .unwrap();
        let four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: to_int,
                    rhs: four,
                },
                s,
            )
            .unwrap();
        let to_ptr = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_i32,
                    operand: add,
                },
                s,
            )
            .unwrap();
        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i32,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(to_ptr)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![g_var, p_var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert_eq!(
            !res.has_errors(),
            expect_ok,
            "R-5 ptr_w={ptr_w:?} cast_w={cast_w:?}: diagnostics={:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 3 HIR semantic regressions for cyclic Ternary/CompoundLiteral (R-3, R-4) and reused HirTypeId RankShape capture (R-11)"
)]
fn review_batch4_round3_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();

    // R-3: Cyclic HIR `Ternary` in `is_const_ptr_init_expr` must not stack overflow.
    for (cond_val, is_constexpr) in [(1, false), (1, true), (0, true)] {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_ty = cx.alloc_type(HirType::Pointer(int_ty)).unwrap();
        let cond = cx.alloc(HirNode::IntLiteral(cond_val), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let tern_id = HirNodeId::from_raw(2);
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond,
                    then_expr: if cond_val != 0 { tern_id } else { zero },
                    else_expr: if cond_val != 0 { zero } else { tern_id },
                },
                s,
            )
            .unwrap();
        assert_eq!(tern, tern_id);
        let p_sym = cx.intern("p").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        constexpr: is_constexpr,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(tern)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-3 cyclic Ternary (cond={cond_val}, constexpr={is_constexpr}) must diagnose cleanly"
        );
    }

    // R-4: Cyclic HIR `CompoundLiteral` in `is_const_init_for_type_mode_inner` (constexpr record)
    // must not stack overflow.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("S").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let cl_id = HirNodeId::from_raw(1);
        let cl = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: s_ty,
                    init: HirInit::Expr(cl_id),
                },
                s,
            )
            .unwrap();
        assert_eq!(cl, cl_id);
        let var_sym = cx.intern("s").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: var_sym,
                    ty: s_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(cl)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![rec, var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-4 cyclic CompoundLiteral constexpr record must diagnose cleanly"
        );
    }

    // R-11(a): Reusing the same `HirTypeId` (`Pointer(Tag(S))`) as a `HirType::Function` return
    // type and parameter type after a prototype-scope `Record` shadows outer `S` must not corrupt
    // the function return type's `RankShape`.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("S").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let outer_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let inner_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let tag_s = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_s = cx.alloc_type(HirType::Pointer(tag_s)).unwrap();
        // Function type reusing `ptr_s` for both `ret` and `params[0]`, with `inner_rec` hoisted
        // on `params[0]` so `ptr_s` resolves to outer `S` for `ret` and inner `S` for `params[0]`.
        let fn_ty = cx
            .alloc_type(HirType::Function {
                params: vec![ptr_s],
                ret: ptr_s,
                variadic: false,
            })
            .unwrap();
        cx.set_func_type_param_hoisted(fn_ty, 0, vec![inner_rec]);
        let func_ptr_ty = cx.alloc_type(HirType::Pointer(fn_ty)).unwrap();
        let fp_sym = cx.intern("fp").unwrap();
        let fp_var = cx
            .alloc(
                HirNode::Var {
                    name: fp_sym,
                    ty: func_ptr_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        // Call `(*fp)(0)` and select via `_Generic` against outer `struct S *`: must match outer!
        let fp_ref = cx.alloc(HirNode::Name(fp_sym), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let call = cx
            .alloc(
                HirNode::Call {
                    callee: fp_ref,
                    args: vec![zero],
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let generic_sel = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: call,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ptr_s),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let ret_stmt = cx.alloc(HirNode::Return(Some(generic_sel)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret_stmt]), s).unwrap();
        let test_sym = cx.intern("test").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: test_sym,
                    params: Vec::new(),
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![outer_rec, fp_var, func]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-11(a) reused HirTypeId in HirType::Function must resolve cleanly: {:?}",
            res.diagnostics()
        );
        assert_eq!(
            res.generic_selection(generic_sel),
            Some(0),
            "R-11(a) return type RankShape must preserve outer `struct S *` (select assoc 0)"
        );
    }

    // R-11(b): Reusing the same `HirTypeId` as `HirType::Array` element type and inside a
    // `len_expr` sub-scope that shadows tag `S` must not corrupt the array element's `RankShape`.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("S").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let outer_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let inner_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let tag_s = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_s = cx.alloc_type(HirType::Pointer(tag_s)).unwrap();
        // Prototype-scope function type inside `sizeof` length expression reusing `ptr_s` after
        // hoisting `inner_rec`.
        let inner_fn_ty = cx
            .alloc_type(HirType::Function {
                params: vec![ptr_s],
                ret: int_ty,
                variadic: false,
            })
            .unwrap();
        cx.set_func_type_param_hoisted(inner_fn_ty, 0, vec![inner_rec]);
        let inner_ptr_ty = cx.alloc_type(HirType::Pointer(inner_fn_ty)).unwrap();
        let sz_expr = cx.alloc(HirNode::SizeofType(inner_ptr_ty), s).unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: ptr_s,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_ty, sz_expr);
        let a_sym = cx.intern("a").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let ptr_ptr_s = cx.alloc_type(HirType::Pointer(ptr_s)).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let generic_sel = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: a_ref,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ptr_ptr_s),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let ret_stmt = cx.alloc(HirNode::Return(Some(generic_sel)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![a_var, ret_stmt]), s).unwrap();
        let test_sym = cx.intern("test_arr").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: test_sym,
                    params: Vec::new(),
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![outer_rec, func]), s).unwrap();
        cx.set_root(root);
        let lp64 = ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: IntWidth::W32,
        };
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-11(b) reused HirTypeId in HirType::Array must resolve cleanly: {:?}",
            res.diagnostics()
        );
        assert_eq!(
            res.generic_selection(generic_sel),
            Some(0),
            "R-11(b) array element RankShape must preserve outer `struct S **` (select assoc 0)"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 5 HIR semantic regressions (R-5 atomic constraints, R-6 anonymous tags, R-7 tentative GlobalVar kind, R-8 shared specifier/alias cleanup)"
)]
fn review_batch4_round5_hir_regressions() {
    let s = make_span();

    // R-5: `_Atomic` applied to resolved array/function types (direct or via typedef) must be
    // diagnosed and must never push `is_atomic` onto array elements; `_Atomic(type-name)` marked
    // with `mark_atomic_specifier_type` must reject qualified and already-atomic operand types.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr4_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let arr_td_sym = cx.intern("Arr4").unwrap();
        let arr_td = cx
            .alloc(
                HirNode::TypeAlias {
                    name: arr_td_sym,
                    ty: arr4_ty,
                },
                s,
            )
            .unwrap();
        let arr_td_ref = cx.alloc_type(HirType::Named(arr_td_sym)).unwrap();
        let atomic_arr = cx
            .alloc_type(HirType::Qualified {
                inner: arr_td_ref,
                qualifiers: Qualifiers {
                    is_atomic: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let v_arr = alloc_var(&mut cx, "a", atomic_arr, None, s);

        let fn_ty = cx
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let atomic_fn = cx
            .alloc_type(HirType::Qualified {
                inner: fn_ty,
                qualifiers: Qualifiers {
                    is_atomic: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let fn_td_sym = cx.intern("AF").unwrap();
        let fn_alias = cx
            .alloc(
                HirNode::TypeAlias {
                    name: fn_td_sym,
                    ty: atomic_fn,
                },
                s,
            )
            .unwrap();

        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let ci_sym = cx.intern("CI").unwrap();
        let ci_td = cx
            .alloc(
                HirNode::TypeAlias {
                    name: ci_sym,
                    ty: const_i32,
                },
                s,
            )
            .unwrap();
        let ci_ref = cx.alloc_type(HirType::Named(ci_sym)).unwrap();
        let atomic_spec_ci = cx
            .alloc_type(HirType::Qualified {
                inner: ci_ref,
                qualifiers: Qualifiers {
                    is_atomic: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        cx.mark_atomic_specifier_type(atomic_spec_ci);
        let v_ci = alloc_var(&mut cx, "x_ci", atomic_spec_ci, None, s);

        let root = cx
            .alloc(
                HirNode::Module(vec![arr_td, v_arr, fn_alias, ci_td, v_ci]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(res.has_errors(), "R-5 invalid _Atomic types must diagnose");
        let msgs: Vec<&str> = res
            .diagnostics()
            .iter()
            .map(stratum_diagnostics::Diagnostic::message)
            .collect();
        assert!(
            msgs.iter().any(|m| m.contains("array")),
            "expected array diagnostic, got {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("function")),
            "expected function diagnostic, got {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("qualified")),
            "expected qualified diagnostic, got {msgs:?}"
        );
        // Ensure `_Atomic` was NOT pushed down onto the array's element type.
        let a_ty = res.node_type(v_arr).unwrap();
        let a_unqual = res.ty(res.unqualified(a_ty));
        assert!(
            matches!(a_unqual, ResolvedType::Array { element, .. } if !res.qualifiers(*element).is_atomic),
            "R-5 must not rewrite atomic array into array of atomic elements (got {a_unqual:?})"
        );
    }

    // R-6: Pinned `inline_type_def` anonymous records/enums resolve to their distinct definitions,
    // same-scope anonymous struct + anonymous union do not clobber each other, and outer-scope
    // anonymous structs do not leak into inner scopes.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let fa = cx.intern("a").unwrap();
        let fb = cx.intern("b").unwrap();
        let fu = cx.intern("u").unwrap();
        let e1v = cx.intern("E1").unwrap();
        let e2v = cx.intern("E2").unwrap();

        let r1 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(fa),
                        ty: i32_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let r2 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(fb),
                        ty: f64_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let u1 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: None,
                    fields: vec![Field {
                        name: Some(fu),
                        ty: i32_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let e1 = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e1v,
                        value: None,
                    }],
                },
                s,
            )
            .unwrap();
        let e2 = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: e2v,
                        value: None,
                    }],
                },
                s,
            )
            .unwrap();

        let t1 = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let t2 = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        cx.set_inline_type_def(t1, r1);
        cx.set_inline_type_def(t2, r2);

        let te1 = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: None,
            })
            .unwrap();
        let te2 = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: None,
            })
            .unwrap();
        cx.set_inline_type_def(te1, e1);
        cx.set_inline_type_def(te2, e2);

        // Unpinned struct reference after both anonymous struct `r2` and anonymous union `u1`:
        // must still resolve to `r2` because `last_anon_struct` and `last_anon_union` are split.
        let t_unpinned_s = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let v1 = alloc_var(&mut cx, "v1", t1, None, s);
        let v2 = alloc_var(&mut cx, "v2", t2, None, s);
        let v_s = alloc_var(&mut cx, "vs", t_unpinned_s, None, s);
        let ve1 = alloc_var(&mut cx, "ve1", te1, None, s);
        let ve2 = alloc_var(&mut cx, "ve2", te2, None, s);

        // Inside an inner function body, an unpinned anonymous struct reference must NOT leak
        // outer-scope `r2`.
        let t_inner_s = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let t_inner_ptr = cx.alloc_type(HirType::Pointer(t_inner_s)).unwrap();
        let inner_var = alloc_var(&mut cx, "p_inner", t_inner_ptr, None, s);
        let fn_body = cx.alloc(HirNode::Block(vec![inner_var]), s).unwrap();
        let fn_sym = cx.intern("check_inner").unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(fn_body),
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![r1, r2, u1, e1, e2, v1, v2, v_s, ve1, ve2, func]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-6 pinned & split anonymous tags must resolve cleanly: {:?}",
            res.diagnostics()
        );
        let rec1 = res.record_for_node(r1).unwrap();
        let rec2 = res.record_for_node(r2).unwrap();
        let enum1 = res.enum_for_node(e1).unwrap();
        let enum2 = res.enum_for_node(e2).unwrap();
        assert_ne!(rec1, rec2);
        assert_ne!(enum1, enum2);
        assert_eq!(
            *res.ty(res.node_type(v1).unwrap()),
            ResolvedType::Record(rec1)
        );
        assert_eq!(
            *res.ty(res.node_type(v2).unwrap()),
            ResolvedType::Record(rec2)
        );
        assert_eq!(
            *res.ty(res.node_type(v_s).unwrap()),
            ResolvedType::Record(rec2)
        );
        assert_eq!(
            *res.ty(res.node_type(ve1).unwrap()),
            ResolvedType::Enum(enum1)
        );
        assert_eq!(
            *res.ty(res.node_type(ve2).unwrap()),
            ResolvedType::Enum(enum2)
        );
        let inner_ty = res.ty(res.node_type(inner_var).unwrap());
        assert!(
            matches!(inner_ty, ResolvedType::Pointer(p) if *res.ty(*p) != ResolvedType::Record(rec2)),
            "R-6 inner-scope unpinned anonymous struct must not silently bind to outer-scope r2 (got {inner_ty:?})"
        );
    }

    // R-7: File-scope tentative definitions following file-scope or block-scope `extern`
    // declarations must update `HirSymbolKind::GlobalVar { node, flags }`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let extern_flags = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };
        let gx_sym = cx.intern("gx").unwrap();
        let gx_ext = cx
            .alloc(
                HirNode::Var {
                    name: gx_sym,
                    ty: i32_ty,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let gx_tent = cx
            .alloc(
                HirNode::Var {
                    name: gx_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();

        let bx_sym = cx.intern("bx").unwrap();
        let bx_block_ext = cx
            .alloc(
                HirNode::Var {
                    name: bx_sym,
                    ty: i32_ty,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let f_body = cx.alloc(HirNode::Block(vec![bx_block_ext]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_node = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f_body),
                },
                s,
            )
            .unwrap();
        let bx_tent = cx
            .alloc(
                HirNode::Var {
                    name: bx_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(HirNode::Module(vec![gx_ext, gx_tent, f_node, bx_tent]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());

        let gx_id = res.resolution(gx_tent).unwrap();
        assert_eq!(res.resolution(gx_ext), Some(gx_id));
        assert_eq!(
            res.symbol(gx_id).kind,
            HirSymbolKind::GlobalVar {
                node: gx_tent,
                flags: DeclFlags::default(),
            },
            "R-7 file-scope tentative def after file-scope extern must update GlobalVar node & flags"
        );

        let bx_id = res.resolution(bx_tent).unwrap();
        assert_eq!(res.resolution(bx_block_ext), Some(bx_id));
        assert_eq!(
            res.symbol(bx_id).kind,
            HirSymbolKind::GlobalVar {
                node: bx_tent,
                flags: DeclFlags::default(),
            },
            "R-7 file-scope tentative def after block-scope extern must update GlobalVar node & flags"
        );
    }

    // R-8: Failed `HirType::Named` re-resolution clears stale `type_alias_resolutions` so
    // `record_node_type_alias` never copies a stale alias onto an errored node, while a shared
    // specifier marked with `mark_decl_specifier_type` resolves once before declarator shadowing.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let t_sym = cx.intern("T").unwrap();
        let outer_td = cx
            .alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: i32_ty,
                },
                s,
            )
            .unwrap();
        // Unpinned reused `HirType::Named("T")` after local `Var("T")` shadows `T`:
        let t_ref_unpinned = cx.alloc_type(HirType::Named(t_sym)).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let local_t = cx
            .alloc(
                HirNode::Var {
                    name: t_sym,
                    ty: t_ref_unpinned,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(one)),
                },
                s,
            )
            .unwrap();
        let y_sym = cx.intern("y").unwrap();
        let local_y = cx
            .alloc(
                HirNode::Var {
                    name: y_sym,
                    ty: t_ref_unpinned,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![local_t, local_y]), s).unwrap();
        let fn_sym = cx.intern("stale_alias").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![outer_td, func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(res.has_errors(), "unpinned shadowed Named type must error");
        assert_eq!(
            res.type_alias_resolution(t_ref_unpinned),
            None,
            "R-8 failed HirType::Named resolution must clear stale type_alias_resolutions"
        );
        assert_eq!(
            res.node_type_alias_resolution(local_y),
            None,
            "R-8 errored node must not inherit stale type alias resolution"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 2 HIR sema fixes R-4, R-5, R-6, R-7, and R-9"
)]
fn review_batch5_round2_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    use crate::{
        BinaryOp, DeclFlags, GenericAssociation, HirInit, HirSymbolKind, Param, Qualifiers, UnaryOp,
    };

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-9: `ResolvedHir::layout()` records the exact `Option<ResolveLayout>` used during resolution.
    {
        let mut cx = HirContext::new();
        let root = cx.alloc(HirNode::Module(Vec::new()), s).unwrap();
        cx.set_root(root);
        assert_eq!(resolve(&cx).unwrap().layout(), None);
        assert_eq!(
            resolve_with_layout(&cx, Some(lp64)).unwrap().layout(),
            Some(lp64)
        );
    }

    // R-4: `eval_const_bool_guarded` converts scalar `CompoundLiteral`s through their target type
    // and rejects overflowing float-to-int, pointer-to-int, and non-null int-to-pointer literals.
    {
        let make_constexpr_bool = |build_init: &dyn Fn(&mut HirContext) -> HirNodeId| {
            let mut cx = HirContext::new();
            let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
            let init_expr = build_init(&mut cx);
            let b_sym = cx.intern("b").unwrap();
            let b_var = cx
                .alloc(
                    HirNode::Var {
                        name: b_sym,
                        ty: bool_ty,
                        flags: DeclFlags {
                            constexpr: true,
                            ..DeclFlags::default()
                        },
                        init: Some(HirInit::Expr(init_expr)),
                    },
                    s,
                )
                .unwrap();
            let g_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let g_sym = cx.intern("g").unwrap();
            let g_var = cx
                .alloc(
                    HirNode::Var {
                        name: g_sym,
                        ty: g_ty,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![g_var, b_var]), s).unwrap();
            cx.set_root(root);
            let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
            (cx, res, b_var)
        };

        // `constexpr bool b = (int){ 0.5 };` -> false (0)
        let (_, res_f_trunc, b_var) = make_constexpr_bool(&|cx| {
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let half = cx.intern("0.5").unwrap();
            let half_node = cx.alloc(HirNode::FloatLiteral(half), s).unwrap();
            cx.alloc(
                HirNode::CompoundLiteral {
                    ty: i32_ty,
                    init: HirInit::Expr(half_node),
                },
                s,
            )
            .unwrap()
        });
        assert!(!res_f_trunc.has_errors(), "{:?}", res_f_trunc.diagnostics());
        assert_eq!(
            res_f_trunc.constexpr_value(res_f_trunc.resolution(b_var).unwrap()),
            Some(0)
        );

        // `constexpr bool b = (signed char){ 256 };` -> false (0)
        let (_, res_i8_wrap, b_var) = make_constexpr_bool(&|cx| {
            let i8_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W8,
                })
                .unwrap();
            let lit = cx.alloc(HirNode::IntLiteral(256), s).unwrap();
            cx.alloc(
                HirNode::CompoundLiteral {
                    ty: i8_ty,
                    init: HirInit::Expr(lit),
                },
                s,
            )
            .unwrap()
        });
        assert!(!res_i8_wrap.has_errors(), "{:?}", res_i8_wrap.diagnostics());
        assert_eq!(
            res_i8_wrap.constexpr_value(res_i8_wrap.resolution(b_var).unwrap()),
            Some(0)
        );

        // `constexpr bool b = (int){ 1e50 };` -> rejected
        let (_, res_ovf, _) = make_constexpr_bool(&|cx| {
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let big = cx.intern("1e50").unwrap();
            let big_node = cx.alloc(HirNode::FloatLiteral(big), s).unwrap();
            cx.alloc(
                HirNode::CompoundLiteral {
                    ty: i32_ty,
                    init: HirInit::Expr(big_node),
                },
                s,
            )
            .unwrap()
        });
        assert!(res_ovf.has_errors(), "R-4 (int){{1e50}} must error");

        // `constexpr bool b = (int){ &g };` -> rejected
        let (_, res_ptr_to_int, _) = make_constexpr_bool(&|cx| {
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let g_sym = cx.intern("g").unwrap();
            let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
            let addr = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: g_ref,
                    },
                    s,
                )
                .unwrap();
            cx.alloc(
                HirNode::CompoundLiteral {
                    ty: i32_ty,
                    init: HirInit::Expr(addr),
                },
                s,
            )
            .unwrap()
        });
        assert!(res_ptr_to_int.has_errors(), "R-4 (int){{&g}} must error");

        // `constexpr bool b = (int *){ 1 };` -> rejected
        let (_, res_int_to_ptr, _) = make_constexpr_bool(&|cx| {
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let ptr_ty = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            cx.alloc(
                HirNode::CompoundLiteral {
                    ty: ptr_ty,
                    init: HirInit::Expr(one),
                },
                s,
            )
            .unwrap()
        });
        assert!(res_int_to_ptr.has_errors(), "R-4 (int *){{1}} must error");
    }

    // R-5: `eval_const_static_addr_guarded` validates untaken ternary branch for const-exprness.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let local_sym = cx.intern("local").unwrap();
        let local_var = cx
            .alloc(
                HirNode::Var {
                    name: local_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let g_addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref,
                },
                s,
            )
            .unwrap();
        let l_ref = cx.alloc(HirNode::Name(local_sym), s).unwrap();
        let l_addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: l_ref,
                },
                s,
            )
            .unwrap();
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: one,
                    then_expr: g_addr,
                    else_expr: l_addr,
                },
                s,
            )
            .unwrap();
        let add0 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: tern,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: add0,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let b_sym = cx.intern("b1").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(ne)),
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![local_var, b_var]), s).unwrap();
        let fn_sym = cx.intern("f").unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![g_var, func]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res.has_errors(),
            "R-5 untaken local address in static-addr ternary must error"
        );
    }

    // R-6: `_Atomic` must not be stripped/merged as a CVR qualifier in `ternary_type` or `Sub`.
    {
        // (a) `c ? vp : ap` produces `void *`, not `_Atomic void *`, so `_Generic(..., void *: 1, default: 2)` picks 1.
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let void_ptr_ty = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();
        let atomic_i32_ty = cx
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_atomic: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let atomic_ptr_ty = cx.alloc_type(HirType::Pointer(atomic_i32_ty)).unwrap();
        let c_sym = cx.intern("c").unwrap();
        let vp_sym = cx.intern("vp").unwrap();
        let ap_sym = cx.intern("ap").unwrap();
        let c_ref = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let vp_ref = cx.alloc(HirNode::Name(vp_sym), s).unwrap();
        let ap_ref = cx.alloc(HirNode::Name(ap_sym), s).unwrap();
        let tern = cx
            .alloc(
                HirNode::Ternary {
                    cond: c_ref,
                    then_expr: vp_ref,
                    else_expr: ap_ref,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let generic_node = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: tern,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(void_ptr_ty),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(generic_node)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let owner_fn_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: owner_fn_sym,
                    params: vec![
                        Param {
                            name: Some(c_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(vp_sym),
                            ty: void_ptr_ty,
                        },
                        Param {
                            name: Some(ap_sym),
                            ty: atomic_ptr_ty,
                        },
                    ],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics());
        assert_eq!(
            res.generic_selection(generic_node),
            Some(0),
            "R-6 `c ? vp : ap` must match `void *`, not `_Atomic void *`"
        );

        // (b) `*(c ? ap : p) = 1` and `ap - p` must both error when one side is `_Atomic`.
        let mut cx2 = HirContext::new();
        let i32_ty = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx2.alloc_type(HirType::Void).unwrap();
        let int_ptr_ty = cx2.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let atomic_i32_ty = cx2
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_atomic: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let atomic_ptr_ty = cx2.alloc_type(HirType::Pointer(atomic_i32_ty)).unwrap();
        let c_sym = cx2.intern("c").unwrap();
        let ap_sym = cx2.intern("ap").unwrap();
        let p_sym = cx2.intern("p").unwrap();
        let c_ref = cx2.alloc(HirNode::Name(c_sym), s).unwrap();
        let ap_ref1 = cx2.alloc(HirNode::Name(ap_sym), s).unwrap();
        let p_ref1 = cx2.alloc(HirNode::Name(p_sym), s).unwrap();
        let tern = cx2
            .alloc(
                HirNode::Ternary {
                    cond: c_ref,
                    then_expr: ap_ref1,
                    else_expr: p_ref1,
                },
                s,
            )
            .unwrap();
        let deref = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: tern,
                },
                s,
            )
            .unwrap();
        let one = cx2.alloc(HirNode::IntLiteral(1), s).unwrap();
        let assign = cx2
            .alloc(
                HirNode::Assign {
                    op: None,
                    target: deref,
                    value: one,
                },
                s,
            )
            .unwrap();
        let s1 = cx2.alloc(HirNode::ExprStmt(Some(assign)), s).unwrap();
        let ap_ref2 = cx2.alloc(HirNode::Name(ap_sym), s).unwrap();
        let p_ref2 = cx2.alloc(HirNode::Name(p_sym), s).unwrap();
        let sub = cx2
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: ap_ref2,
                    rhs: p_ref2,
                },
                s,
            )
            .unwrap();
        let s2 = cx2.alloc(HirNode::ExprStmt(Some(sub)), s).unwrap();
        let body = cx2.alloc(HirNode::Block(vec![s1, s2]), s).unwrap();
        let fn_sym = cx2.intern("f").unwrap();
        let func = cx2
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: vec![
                        Param {
                            name: Some(c_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(ap_sym),
                            ty: atomic_ptr_ty,
                        },
                        Param {
                            name: Some(p_sym),
                            ty: int_ptr_ty,
                        },
                    ],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx2.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx2.set_root(root);
        let res2 = resolve_with_layout(&cx2, Some(lp64)).unwrap();
        assert!(
            res2.diagnostics()
                .iter()
                .any(|d| d.message().contains("incompatible atomic pointer types")),
            "R-6 `c ? ap : p` must diagnose atomic mismatch: {:?}",
            res2.diagnostics()
        );
        assert!(
            res2.diagnostics()
                .iter()
                .any(|d| d.message().contains("cannot subtract pointers")),
            "R-6 `ap - p` must diagnose incompatible pointer subtraction: {:?}",
            res2.diagnostics()
        );
    }

    // R-7: Function-rooted `HirContext` with `register` param 0 and a function pointer prototype
    // taking `sizeof(&n)` must resolve `n` as `HirSymbolKind::PrototypeParam` without false
    // `"cannot take address of 'register' variable"` diagnostics.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let n_sym = cx.intern("n").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let fp_sym = cx.intern("fp").unwrap();
        let rx_sym = cx.intern("rx").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let addr_n = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: n_ref,
                },
                s,
            )
            .unwrap();
        let sizeof_addr_n = cx.alloc(HirNode::SizeofExpr(addr_n), s).unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_ty, sizeof_addr_n);
        let proto_ty = cx
            .alloc_type(HirType::Function {
                params: vec![i32_ty, arr_ty],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        cx.set_func_type_param_name(proto_ty, 0, n_sym);
        cx.set_func_type_param_name(proto_ty, 1, a_sym);
        let fp_ty = cx.alloc_type(HirType::Pointer(proto_ty)).unwrap();
        let fp_var = cx
            .alloc(
                HirNode::Var {
                    name: fp_sym,
                    ty: fp_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![fp_var, ret]), s).unwrap();
        let owner_fn_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: owner_fn_sym,
                    params: vec![Param {
                        name: Some(rx_sym),
                        ty: i32_ty,
                    }],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        cx.mark_register_param(func, 0);
        cx.set_root(func);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-7 prototype param `sizeof(&n)` must not inherit function param 0 register flag: {:?}",
            res.diagnostics()
        );
        let n_sym_id = res.resolution(n_ref).unwrap();
        assert!(
            matches!(
                res.symbol(n_sym_id).kind,
                HirSymbolKind::PrototypeParam {
                    func_type,
                    index: 0,
                } if func_type == proto_ty
            ),
            "R-7 prototype param must use HirSymbolKind::PrototypeParam, got {:?}",
            res.symbol(n_sym_id).kind
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 3 HIR sema regressions (R-2, R-4, R-8, R-9, R-10, R-11)"
)]
fn review_batch5_round3_hir_sema_regressions() {
    let s = make_span();

    // R-8: `try_resolve_typedef_function` must emit a semantic error when `body.is_some()` and
    // never leave an unvalidated `defined: true` function with an unresolved body.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let fn_ty = cx
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let sym_f_td = cx.intern("F").unwrap();
        let sym_fn = cx.intern("f").unwrap();
        let alias = cx
            .alloc(
                HirNode::TypeAlias {
                    name: sym_f_td,
                    ty: fn_ty,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: sym_fn,
                    params: Vec::new(),
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        cx.set_func_typedef_alias(func, alias);
        let root = cx.alloc(HirNode::Module(vec![alias, func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-8 defining a function via typedef must produce a semantic error"
        );
        if let Some(sym_id) = res.resolution(func) {
            assert!(
                !matches!(
                    res.symbol(sym_id).kind,
                    HirSymbolKind::Function { defined: true, .. }
                ),
                "R-8 typedef function with body must not be marked defined: true"
            );
        }
    }

    // R-9: File-scope `static` tentative definitions with incomplete array type must error even
    // when later completed, and standalone `static int a[];` must produce exactly 1 diagnostic.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_inc = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let arr_4 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let sym_a = cx.intern("a").unwrap();
        let static_flags = DeclFlags {
            storage: Some(StorageClass::Static),
            ..DeclFlags::default()
        };
        let d1 = cx
            .alloc(
                HirNode::Var {
                    name: sym_a,
                    ty: arr_inc,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let d2 = cx
            .alloc(
                HirNode::Var {
                    name: sym_a,
                    ty: arr_4,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d1, d2]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-9 `static int a[]; static int a[4];` must error per ISO C11 §6.9.2p3"
        );

        let mut cx_single = HirContext::new();
        let i32_s = cx_single
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_inc_s = cx_single
            .alloc_type(HirType::Array {
                element: i32_s,
                length: None,
            })
            .unwrap();
        let sym_a_s = cx_single.intern("a").unwrap();
        let d_only = cx_single
            .alloc(
                HirNode::Var {
                    name: sym_a_s,
                    ty: arr_inc_s,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let root_s = cx_single.alloc(HirNode::Module(vec![d_only]), s).unwrap();
        cx_single.set_root(root_s);
        let res_s = resolve(&cx_single).unwrap();
        assert_eq!(
            res_s.diagnostics().len(),
            1,
            "R-9 standalone `static int a[];` must produce exactly 1 diagnostic, got {:?}",
            res_s.diagnostics()
        );
    }

    // R-4: Cyclic `decl_hoisted` diagnoses cleanly without stack overflow.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let sym_v = cx.intern("v").unwrap();
        let v = cx
            .alloc(
                HirNode::Var {
                    name: sym_v,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        cx.set_decl_hoisted(v, vec![v]);
        let root = cx.alloc(HirNode::Module(vec![v]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-4 cyclic decl_hoisted must produce a diagnostic"
        );
    }

    // R-10: Excess elements in non-constexpr aggregate initializers emit a diagnostic warning,
    // while scalar initializer lists with >1 entry emit a hard error.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr2_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(2),
            })
            .unwrap();
        let sym_a = cx.intern("a").unwrap();
        let sym_x = cx.intern("x").unwrap();
        let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let c2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let c3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let var_a = cx
            .alloc(
                HirNode::Var {
                    name: sym_a,
                    ty: arr2_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(c1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(c2),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(c3),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var_a]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.diagnostics().is_empty(),
            "R-10 non-constexpr excess array initializer must emit a diagnostic"
        );

        let mut cx_sc = HirContext::new();
        let i32_sc = cx_sc
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s1 = cx_sc.alloc(HirNode::IntLiteral(1), s).unwrap();
        let s2 = cx_sc.alloc(HirNode::IntLiteral(2), s).unwrap();
        let var_x = cx_sc
            .alloc(
                HirNode::Var {
                    name: sym_x,
                    ty: i32_sc,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(s1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(s2),
                        },
                    ])),
                },
                s,
            )
            .unwrap();
        let root_sc = cx_sc.alloc(HirNode::Module(vec![var_x]), s).unwrap();
        cx_sc.set_root(root_sc);
        let res_sc = resolve(&cx_sc).unwrap();
        assert!(
            res_sc.has_errors(),
            "R-10 scalar initializer list with >1 element must error"
        );
    }

    // R-11: Unsigned arithmetic/shift wrapping remains valid in ICEs while signed overflow errors.
    {
        let mut cx = HirContext::new();
        let u32_ty = cx
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        let umax = cx.alloc(HirNode::IntLiteral(0xFFFF_FFFF), s).unwrap();
        cx.set_int_literal_type(umax, false, IntWidth::W32);
        let u1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        cx.set_int_literal_type(u1, false, IntWidth::W32);
        let wrap_add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: umax,
                    rhs: u1,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let eq_zero = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: wrap_add,
                    rhs: zero,
                },
                s,
            )
            .unwrap();
        let sa = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: eq_zero,
                    message: None,
                },
                s,
            )
            .unwrap();
        let sym_u = cx.intern("u").unwrap();
        let u_one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        cx.set_int_literal_type(u_one, false, IntWidth::W32);
        let u_31 = cx.alloc(HirNode::IntLiteral(31), s).unwrap();
        let u_shl = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Shl,
                    lhs: u_one,
                    rhs: u_31,
                },
                s,
            )
            .unwrap();
        let u_var = cx
            .alloc(
                HirNode::Var {
                    name: sym_u,
                    ty: u32_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(u_shl)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![sa, u_var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-11 unsigned wrap and `1U << 31` must remain valid ICEs: {:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 4 HIR semantic regressions (R-3 excess char-array string initializers, R-4 nullptr_t ternary rules)"
)]
fn review_batch5_round4_hir_regressions() {
    let s = make_span();

    // R-3: Excess-length string literal initializers for fixed-size character arrays must error
    // in `constexpr` declarations and warn in non-`constexpr` declarations across direct, braced,
    // struct-field, designated, nested-array, wide, and zero-length cases, while exact-fit remains
    // accepted with zero diagnostics.
    {
        let run_str_init = |arr_len: u64,
                            lit: &str,
                            wide: bool,
                            braced: bool,
                            in_struct: bool,
                            is_constexpr: bool|
         -> (bool, usize) {
            let mut cx = HirContext::new();
            let elem_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: if wide { IntWidth::W32 } else { IntWidth::W8 },
                })
                .unwrap();
            let arr_ty = cx
                .alloc_type(HirType::Array {
                    element: elem_ty,
                    length: Some(arr_len),
                })
                .unwrap();
            let str_sym = cx.intern(lit).unwrap();
            let str_node = cx.alloc(HirNode::StringLiteral(str_sym), s).unwrap();
            if wide {
                cx.set_string_literal_encoding(str_node, crate::context::StringEncoding::Wide);
            }
            let inner_init = if braced {
                HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(str_node),
                }])
            } else {
                HirInit::Expr(str_node)
            };
            let flags = DeclFlags {
                constexpr: is_constexpr,
                ..DeclFlags::default()
            };
            let mut items = Vec::new();
            let (var_ty, var_init) = if in_struct {
                let s_tag = cx.intern("S").unwrap();
                let f_sym = cx.intern("s").unwrap();
                let rec = cx
                    .alloc(
                        HirNode::Record {
                            kind: RecordKind::Struct,
                            tag: Some(s_tag),
                            fields: vec![Field {
                                name: Some(f_sym),
                                ty: arr_ty,
                                bit_width: None,
                            }],
                        },
                        s,
                    )
                    .unwrap();
                items.push(rec);
                let tag_ty = cx
                    .alloc_type(HirType::Tag {
                        kind: TagKind::Struct,
                        name: Some(s_tag),
                    })
                    .unwrap();
                (
                    tag_ty,
                    HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: inner_init,
                    }]),
                )
            } else {
                (arr_ty, inner_init)
            };
            let v_sym = cx.intern("v").unwrap();
            let var = cx
                .alloc(
                    HirNode::Var {
                        name: v_sym,
                        ty: var_ty,
                        flags,
                        init: Some(var_init),
                    },
                    s,
                )
                .unwrap();
            items.push(var);
            let root = cx.alloc(HirNode::Module(items), s).unwrap();
            cx.set_root(root);
            let res = resolve(&cx).unwrap();
            (res.has_errors(), res.diagnostics().len())
        };

        // Excess length in constexpr must error (direct, braced, struct-field, wide, zero-len).
        for (label, args) in [
            ("constexpr direct", (3, "abcd", false, false, false, true)),
            ("constexpr braced", (3, "abcd", false, true, false, true)),
            ("constexpr struct", (2, "hello", false, false, true, true)),
            (
                "constexpr struct braced",
                (2, "hello", false, true, true, true),
            ),
            ("constexpr wide", (2, "abc", true, false, false, true)),
            ("constexpr zero-len", (0, "a", false, false, false, true)),
        ] {
            let (has_err, diag_cnt) = run_str_init(args.0, args.1, args.2, args.3, args.4, args.5);
            assert!(
                has_err && diag_cnt > 0,
                "R-3 {label} must error (has_err={has_err}, diag_cnt={diag_cnt})"
            );
        }

        // Excess length in non-constexpr must emit a warning (non-empty diagnostics, no error).
        for (label, args) in [
            (
                "non-constexpr direct",
                (3, "abcd", false, false, false, false),
            ),
            (
                "non-constexpr braced",
                (3, "abcd", false, true, false, false),
            ),
            (
                "non-constexpr struct",
                (2, "hello", false, false, true, false),
            ),
            ("non-constexpr wide", (2, "abc", true, false, false, false)),
            (
                "non-constexpr zero-len",
                (0, "a", false, false, false, false),
            ),
        ] {
            let (has_err, diag_cnt) = run_str_init(args.0, args.1, args.2, args.3, args.4, args.5);
            assert!(
                !has_err && diag_cnt > 0,
                "R-3 {label} must warn without error (has_err={has_err}, diag_cnt={diag_cnt})"
            );
        }

        // Exact-fit (excluding NUL) and fitting strings must produce zero diagnostics.
        for (label, args) in [
            (
                "exact-fit non-constexpr",
                (4, "abcd", false, false, false, false),
            ),
            (
                "exact-fit constexpr",
                (4, "abcd", false, false, false, true),
            ),
            (
                "exact-fit braced constexpr",
                (4, "abcd", false, true, false, true),
            ),
            (
                "exact-fit struct constexpr",
                (5, "hello", false, false, true, true),
            ),
            (
                "exact-fit wide constexpr",
                (3, "abc", true, false, false, true),
            ),
            ("zero-len empty", (0, "", false, false, false, false)),
        ] {
            let (has_err, diag_cnt) = run_str_init(args.0, args.1, args.2, args.3, args.4, args.5);
            assert!(
                !has_err && diag_cnt == 0,
                "R-3 {label} must succeed with 0 diagnostics (has_err={has_err}, diag_cnt={diag_cnt})"
            );
        }
    }

    // R-4: C23 `nullptr_t` conditional-expression constraints and type propagation.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let ptr_void = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();

        let outer_cond_sym = cx.intern("c").unwrap();
        let inner_cond_sym = cx.intern("c2").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let outer_cond_ref = cx.alloc(HirNode::Name(outer_cond_sym), s).unwrap();
        let inner_cond_ref = cx.alloc(HirNode::Name(inner_cond_sym), s).unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let np1 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let zero1 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        // `c2 ? nullptr : 0` has type `nullptr_t`.
        let inner_np = cx
            .alloc(
                HirNode::Ternary {
                    cond: inner_cond_ref,
                    then_expr: np1,
                    else_expr: zero1,
                },
                s,
            )
            .unwrap();
        // `c ? (c2 ? nullptr : 0) : p` must resolve to `int *`, not `void *`.
        let outer_ptr = cx
            .alloc(
                HirNode::Ternary {
                    cond: outer_cond_ref,
                    then_expr: inner_np,
                    else_expr: p_ref,
                },
                s,
            )
            .unwrap();
        let deref_outer = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: outer_ptr,
                },
                s,
            )
            .unwrap();
        // `c ? nullptr : (void *)0` is `void *` (NOT `nullptr_t`), so `(int)(...)` is valid.
        let second_cond_ref = cx.alloc(HirNode::Name(outer_cond_sym), s).unwrap();
        let np2 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let zero2 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let void_zero = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_void,
                    operand: zero2,
                },
                s,
            )
            .unwrap();
        let np_or_vptr = cx
            .alloc(
                HirNode::Ternary {
                    cond: second_cond_ref,
                    then_expr: np2,
                    else_expr: void_zero,
                },
                s,
            )
            .unwrap();
        let cast_vptr = cx
            .alloc(
                HirNode::Cast {
                    ty: i32_ty,
                    operand: np_or_vptr,
                },
                s,
            )
            .unwrap();
        let sum = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: deref_outer,
                    rhs: cast_vptr,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(sum)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("ok_fn").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(outer_cond_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(inner_cond_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(p_sym),
                            ty: ptr_i32,
                        },
                    ],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-4 valid nullptr_t ternary cases must succeed: {:?}",
            res.diagnostics()
        );
        let outer_ty = res.node_type(outer_ptr).unwrap();
        assert!(
            matches!(
                res.ty(res.unqualified(outer_ty)),
                ResolvedType::Pointer(inner)
                    if matches!(res.ty(res.unqualified(*inner)), ResolvedType::Int { signed: true, width: IntWidth::W32 })
            ),
            "R-4 `c ? (c2 ? nullptr : 0) : int_ptr` must resolve to `int *`"
        );
    }

    // R-4 negative cases: invalid `nullptr_t` ternary mixtures and uses must all error.
    for case in [
        "np_or_one",
        "one_or_np",
        "assign_int",
        "cast_int",
        "rel_lt",
        "rev_cast_int",
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let c_sym = cx.intern("c").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let c_ref = cx.alloc(HirNode::Name(c_sym), s).unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();

        let stmt = match case {
            "np_or_one" => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: np,
                            else_expr: one,
                        },
                        s,
                    )
                    .unwrap();
                cx.alloc(HirNode::ExprStmt(Some(t)), s).unwrap()
            }
            "one_or_np" => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: one,
                            else_expr: np,
                        },
                        s,
                    )
                    .unwrap();
                cx.alloc(HirNode::ExprStmt(Some(t)), s).unwrap()
            }
            "assign_int" => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: np,
                            else_expr: zero,
                        },
                        s,
                    )
                    .unwrap();
                alloc_var(&mut cx, "x", i32_ty, Some(HirInit::Expr(t)), s)
            }
            "cast_int" => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: np,
                            else_expr: zero,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i32_ty,
                            operand: t,
                        },
                        s,
                    )
                    .unwrap();
                cx.alloc(HirNode::ExprStmt(Some(cast)), s).unwrap()
            }
            "rev_cast_int" => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: zero,
                            else_expr: np,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i32_ty,
                            operand: t,
                        },
                        s,
                    )
                    .unwrap();
                cx.alloc(HirNode::ExprStmt(Some(cast)), s).unwrap()
            }
            _ => {
                let t = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c_ref,
                            then_expr: np,
                            else_expr: zero,
                        },
                        s,
                    )
                    .unwrap();
                let cmp = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Lt,
                            lhs: t,
                            rhs: p_ref,
                        },
                        s,
                    )
                    .unwrap();
                cx.alloc(HirNode::ExprStmt(Some(cmp)), s).unwrap()
            }
        };
        let body = cx.alloc(HirNode::Block(vec![stmt]), s).unwrap();
        let f_sym = cx.intern("bad_fn").unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(c_sym),
                            ty: i32_ty,
                        },
                        Param {
                            name: Some(p_sym),
                            ty: ptr_i32,
                        },
                    ],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-4 negative case `{case}` must produce a semantic error"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 5 HIR regressions R-1, R-2, and R-3"
)]
fn review_batch5_round5_hir_regressions() {
    let s = make_span();

    // R-1: Direct HIR `_Generic(nullptr, void *: 1, default: 2)` must ignore a bogus frontend
    // `selected: Some(0)` on `void *` and pick `default`, and without `default` must error.
    {
        for with_default in [true, false] {
            let mut cx = HirContext::new();
            let void_ty = cx.alloc_type(HirType::Void).unwrap();
            let ptr_void = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let np = cx.alloc(HirNode::Nullptr, s).unwrap();
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let two = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
            let mut assocs = vec![GenericAssociation {
                ty: Some(ptr_void),
                expr: one,
            }];
            if with_default {
                assocs.push(GenericAssociation {
                    ty: None,
                    expr: two,
                });
            }
            let gen_expr = cx
                .alloc(
                    HirNode::GenericSelection {
                        controlling: np,
                        associations: assocs,
                        selected: Some(0),
                    },
                    s,
                )
                .unwrap();
            let ret = cx.alloc(HirNode::Return(Some(gen_expr)), s).unwrap();
            let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
            let f_sym = cx.intern("f").unwrap();
            let func = cx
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
            let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
            cx.set_root(root);
            let res = resolve(&cx).unwrap();
            if with_default {
                assert!(
                    !res.has_errors(),
                    "R-1 expected ok with default: {:?}",
                    res.diagnostics()
                );
                assert_eq!(res.generic_selection(gen_expr), Some(1));
            } else {
                assert!(
                    res.has_errors(),
                    "R-1 expected no-match error without default"
                );
            }
        }
    }

    // R-2: `&*nullptr` must fail in `resolve_unary` (`UnaryOp::Deref`).
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let ptr_void = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let deref = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: np,
                },
                s,
            )
            .unwrap();
        let addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: deref,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(addr)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: ptr_void,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(res.has_errors(), "R-2 expected `&*nullptr` to error");
    }

    // R-3: `HirContext::utf8_string_unsigned` controls element type of `StringEncoding::Utf8`.
    {
        for utf8_unsigned in [true, false] {
            let mut cx = HirContext::new();
            cx.set_plain_char_signed(true);
            cx.set_utf8_string_unsigned(utf8_unsigned);
            let sym = cx.intern("hi").unwrap();
            let lit = cx.alloc(HirNode::StringLiteral(sym), s).unwrap();
            cx.set_string_literal_encoding(lit, crate::StringEncoding::Utf8);
            let stmt = cx.alloc(HirNode::ExprStmt(Some(lit)), s).unwrap();
            let body = cx.alloc(HirNode::Block(vec![stmt]), s).unwrap();
            let void_ty = cx.alloc_type(HirType::Void).unwrap();
            let f_sym = cx.intern("f").unwrap();
            let func = cx
                .alloc(
                    HirNode::Function {
                        name: f_sym,
                        params: Vec::new(),
                        ret: void_ty,
                        variadic: false,
                        flags: DeclFlags::default(),
                        body: Some(body),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
            cx.set_root(root);
            let res = resolve(&cx).unwrap();
            assert!(
                !res.has_errors(),
                "R-3 unexpected errors: {:?}",
                res.diagnostics()
            );
            assert_eq!(res.utf8_string_unsigned(), utf8_unsigned);
            let lit_ty = res.node_type(lit).unwrap();
            let elem_spec = match *res.ty(res.unqualified(lit_ty)) {
                ResolvedType::Array { element, .. } => match *res.ty(res.unqualified(element)) {
                    ResolvedType::Int { signed, width } => Some((signed, width)),
                    _ => None,
                },
                _ => None,
            };
            assert_eq!(elem_spec, Some((!utf8_unsigned, IntWidth::W8)));
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 6 round 3 R-1 binary f128 rank, R-2 empty/constexpr record init, and R-3 compound assignment operator validation"
)]
fn review_batch6_round3_r1_r2_r3_hir_sema_regressions() {
    use crate::FloatRank;
    let s = make_span();

    // R-1: Unannotated `HirType::Float { bits: 128 }` is binary floating-point (non-decimal),
    // so arithmetic/comparisons with `f32`, `f64`, `"1.0"`, and `"1.0L"` resolve cleanly to f128,
    // while explicit `FloatRank::Decimal128` / `"1.0dl"` still rejects mixing with binary floats.
    {
        let mut cx = HirContext::new();
        let f128_t = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
        let f64_t = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let f32_t = cx.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let px = cx.intern("x").unwrap();
        let py = cx.intern("y").unwrap();
        let pz = cx.intern("z").unwrap();
        let rx1 = cx.alloc(HirNode::Name(px), s).unwrap();
        let ry1 = cx.alloc(HirNode::Name(py), s).unwrap();
        let add_f64 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: rx1,
                    rhs: ry1,
                },
                s,
            )
            .unwrap();
        let rz1 = cx.alloc(HirNode::Name(pz), s).unwrap();
        let add_f32 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: add_f64,
                    rhs: rz1,
                },
                s,
            )
            .unwrap();
        let lit_1 = cx.intern("1.0").unwrap();
        let l1 = cx.alloc(HirNode::FloatLiteral(lit_1), s).unwrap();
        let add_lit = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Mul,
                    lhs: add_f32,
                    rhs: l1,
                },
                s,
            )
            .unwrap();
        let lit_ld = cx.intern("2.0L").unwrap();
        let l2 = cx.alloc(HirNode::FloatLiteral(lit_ld), s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Lt,
                    lhs: add_lit,
                    rhs: l2,
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(cmp)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(px),
                            ty: f128_t,
                        },
                        Param {
                            name: Some(py),
                            ty: f64_t,
                        },
                        Param {
                            name: Some(pz),
                            ty: f32_t,
                        },
                    ],
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-1 binary f128 arithmetic failed: {:?}",
            res.diagnostics()
        );
        assert_eq!(
            res.ty(res.node_type(add_lit).unwrap()),
            &ResolvedType::Float { bits: 128 }
        );
        assert_eq!(
            res.ty(res.node_type(cmp).unwrap()),
            &ResolvedType::Int {
                signed: true,
                width: IntWidth::W32
            }
        );
    }

    // R-1 negative: mixing unannotated binary f128 with `_Decimal128` or `1.0dl` still errors.
    {
        for mix_with_dl_lit in [true, false] {
            let mut cx = HirContext::new();
            let f128_bin = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
            let f128_dec = cx.alloc_type(HirType::Float { bits: 128 }).unwrap();
            cx.set_float_type_rank(f128_dec, FloatRank::Decimal128);
            let void_t = cx.alloc_type(HirType::Void).unwrap();
            let px = cx.intern("x").unwrap();
            let pd = cx.intern("d").unwrap();
            let rx = cx.alloc(HirNode::Name(px), s).unwrap();
            let rhs = if mix_with_dl_lit {
                let dl = cx.intern("1.0dl").unwrap();
                cx.alloc(HirNode::FloatLiteral(dl), s).unwrap()
            } else {
                cx.alloc(HirNode::Name(pd), s).unwrap()
            };
            let add = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: rx,
                        rhs,
                    },
                    s,
                )
                .unwrap();
            let stmt = cx.alloc(HirNode::ExprStmt(Some(add)), s).unwrap();
            let body = cx.alloc(HirNode::Block(vec![stmt]), s).unwrap();
            let f_sym = cx.intern("mix").unwrap();
            let func = cx
                .alloc(
                    HirNode::Function {
                        name: f_sym,
                        params: vec![
                            Param {
                                name: Some(px),
                                ty: f128_bin,
                            },
                            Param {
                                name: Some(pd),
                                ty: f128_dec,
                            },
                        ],
                        ret: void_t,
                        variadic: false,
                        flags: DeclFlags::default(),
                        body: Some(body),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
            cx.set_root(root);

            let res = resolve(&cx).unwrap();
            assert!(
                res.has_errors(),
                "R-1 mixing binary f128 with decimal float (lit={mix_with_dl_lit}) must error"
            );
        }
    }

    // R-3: All 8 non-compound BinaryOp variants in `HirNode::Assign` must be rejected by sema,
    // both on valid integer operands and on invalid struct/void operands.
    {
        for bad_op in [
            BinaryOp::Eq,
            BinaryOp::Ne,
            BinaryOp::Lt,
            BinaryOp::Le,
            BinaryOp::Gt,
            BinaryOp::Ge,
            BinaryOp::LogicalAnd,
            BinaryOp::LogicalOr,
        ] {
            let mut cx = HirContext::new();
            let i32_t = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let px = cx.intern("x").unwrap();
            let lhs = cx.alloc(HirNode::Name(px), s).unwrap();
            let rhs = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let asn = cx
                .alloc(
                    HirNode::Assign {
                        op: Some(bad_op),
                        target: lhs,
                        value: rhs,
                    },
                    s,
                )
                .unwrap();
            let ret = cx.alloc(HirNode::Return(Some(asn)), s).unwrap();
            let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
            let f_sym = cx.intern("f").unwrap();
            let func = cx
                .alloc(
                    HirNode::Function {
                        name: f_sym,
                        params: vec![Param {
                            name: Some(px),
                            ty: i32_t,
                        }],
                        ret: i32_t,
                        variadic: false,
                        flags: DeclFlags::default(),
                        body: Some(body),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
            cx.set_root(root);

            let res = resolve(&cx).unwrap();
            assert!(
                res.has_errors(),
                "R-3 non-compound op {bad_op:?} in HirNode::Assign must error"
            );
        }

        // Also verify struct target + void value with BinaryOp::Eq errors.
        let mut cx = HirContext::new();
        let s_sym = cx.intern("S").unwrap();
        let f_a = cx.intern("a").unwrap();
        let i32_t = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_t = cx.alloc_type(HirType::Void).unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![Field {
                        name: Some(f_a),
                        ty: i32_t,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_decl = cx
            .alloc(
                HirNode::Function {
                    name: g_sym,
                    params: Vec::new(),
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let p_s = cx.intern("sv").unwrap();
        let lhs = cx.alloc(HirNode::Name(p_s), s).unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let rhs = cx
            .alloc(
                HirNode::Call {
                    callee: g_ref,
                    args: Vec::new(),
                },
                s,
            )
            .unwrap();
        let asn = cx
            .alloc(
                HirNode::Assign {
                    op: Some(BinaryOp::Eq),
                    target: lhs,
                    value: rhs,
                },
                s,
            )
            .unwrap();
        let stmt = cx.alloc(HirNode::ExprStmt(Some(asn)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![stmt]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(p_s),
                        ty: s_ty,
                    }],
                    ret: void_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, g_decl, func]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-3 struct +=(Eq) void must error during sema"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies R-2 unsized union arrays/compound literals and R-3 36-level anonymous-record DAGs"
)]
fn review_batch6_round4_r2_and_r3_union_array_len_and_anon_dag() {
    let s = make_span();
    let lp64 = Some(crate::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    });

    // R-2: Unsized array and compound literal of a union whose leading anonymous record has no
    // initable members (unnamed bit-field struct and empty struct) must skip it during length
    // inference (`union U[2]` / `sizeof == 16`, not `union U[4]` / `sizeof == 32`).
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let three = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let pad_tag = cx.intern("PadBf").unwrap();
        let pad_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(pad_tag),
                    fields: vec![Field {
                        name: None,
                        ty: int_ty,
                        bit_width: Some(three),
                    }],
                },
                s,
            )
            .unwrap();
        let pad_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(pad_tag),
            })
            .unwrap();

        let empty_tag = cx.intern("EmptyS").unwrap();
        let empty_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(empty_tag),
                    fields: Vec::new(),
                },
                s,
            )
            .unwrap();
        let empty_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(empty_tag),
            })
            .unwrap();

        let pair_tag = cx.intern("Pair").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let pair_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(pair_tag),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: int_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b_sym),
                            ty: int_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let pair_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(pair_tag),
            })
            .unwrap();

        let u1_tag = cx.intern("U1").unwrap();
        let u1_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u1_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: pad_ty,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: pair_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let u1_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(u1_tag),
            })
            .unwrap();
        let u1_unsized = cx
            .alloc_type(HirType::Array {
                element: u1_ty,
                length: None,
            })
            .unwrap();

        let u2_tag = cx.intern("U2").unwrap();
        let u2_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u2_tag),
                    fields: vec![
                        Field {
                            name: None,
                            ty: empty_ty,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: pair_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let u2_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(u2_tag),
            })
            .unwrap();
        let u2_unsized = cx
            .alloc_type(HirType::Array {
                element: u2_ty,
                length: None,
            })
            .unwrap();

        let mk_four = |cx: &mut HirContext| {
            let mut entries = Vec::new();
            for v in 1..=4 {
                let lit = cx.alloc(HirNode::IntLiteral(v), s).unwrap();
                entries.push(InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(lit),
                });
            }
            entries
        };

        let arr1_sym = cx.intern("arr1").unwrap();
        let arr1_init = mk_four(&mut cx);
        let arr1_var = cx
            .alloc(
                HirNode::Var {
                    name: arr1_sym,
                    ty: u1_unsized,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(arr1_init)),
                },
                s,
            )
            .unwrap();

        let arr2_sym = cx.intern("arr2").unwrap();
        let arr2_init = mk_four(&mut cx);
        let arr2_var = cx
            .alloc(
                HirNode::Var {
                    name: arr2_sym,
                    ty: u2_unsized,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(arr2_init)),
                },
                s,
            )
            .unwrap();

        let cl_init = mk_four(&mut cx);
        let cl = cx
            .alloc(
                HirNode::CompoundLiteral {
                    ty: u1_unsized,
                    init: HirInit::List(cl_init),
                },
                s,
            )
            .unwrap();
        let cl_sz_expr = cx.alloc(HirNode::SizeofExpr(cl), s).unwrap();
        let sz_sym = cx.intern("CL_SZ").unwrap();
        let sz_enum = cx
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: sz_sym,
                        value: Some(cl_sz_expr),
                    }],
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![
                    pad_rec, empty_rec, pair_rec, u1_rec, u2_rec, arr1_var, arr2_var, sz_enum,
                ]),
                s,
            )
            .unwrap();
        cx.set_root(root);

        let res = crate::resolve_with_layout(&cx, lp64).unwrap();
        assert!(
            !res.has_errors(),
            "R-2 union array length resolution errors: {:?}",
            res.diagnostics()
        );
        for (label, node_id) in [("arr1", arr1_var), ("arr2", arr2_var), ("cl", cl)] {
            let vty = res.node_type(node_id).unwrap();
            assert!(
                matches!(
                    res.ty(res.unqualified(vty)),
                    ResolvedType::Array {
                        length: Some(2),
                        ..
                    }
                ),
                "R-2 `{label}` expected array length 2, got {:?}",
                res.ty(res.unqualified(vty))
            );
        }
        assert_eq!(
            res.const_value(cl_sz_expr),
            Some(16),
            "R-2 sizeof((union U[]){{1,2,3,4}}) must be 16"
        );
    }

    // R-3: 36-level anonymous-record DAG must resolve in linear time (not O(2^36)).
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let one_bf = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let mut items = Vec::new();
        let d0_sym = cx.intern("D0").unwrap();
        let d0 = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(d0_sym),
                    fields: vec![Field {
                        name: None,
                        ty: int_ty,
                        bit_width: Some(one_bf),
                    }],
                },
                s,
            )
            .unwrap();
        items.push(d0);
        let mut prev_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(d0_sym),
            })
            .unwrap();
        for level in 1..=36_u32 {
            let sym = cx.intern(&format!("D{level}")).unwrap();
            let rec = cx
                .alloc(
                    HirNode::Record {
                        kind: RecordKind::Struct,
                        tag: Some(sym),
                        fields: vec![
                            Field {
                                name: None,
                                ty: prev_ty,
                                bit_width: None,
                            },
                            Field {
                                name: None,
                                ty: prev_ty,
                                bit_width: None,
                            },
                        ],
                    },
                    s,
                )
                .unwrap();
            items.push(rec);
            prev_ty = cx
                .alloc_type(HirType::Tag {
                    kind: TagKind::Struct,
                    name: Some(sym),
                })
                .unwrap();
        }
        let target_sym = cx.intern("target").unwrap();
        let leaf_sym = cx.intern("Leaf").unwrap();
        let leaf_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(leaf_sym),
                    fields: vec![Field {
                        name: Some(target_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        items.push(leaf_rec);
        let leaf_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(leaf_sym),
            })
            .unwrap();

        let outer_sym = cx.intern("Outer").unwrap();
        let outer_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(outer_sym),
                    fields: vec![
                        Field {
                            name: None,
                            ty: prev_ty,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: leaf_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        items.push(outer_rec);
        let outer_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(outer_sym),
            })
            .unwrap();

        let x_sym = cx.intern("x").unwrap();
        let val1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let x_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: outer_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(val1),
                    }])),
                },
                s,
            )
            .unwrap();
        items.push(x_var);

        let y_sym = cx.intern("y").unwrap();
        let val2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let y_var = cx
            .alloc(
                HirNode::Var {
                    name: y_sym,
                    ty: outer_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Field(target_sym)],
                        value: HirInit::Expr(val2),
                    }])),
                },
                s,
            )
            .unwrap();
        items.push(y_var);

        let root = cx.alloc(HirNode::Module(items), s).unwrap();
        cx.set_root(root);

        let res = crate::resolve_with_layout(&cx, lp64).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 36-level anonymous-record DAG failed HIR sema: {:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all three non-transitive _Generic ambiguity classes (fn ptr, incomplete array ptr, VLA ptr)"
)]
fn review_batch6_round5_r1_generic_ambiguous_matches() {
    let s = make_span();

    // R-1(a): Unprototyped function pointer matching two mutually incompatible prototyped
    // function pointer associations must be rejected (even with `default` or non-tentative
    // `selected`).
    for (with_default, tentative) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let sig_unproto = cx
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        cx.mark_unprototyped_func_type(sig_unproto);
        let fp_unproto = cx.alloc_type(HirType::Pointer(sig_unproto)).unwrap();

        let sig_int = cx
            .alloc_type(HirType::Function {
                params: vec![i32_ty],
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let fp_int = cx.alloc_type(HirType::Pointer(sig_int)).unwrap();
        let sig_double = cx
            .alloc_type(HirType::Function {
                params: vec![f64_ty],
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let fp_double = cx.alloc_type(HirType::Pointer(sig_double)).unwrap();

        let fp_sym = cx.intern("fp").unwrap();
        let fp_var = cx
            .alloc(
                HirNode::Var {
                    name: fp_sym,
                    ty: fp_unproto,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let fp_ref = cx.alloc(HirNode::Name(fp_sym), s).unwrap();
        let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
        let mut assocs = vec![
            GenericAssociation {
                ty: Some(fp_int),
                expr: e1,
            },
            GenericAssociation {
                ty: Some(fp_double),
                expr: e2,
            },
        ];
        if with_default {
            assocs.push(GenericAssociation { ty: None, expr: e3 });
        }
        let gen_id = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: fp_ref,
                    associations: assocs,
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        if tentative {
            cx.mark_generic_tentative(gen_id);
        }
        let x_sym = cx.intern("x").unwrap();
        let x_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(gen_id)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![fp_var, x_var]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-1 unprototyped fn ptr matching multiple associations must error (with_default={with_default}, tentative={tentative})"
        );
        assert!(
            res.diagnostics().iter().any(|d| d
                .message()
                .contains("matches multiple `_Generic` associations")),
            "R-1 expected multiple-match diagnostic, got: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.generic_selection(gen_id), None);
    }

    // R-1(b): Pointer to incomplete array `int (*)[]` matching both `int (*)[3]` and `int (*)[4]`
    // must be rejected.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let ptr_unsized = cx.alloc_type(HirType::Pointer(arr_unsized)).unwrap();
        let arr3 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let ptr3 = cx.alloc_type(HirType::Pointer(arr3)).unwrap();
        let arr4 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let ptr4 = cx.alloc_type(HirType::Pointer(arr4)).unwrap();

        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_unsized,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_id = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: p_ref,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ptr3),
                            expr: e1,
                        },
                        GenericAssociation {
                            ty: Some(ptr4),
                            expr: e2,
                        },
                    ],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let x_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(gen_id)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![p_var, x_var]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            res.diagnostics().iter().any(|d| d
                .message()
                .contains("matches multiple `_Generic` associations")),
            "R-1 incomplete array ptr expected multiple-match diagnostic, got: {:?}",
            res.diagnostics()
        );
    }

    // R-1(c): Pointer to VLA `int (*)[n]` matching both `int (*)[3]` and `int (*)[4]` must be
    // rejected.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let n_sym = cx.intern("n").unwrap();
        let n_ref = cx.alloc(HirNode::Name(n_sym), s).unwrap();
        let arr_vla = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_vla, n_ref);
        let ptr_vla = cx.alloc_type(HirType::Pointer(arr_vla)).unwrap();
        let arr3 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let ptr3 = cx.alloc_type(HirType::Pointer(arr3)).unwrap();
        let arr4 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let ptr4 = cx.alloc_type(HirType::Pointer(arr4)).unwrap();

        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_vla,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_id = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: p_ref,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ptr3),
                            expr: e1,
                        },
                        GenericAssociation {
                            ty: Some(ptr4),
                            expr: e2,
                        },
                    ],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        let ret = cx.alloc(HirNode::Return(Some(gen_id)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![p_var, ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(n_sym),
                        ty: i32_ty,
                    }],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            res.diagnostics().iter().any(|d| d
                .message()
                .contains("matches multiple `_Generic` associations")),
            "R-1 VLA ptr expected multiple-match diagnostic, got: {:?}",
            res.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "constructs full HIR module exercising Call and Cast qualifier stripping"
)]
fn review_batch6_round5_r2_unqualified_call_and_cast() {
    let s = make_span();
    // R-2: `HirNode::Call` and `HirNode::Cast` must return unqualified types while `Cast` keeps
    // `node_target_types` intact.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let ptr_const_i32 = cx.alloc_type(HirType::Pointer(const_i32)).unwrap();
        let arr3_i32 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let s_sym = cx.intern("S").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let s_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: vec![Field {
                        name: Some(a_sym),
                        ty: arr3_i32,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        let const_s_ty = cx
            .alloc_type(HirType::Qualified {
                inner: s_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_decl = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: const_s_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();

        // Inside `g`:
        //   1. `_Generic(f().a, int *: 1, const int *: 2)` -> must select index 0 (`int *`).
        //   2. `f().a[0] = 1;` -> must not error as const-qualified lvalue.
        //   3. `(const int)x` -> `node_type` is unqualified `int`, `target_type` is `const int`.
        let f_ref1 = cx.alloc(HirNode::Name(f_sym), s).unwrap();
        let call1 = cx
            .alloc(
                HirNode::Call {
                    callee: f_ref1,
                    args: Vec::new(),
                },
                s,
            )
            .unwrap();
        let mem1 = cx
            .alloc(
                HirNode::Member {
                    base: call1,
                    field: a_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let lit1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let lit2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
        let gen_id = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: mem1,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(ptr_i32),
                            expr: lit1,
                        },
                        GenericAssociation {
                            ty: Some(ptr_const_i32),
                            expr: lit2,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();

        let f_ref2 = cx.alloc(HirNode::Name(f_sym), s).unwrap();
        let call2 = cx
            .alloc(
                HirNode::Call {
                    callee: f_ref2,
                    args: Vec::new(),
                },
                s,
            )
            .unwrap();
        let mem2 = cx
            .alloc(
                HirNode::Member {
                    base: call2,
                    field: a_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let idx_expr = cx
            .alloc(
                HirNode::Index {
                    base: mem2,
                    index: zero,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let assign = cx
            .alloc(
                HirNode::Assign {
                    target: idx_expr,
                    value: one,
                    op: None,
                },
                s,
            )
            .unwrap();
        let assign_stmt = cx.alloc(HirNode::ExprStmt(Some(assign)), s).unwrap();

        let x_sym = cx.intern("x").unwrap();
        let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let cast_id = cx
            .alloc(
                HirNode::Cast {
                    ty: const_i32,
                    operand: x_ref,
                },
                s,
            )
            .unwrap();
        let cast_stmt = cx.alloc(HirNode::ExprStmt(Some(cast_id)), s).unwrap();
        let ret = cx.alloc(HirNode::Return(Some(gen_id)), s).unwrap();
        let body = cx
            .alloc(HirNode::Block(vec![assign_stmt, cast_stmt, ret]), s)
            .unwrap();
        let g_sym = cx.intern("g").unwrap();
        let g_fn = cx
            .alloc(
                HirNode::Function {
                    name: g_sym,
                    params: vec![Param {
                        name: Some(x_sym),
                        ty: i32_ty,
                    }],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![s_rec, f_decl, g_fn]), s)
            .unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-2 qualified return/cast program should have no errors: {:?}",
            res.diagnostics()
        );
        let call_ty = res.node_type(call1).unwrap();
        assert!(
            !res.qualifiers(call_ty).is_const,
            "R-2 call result type must be unqualified"
        );
        assert_eq!(
            res.generic_selection(gen_id),
            Some(0),
            "R-2 _Generic(f().a, int *: 1, const int *: 2) must select int * (index 0)"
        );
        let cast_node_ty = res.node_type(cast_id).unwrap();
        assert!(
            !res.qualifiers(cast_node_ty).is_const,
            "R-2 cast node_type must be unqualified"
        );
        let cast_target_ty = res.target_type(cast_id).unwrap();
        assert!(
            res.qualifiers(cast_target_ty).is_const,
            "R-2 cast target_type must remain preserved as const int"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies MIR-raised inf/nan literals, NaN arithmetic rejection, and finite-to-infinite narrowing rules in HIR sema"
)]
fn review_batch6_round6_r3_constexpr_float_validity() {
    let s = make_span();
    let ce_flags = DeclFlags {
        constexpr: true,
        ..DeclFlags::default()
    };

    // MIR-raised `"inf"` and `"nan"` literals remain accepted in `constexpr` float/bool,
    // while arithmetic producing NaN (e.g., `nan + 1.0`, `inf - inf`, `0.0 / 0.0`), div-by-zero,
    // finite-to-infinite overflow, and finite-to-infinite narrowing are rejected.
    {
        let mut cx = HirContext::new();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let inf_sym = cx.intern("inf").unwrap();
        let nan_sym = cx.intern("nan").unwrap();
        let inf_lit = cx.alloc(HirNode::FloatLiteral(inf_sym), s).unwrap();
        let nan_lit = cx.alloc(HirNode::FloatLiteral(nan_sym), s).unwrap();
        let nan_lit2 = cx.alloc(HirNode::FloatLiteral(nan_sym), s).unwrap();
        let v_inf_name = cx.intern("ce_inf").unwrap();
        let v_nan_name = cx.intern("ce_nan").unwrap();
        let bool_nan_name = cx.intern("ce_bnan").unwrap();
        let v_inf = cx
            .alloc(
                HirNode::Var {
                    name: v_inf_name,
                    ty: f64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(inf_lit)),
                },
                s,
            )
            .unwrap();
        let v_nan = cx
            .alloc(
                HirNode::Var {
                    name: v_nan_name,
                    ty: f64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(nan_lit)),
                },
                s,
            )
            .unwrap();
        let bool_nan_var = cx
            .alloc(
                HirNode::Var {
                    name: bool_nan_name,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(nan_lit2)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![v_inf, v_nan, bool_nan_var]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-3 MIR-raised inf/nan literals in constexpr should succeed: {:?}",
            res.diagnostics()
        );
        let bool_nan_sid = res.resolution(bool_nan_var).unwrap();
        assert_eq!(res.constexpr_value(bool_nan_sid), Some(1));
    }

    // `constexpr double x = nan + 1.0;` must be rejected (arithmetic produces NaN).
    {
        let mut cx = HirContext::new();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let nan_sym = cx.intern("nan").unwrap();
        let one_sym = cx.intern("1.0").unwrap();
        let lhs = cx.alloc(HirNode::FloatLiteral(nan_sym), s).unwrap();
        let rhs = cx.alloc(HirNode::FloatLiteral(one_sym), s).unwrap();
        let add = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs,
                    rhs,
                },
                s,
            )
            .unwrap();
        let vname = cx.intern("bad_nan_add").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: vname,
                    ty: f64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(add)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-3 `constexpr double bad_nan_add = nan + 1.0;` must fail sema"
        );
    }

    // `constexpr float bad_narrow = 1e40;` must be rejected, while `static float ok_narrow = 1e40;`
    // remains accepted.
    {
        let mut cx_bad = HirContext::new();
        let f32_ty = cx_bad.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let lit_sym = cx_bad.intern("1e40").unwrap();
        let lit = cx_bad.alloc(HirNode::FloatLiteral(lit_sym), s).unwrap();
        let vname = cx_bad.intern("bad_narrow").unwrap();
        let var = cx_bad
            .alloc(
                HirNode::Var {
                    name: vname,
                    ty: f32_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(lit)),
                },
                s,
            )
            .unwrap();
        let root = cx_bad.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx_bad.set_root(root);
        let res = resolve(&cx_bad).unwrap();
        assert!(
            res.has_errors(),
            "R-3 `constexpr float bad_narrow = 1e40;` must fail sema"
        );

        let mut cx_ok = HirContext::new();
        let f32_ty = cx_ok.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let lit_sym = cx_ok.intern("1e40").unwrap();
        let lit = cx_ok.alloc(HirNode::FloatLiteral(lit_sym), s).unwrap();
        let vname = cx_ok.intern("ok_narrow").unwrap();
        let var = cx_ok
            .alloc(
                HirNode::Var {
                    name: vname,
                    ty: f32_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(lit)),
                },
                s,
            )
            .unwrap();
        let root = cx_ok.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx_ok.set_root(root);
        let res_ok = resolve(&cx_ok).unwrap();
        assert!(
            !res_ok.has_errors(),
            "R-3 non-constexpr `static float ok_narrow = 1e40;` must remain valid: {:?}",
            res_ok.diagnostics()
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 round-2 HIR sema regressions R-2 (nested functions), R-3 (constexpr qualifiers/VM), R-4 (register arrays), R-5 (standalone Var roots), and R-10 (deep acyclic nesting)"
)]
fn review_batch8_round2_r2_r3_r4_r5_r10_regressions() {
    let s = Span::point(stratum_diagnostics::FileId::from_raw(0), 0);

    // R-2(a): Block-scope nested function definition must be rejected and must not mark
    // `HirSymbolKind::Function { defined: true, .. }`.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let outer_sym = cx.intern("outer").unwrap();
        let inner_sym = cx.intern("inner").unwrap();
        let ret_val = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
        let inner_ret = cx.alloc(HirNode::Return(Some(ret_val)), s).unwrap();
        let inner_body = cx.alloc(HirNode::Block(vec![inner_ret]), s).unwrap();
        let inner_fn = cx
            .alloc(
                HirNode::Function {
                    name: inner_sym,
                    params: vec![],
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(inner_body),
                },
                s,
            )
            .unwrap();
        let outer_body = cx.alloc(HirNode::Block(vec![inner_fn]), s).unwrap();
        let outer_fn = cx
            .alloc(
                HirNode::Function {
                    name: outer_sym,
                    params: vec![],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(outer_body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![outer_fn]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-2 nested function definition must fail sema"
        );
        let inner_sid = res.resolution(inner_fn).unwrap();
        assert!(
            matches!(
                res.symbol(inner_sid).kind,
                HirSymbolKind::Function { defined: false, .. }
            ),
            "R-2 rejected nested function must not be marked defined=true"
        );
    }

    // R-2(b): Nested redefinition of a file-scope prototype must be rejected and preserve
    // file-scope `defined: false`.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let foo_sym = cx.intern("foo").unwrap();
        let outer_sym = cx.intern("outer").unwrap();
        let proto = cx
            .alloc(
                HirNode::Function {
                    name: foo_sym,
                    params: vec![],
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let ret_val = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
        let inner_ret = cx.alloc(HirNode::Return(Some(ret_val)), s).unwrap();
        let inner_body = cx.alloc(HirNode::Block(vec![inner_ret]), s).unwrap();
        let nested_foo = cx
            .alloc(
                HirNode::Function {
                    name: foo_sym,
                    params: vec![],
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(inner_body),
                },
                s,
            )
            .unwrap();
        let outer_body = cx.alloc(HirNode::Block(vec![nested_foo]), s).unwrap();
        let outer_fn = cx
            .alloc(
                HirNode::Function {
                    name: outer_sym,
                    params: vec![],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(outer_body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![proto, outer_fn]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-2 nested redefinition of file-scope prototype must fail sema"
        );
        let foo_sid = res.resolution(proto).unwrap();
        assert!(matches!(
            res.symbol(foo_sid).kind,
            HirSymbolKind::Function { defined: false, .. }
        ));
    }

    // R-3: Rejected `constexpr volatile` / `constexpr _Atomic` variables must not be inserted
    // into `constexpr_values`.
    for (var_name, quals) in [
        (
            "vx",
            Qualifiers {
                is_volatile: true,
                ..Qualifiers::default()
            },
        ),
        (
            "ay",
            Qualifiers {
                is_atomic: true,
                ..Qualifiers::default()
            },
        ),
    ] {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let q_ty = cx
            .alloc_type(HirType::Qualified {
                inner: int_ty,
                qualifiers: quals,
            })
            .unwrap();
        let lit = cx.alloc(HirNode::IntLiteral(7), s).unwrap();
        let sym = cx.intern(var_name).unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: sym,
                    ty: q_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(lit)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-3 `constexpr` with forbidden qualifier `{var_name}` must fail sema"
        );
        let sid = res.resolution(var).unwrap();
        assert_eq!(
            res.constexpr_value(sid),
            None,
            "R-3 rejected `constexpr` `{var_name}` must not populate constexpr_values"
        );
    }

    // R-4: `register` array address-of via Index and implicit decay rejected; `sizeof` allowed.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_ty = cx.alloc_type(HirType::Pointer(int_ty)).unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: Some(4),
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let p_sym = cx.intern("p").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let reg_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Register),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let idx = cx
            .alloc(
                HirNode::Index {
                    base: a_ref,
                    index: zero,
                },
                s,
            )
            .unwrap();
        let addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: idx,
                },
                s,
            )
            .unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(addr)),
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![reg_var, p_var]), s).unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-4 `&a[0]` on register array must fail sema"
        );
    }

    // R-5(a): Standalone `HirNode::Var` tentative array root completes to length 1.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        cx.set_root(var);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "R-5 standalone tentative array root must succeed: {:?}",
            res.diagnostics()
        );
        let sid = res.resolution(var).unwrap();
        assert!(
            matches!(
                res.ty(res.symbol(sid).ty),
                ResolvedType::Array {
                    length: Some(1),
                    ..
                }
            ),
            "R-5 standalone tentative array must complete to length 1, got {:?}",
            res.ty(res.symbol(sid).ty)
        );
    }

    // R-5(b): Standalone `HirNode::Var` incomplete record/enum roots must be diagnosed.
    for (kind, name) in [(TagKind::Struct, "s"), (TagKind::Enum, "e")] {
        let mut cx = HirContext::new();
        let tag_sym = cx.intern("Incomplete").unwrap();
        let tag_ty = cx
            .alloc_type(HirType::Tag {
                kind,
                name: Some(tag_sym),
            })
            .unwrap();
        let var_sym = cx.intern(name).unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: var_sym,
                    ty: tag_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        cx.set_root(var);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-5 standalone incomplete tentative `{name}` root must diagnose incomplete type"
        );
    }

    // R-10: Deeply nested acyclic HIR trees (5,000 levels) must terminate cleanly without
    // stack overflow across expressions, const-eval, statements, braced initializers, types,
    // and `ResolvedHir` type comparisons.
    let deep: usize = 5_000;

    // (1) Deep binary expression (also exercised in StaticAssert const-eval).
    {
        let mut cx = HirContext::new();
        let mut expr = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        for _ in 0..deep {
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            expr = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: expr,
                        rhs: one,
                    },
                    s,
                )
                .unwrap();
        }
        let sa = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: expr,
                    message: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![sa]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 5,000-deep binary expression must diagnose depth limit cleanly"
        );
    }

    // (2) Deep unary expression chain.
    {
        let mut cx = HirContext::new();
        let mut expr = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        for _ in 0..deep {
            expr = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::Plus,
                        operand: expr,
                    },
                    s,
                )
                .unwrap();
        }
        cx.set_root(expr);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 5,000-deep unary expression must diagnose depth limit cleanly"
        );
    }

    // (3) Deep nested blocks.
    {
        let mut cx = HirContext::new();
        let mut blk = cx.alloc(HirNode::Block(vec![]), s).unwrap();
        for _ in 0..deep {
            blk = cx.alloc(HirNode::Block(vec![blk]), s).unwrap();
        }
        cx.set_root(blk);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 5,000-deep block chain must diagnose depth limit cleanly"
        );
    }

    // (4) Deep nested braced initializer list on a static variable (exercises both
    // `resolve_init` and `is_const_init_for_type` / `unwrap_scalar_init`).
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let lit = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let mut init = HirInit::Expr(lit);
        for _ in 0..deep {
            init = HirInit::List(vec![InitEntry {
                designators: vec![],
                value: init,
            }]);
        }
        let sym = cx.intern("deep_init").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: sym,
                    ty: int_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(init),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 5,000-deep braced initializer must diagnose depth limit cleanly"
        );
    }

    // (5) Deep pointer/array `HirType` chain (exercises `resolve_type`, `collect_type_aliases`,
    // `hir_type_has_invalid_bound`, and `rank_shape_for_hir_type`).
    {
        let mut cx = HirContext::new();
        let mut ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        for i in 0..deep {
            ty = if i % 2 == 0 {
                cx.alloc_type(HirType::Pointer(ty)).unwrap()
            } else {
                cx.alloc_type(HirType::Array {
                    element: ty,
                    length: Some(1),
                })
                .unwrap()
            };
        }
        let sym = cx.intern("deep_ty").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: sym,
                    ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-10 5,000-deep pointer/array type chain must diagnose depth limit cleanly"
        );
    }

    // (6) `ResolvedHir` iterative type comparison helpers on 5,000-deep `ResolvedType` chains.
    {
        let cx = HirContext::new();
        let mut res = resolve(&cx).unwrap();
        let leaf_i32 = res
            .types
            .alloc(ResolvedType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let mut a = leaf_i32;
        let mut b = leaf_i32;
        let mut c = res
            .types
            .alloc(ResolvedType::Int {
                signed: false,
                width: IntWidth::W32,
            })
            .unwrap();
        for i in 0..deep {
            if i % 2 == 0 {
                a = res.types.alloc(ResolvedType::Pointer(a)).unwrap();
                b = res.types.alloc(ResolvedType::Pointer(b)).unwrap();
                c = res.types.alloc(ResolvedType::Pointer(c)).unwrap();
            } else {
                a = res
                    .types
                    .alloc(ResolvedType::Array {
                        element: a,
                        length: Some(2),
                    })
                    .unwrap();
                b = res
                    .types
                    .alloc(ResolvedType::Array {
                        element: b,
                        length: Some(2),
                    })
                    .unwrap();
                c = res
                    .types
                    .alloc(ResolvedType::Array {
                        element: c,
                        length: Some(2),
                    })
                    .unwrap();
            }
        }
        assert!(res.types_identical_for_typedef(a, b));
        assert!(!res.types_identical_for_typedef(a, c));
        assert!(res.types_compatible(a, b));
        assert!(!res.types_compatible(a, c));
        assert!(res.types_compatible_qualified(a, b));
        assert!(!res.types_compatible_qualified(a, c));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1 visited-set cleanup across 260-element const arrays, R-2 deep HirInit::List init_value_span, and R-4 per-parameter completeness checks"
)]
fn review_batch8_round3_r1_r2_r4_hir_sema_regressions() {
    let s = make_span();
    let lp64 = crate::ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-1(a): 260-element static & constexpr `double` arrays initialized with negated float
    // expressions `-(1.0 / 3.0)` must not leak `visited` entries across sibling elements, both
    // with and without `ResolveLayout`.
    for is_constexpr in [false, true] {
        let mut cx = HirContext::new();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: f64_ty,
                length: Some(260),
            })
            .unwrap();
        let one_sym = cx.intern("1.0").unwrap();
        let three_sym = cx.intern("3.0").unwrap();
        let mut entries = Vec::with_capacity(260);
        for _ in 0..260 {
            let one = cx.alloc(HirNode::FloatLiteral(one_sym), s).unwrap();
            let three = cx.alloc(HirNode::FloatLiteral(three_sym), s).unwrap();
            let div = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Div,
                        lhs: one,
                        rhs: three,
                    },
                    s,
                )
                .unwrap();
            let neg = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::Neg,
                        operand: div,
                    },
                    s,
                )
                .unwrap();
            entries.push(InitEntry {
                designators: vec![],
                value: HirInit::Expr(neg),
            });
        }
        let name = cx.intern("lut").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name,
                    ty: arr_ty,
                    flags: DeclFlags {
                        storage: Some(if is_constexpr {
                            StorageClass::Constexpr
                        } else {
                            StorageClass::Static
                        }),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::List(entries)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);

        for layout in [None, Some(lp64)] {
            let res = crate::resolve_with_layout(&cx, layout).unwrap();
            assert!(
                !res.has_errors(),
                "R-1 expected 260-element float array (constexpr={is_constexpr}, layout={layout:?}) to resolve cleanly, got: {:?}",
                res.diagnostics()
            );
        }
    }

    // R-1(b): 260-element static `int`, `_Bool`, and pointer arrays exercising layout-free
    // `sizeof(int) + 1`, boolean short-circuit/negation, and static pointer arithmetic must not
    // leak `visited` entries across sibling elements.
    {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let int_ptr_ty = cx.alloc_type(HirType::Pointer(int_ty)).unwrap();
        let int_arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: Some(260),
            })
            .unwrap();
        let bool_arr_ty = cx
            .alloc_type(HirType::Array {
                element: bool_ty,
                length: Some(260),
            })
            .unwrap();
        let ptr_arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ptr_ty,
                length: Some(260),
            })
            .unwrap();

        let g_sym = cx.intern("g").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: int_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();

        let mut size_entries = Vec::with_capacity(260);
        let mut bool_entries = Vec::with_capacity(260);
        let mut ptr_entries = Vec::with_capacity(260);
        for _ in 0..260 {
            let sz = cx.alloc(HirNode::SizeofType(int_ty), s).unwrap();
            let cast_sz = cx
                .alloc(
                    HirNode::Cast {
                        ty: int_ty,
                        operand: sz,
                    },
                    s,
                )
                .unwrap();
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let plus_one = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: cast_sz,
                        rhs: one,
                    },
                    s,
                )
                .unwrap();
            size_entries.push(InitEntry {
                designators: vec![],
                value: HirInit::Expr(plus_one),
            });

            let sz_b = cx.alloc(HirNode::SizeofType(int_ty), s).unwrap();
            let zero_b = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            let gt = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Gt,
                        lhs: sz_b,
                        rhs: zero_b,
                    },
                    s,
                )
                .unwrap();
            let one_b = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let and = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::LogicalAnd,
                        lhs: gt,
                        rhs: one_b,
                    },
                    s,
                )
                .unwrap();
            bool_entries.push(InitEntry {
                designators: vec![],
                value: HirInit::Expr(and),
            });

            let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
            let addr_g = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: g_ref,
                    },
                    s,
                )
                .unwrap();
            let sz_p = cx.alloc(HirNode::SizeofType(int_ty), s).unwrap();
            let ptr_add = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: addr_g,
                        rhs: sz_p,
                    },
                    s,
                )
                .unwrap();
            ptr_entries.push(InitEntry {
                designators: vec![],
                value: HirInit::Expr(ptr_add),
            });
        }

        let sizes_sym = cx.intern("sizes").unwrap();
        let sizes_var = cx
            .alloc(
                HirNode::Var {
                    name: sizes_sym,
                    ty: int_arr_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::List(size_entries)),
                },
                s,
            )
            .unwrap();
        let flags_sym = cx.intern("flags").unwrap();
        let flags_var = cx
            .alloc(
                HirNode::Var {
                    name: flags_sym,
                    ty: bool_arr_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::List(bool_entries)),
                },
                s,
            )
            .unwrap();
        let ptrs_sym = cx.intern("ptrs").unwrap();
        let ptrs_var = cx
            .alloc(
                HirNode::Var {
                    name: ptrs_sym,
                    ty: ptr_arr_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::List(ptr_entries)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(
                HirNode::Module(vec![g_var, sizes_var, flags_var, ptrs_var]),
                s,
            )
            .unwrap();
        cx.set_root(root);

        for layout in [None, Some(lp64)] {
            let res = crate::resolve_with_layout(&cx, layout).unwrap();
            assert!(
                !res.has_errors(),
                "R-1 expected 260-element sizeof/bool/ptr arrays (layout={layout:?}) to resolve cleanly, got: {:?}",
                res.diagnostics()
            );
        }
    }

    // R-2: Deeply nested `HirInit::List` inside designated and excess aggregate initializer
    // entries must not stack-overflow in `init_value_span` before `MAX_SEMA_DEPTH` triggers.
    for excess_case in [false, true] {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: int_ty,
                length: Some(1),
            })
            .unwrap();
        let lit = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let mut deep_list = HirInit::Expr(lit);
        for _ in 0..50_000 {
            deep_list = HirInit::List(vec![InitEntry {
                designators: vec![],
                value: deep_list,
            }]);
        }
        let entries = if excess_case {
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(zero),
                },
                InitEntry {
                    designators: vec![],
                    value: deep_list,
                },
            ]
        } else {
            let idx = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            vec![InitEntry {
                designators: vec![Designator::Index(idx)],
                value: deep_list,
            }]
        };
        let sym = cx.intern("deep_arr").unwrap();
        let var = cx
            .alloc(
                HirNode::Var {
                    name: sym,
                    ty: arr_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(entries)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![var]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-2 50,000-deep aggregate HirInit::List (excess={excess_case}) must diagnose depth limit cleanly"
        );
    }

    // R-4: In a function definition, parameter 0 of incomplete tag type completed by parameter 1's
    // `func_param_hoisted` must be rejected; prototypes and pointer parameters remain allowed.
    for (has_body, param0_is_ptr, expect_error) in [
        (true, false, true),
        (false, false, false),
        (true, true, false),
    ] {
        let mut cx = HirContext::new();
        let int_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let s_tag = cx.intern("S").unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let s_ptr_ty = cx.alloc_type(HirType::Pointer(s_ty)).unwrap();
        let x_sym = cx.intern("x").unwrap();
        let rec_s = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let body = if has_body {
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            let ret = cx.alloc(HirNode::Return(Some(zero)), s).unwrap();
            Some(cx.alloc(HirNode::Block(vec![ret]), s).unwrap())
        } else {
            None
        };
        let fn_id = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(a_sym),
                            ty: if param0_is_ptr { s_ptr_ty } else { s_ty },
                        },
                        Param {
                            name: Some(b_sym),
                            ty: s_ptr_ty,
                        },
                    ],
                    ret: int_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body,
                },
                s,
            )
            .unwrap();
        cx.set_func_param_hoisted(fn_id, 1, vec![rec_s]);
        let root = cx.alloc(HirNode::Module(vec![fn_id]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        if expect_error {
            assert!(
                res.diagnostics()
                    .iter()
                    .any(|d| d.message().contains("parameter has incomplete type")),
                "R-4 expected incomplete parameter error (has_body={has_body}, ptr={param0_is_ptr}), got: {:?}",
                res.diagnostics()
            );
        } else {
            assert!(
                !res.has_errors(),
                "R-4 expected clean resolution (has_body={has_body}, ptr={param0_is_ptr}), got: {:?}",
                res.diagnostics()
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1 typedef DAG interning/memoization, R-2 20000-deep typedef chains, R-9 block extern array refinement, and R-10 OOB static pointer comparison bounds"
)]
fn review_batch8_round4_r1_r2_r9_r10_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-1a & R-1b: Exponential typedef DAG (depth 40 -> 2^40 paths) must neither OOM in RankShape
    // cloning nor hang in `types_identical_inner`, `types_compatible_inner`, `rank_shapes_*`, or
    // `composite_type` / `composite_rank_shape`.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = cx
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let mut items = Vec::new();
        let a0_sym = cx.intern("A0").unwrap();
        let b0_sym = cx.intern("B0").unwrap();
        let a0_ty = cx
            .alloc_type(HirType::Function {
                params: vec![i32_ty],
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let b0_ty = cx
            .alloc_type(HirType::Function {
                params: vec![const_i32],
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: a0_sym,
                    ty: a0_ty,
                },
                s,
            )
            .unwrap(),
        );
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: b0_sym,
                    ty: b0_ty,
                },
                s,
            )
            .unwrap(),
        );
        let mut prev_a = a0_sym;
        let mut prev_b = b0_sym;
        for i in 1..=40_u32 {
            let cur_a = cx.intern(&format!("A{i}")).unwrap();
            let cur_b = cx.intern(&format!("B{i}")).unwrap();
            let na = cx.alloc_type(HirType::Named(prev_a)).unwrap();
            let pa = cx.alloc_type(HirType::Pointer(na)).unwrap();
            let fa = cx
                .alloc_type(HirType::Function {
                    params: vec![pa, pa],
                    ret: void_ty,
                    variadic: false,
                })
                .unwrap();
            let nb = cx.alloc_type(HirType::Named(prev_b)).unwrap();
            let pb = cx.alloc_type(HirType::Pointer(nb)).unwrap();
            let fb = cx
                .alloc_type(HirType::Function {
                    params: vec![pb, pb],
                    ret: void_ty,
                    variadic: false,
                })
                .unwrap();
            items.push(
                cx.alloc(
                    HirNode::TypeAlias {
                        name: cur_a,
                        ty: fa,
                    },
                    s,
                )
                .unwrap(),
            );
            items.push(
                cx.alloc(
                    HirNode::TypeAlias {
                        name: cur_b,
                        ty: fb,
                    },
                    s,
                )
                .unwrap(),
            );
            prev_a = cur_a;
            prev_b = cur_b;
        }
        // Compatible typedef redeclaration `typedef A40 T; typedef B40 T;` and compatible function
        // redeclarations `void f(A40 *); void f(B40 *);`.
        let t_sym = cx.intern("T").unwrap();
        let named_lhs = cx.alloc_type(HirType::Named(prev_a)).unwrap();
        let named_rhs = cx.alloc_type(HirType::Named(prev_b)).unwrap();
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: named_lhs,
                },
                s,
            )
            .unwrap(),
        );
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: named_rhs,
                },
                s,
            )
            .unwrap(),
        );
        let f_sym = cx.intern("f").unwrap();
        let ptr_lhs = cx.alloc_type(HirType::Pointer(named_lhs)).unwrap();
        let ptr_rhs = cx.alloc_type(HirType::Pointer(named_rhs)).unwrap();
        items.push(
            cx.alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: None,
                        ty: ptr_lhs,
                    }],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap(),
        );
        items.push(
            cx.alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: None,
                        ty: ptr_rhs,
                    }],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap(),
        );
        let root = cx.alloc(HirNode::Module(items), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-1 depth-40 typedef DAG must resolve cleanly, got: {:?}",
            res.diagnostics()
        );
    }

    // R-2: 20,000-deep linear typedef array chain must resolve without stack overflow in
    // `is_complete_object_type_with_shape`, `apply_qualifiers`, `strip_effective_qualifiers`,
    // `rank_shapes_identical`, `type_size_and_align_inner`, and `Analyzer::drop`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let mut items = Vec::with_capacity(20_005);
        let a0_sym = cx.intern("A0").unwrap();
        let a0_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(1),
            })
            .unwrap();
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: a0_sym,
                    ty: a0_ty,
                },
                s,
            )
            .unwrap(),
        );
        let mut prev = a0_sym;
        for i in 1..=20_000_u32 {
            let cur = cx.intern(&format!("A{i}")).unwrap();
            let named = cx.alloc_type(HirType::Named(prev)).unwrap();
            let arr = cx
                .alloc_type(HirType::Array {
                    element: named,
                    length: Some(1),
                })
                .unwrap();
            items.push(
                cx.alloc(HirNode::TypeAlias { name: cur, ty: arr }, s)
                    .unwrap(),
            );
            prev = cur;
        }
        // `const A20000 x; typedef A20000 T; typedef A20000 T;` + `p - q` exercising
        // `apply_qualifiers`, `rank_shapes_identical`, `strip_effective_qualifiers`, and `sizeof`.
        let named_top = cx.alloc_type(HirType::Named(prev)).unwrap();
        let const_top = cx
            .alloc_type(HirType::Qualified {
                inner: named_top,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        items.push(alloc_var(&mut cx, "x", const_top, None, s));
        let t_sym = cx.intern("T").unwrap();
        let named_t1 = cx.alloc_type(HirType::Named(prev)).unwrap();
        let named_t2 = cx.alloc_type(HirType::Named(prev)).unwrap();
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: named_t1,
                },
                s,
            )
            .unwrap(),
        );
        items.push(
            cx.alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: named_t2,
                },
                s,
            )
            .unwrap(),
        );
        let ptr_top = cx.alloc_type(HirType::Pointer(const_top)).unwrap();
        let p_sym = cx.intern("p").unwrap();
        let q_sym = cx.intern("q").unwrap();
        let p_ref = cx.alloc(HirNode::Name(p_sym), s).unwrap();
        let q_ref = cx.alloc(HirNode::Name(q_sym), s).unwrap();
        let diff = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: p_ref,
                    rhs: q_ref,
                },
                s,
            )
            .unwrap();
        let sz_top = cx.alloc(HirNode::SizeofType(const_top), s).unwrap();
        let four_lit = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let sz_eq_4 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: sz_top,
                    rhs: four_lit,
                },
                s,
            )
            .unwrap();
        items.push(
            cx.alloc(
                HirNode::StaticAssert {
                    cond: sz_eq_4,
                    message: None,
                },
                s,
            )
            .unwrap(),
        );
        let ret = cx.alloc(HirNode::Return(Some(diff)), s).unwrap();
        let body = cx.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        items.push(
            cx.alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![
                        Param {
                            name: Some(p_sym),
                            ty: ptr_top,
                        },
                        Param {
                            name: Some(q_sym),
                            ty: ptr_top,
                        },
                    ],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap(),
        );
        let root = cx.alloc(HirNode::Module(items), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-2 20,000-deep typedef array chain must resolve cleanly, got: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.const_value(sz_eq_4), Some(1));
    }

    // R-9: Block-scope `extern int a[4];` refining file-scope `extern int a[];` is respected by
    // static address / `constexpr` evaluation in both layout-free and layout-aware modes.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let unsized_arr = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let sized_arr = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let b1_sym = cx.intern("b1").unwrap();
        let b2_sym = cx.intern("b2").unwrap();
        let extern_flags = DeclFlags {
            storage: Some(StorageClass::Extern),
            ..DeclFlags::default()
        };
        let constexpr_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };
        let global_a = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: unsized_arr,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let local_a = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: sized_arr,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref1 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let idx1 = cx
            .alloc(
                HirNode::Index {
                    base: a_ref1,
                    index: one,
                },
                s,
            )
            .unwrap();
        let addr_idx1 = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: idx1,
                },
                s,
            )
            .unwrap();
        let np1 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: addr_idx1,
                    rhs: np1,
                },
                s,
            )
            .unwrap();
        let b1_var = cx
            .alloc(
                HirNode::Var {
                    name: b1_sym,
                    ty: bool_ty,
                    flags: constexpr_flags,
                    init: Some(HirInit::Expr(cmp1)),
                },
                s,
            )
            .unwrap();

        let a_ref2 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let a_plus_4 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: a_ref2,
                    rhs: four,
                },
                s,
            )
            .unwrap();
        let np2 = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp2 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: a_plus_4,
                    rhs: np2,
                },
                s,
            )
            .unwrap();
        let b2_var = cx
            .alloc(
                HirNode::Var {
                    name: b2_sym,
                    ty: bool_ty,
                    flags: constexpr_flags,
                    init: Some(HirInit::Expr(cmp2)),
                },
                s,
            )
            .unwrap();

        let body = cx
            .alloc(HirNode::Block(vec![local_a, b1_var, b2_var]), s)
            .unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![global_a, func]), s).unwrap();
        cx.set_root(root);

        let res_free = resolve(&cx).unwrap();
        assert!(
            !res_free.has_errors(),
            "R-9 layout-free resolution failed: {:?}",
            res_free.diagnostics()
        );
        let res_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res_lp64.has_errors(),
            "R-9 lp64 resolution failed: {:?}",
            res_lp64.diagnostics()
        );
    }

    // R-10: Out-of-bounds static pointer comparisons must be rejected in `constexpr` and static
    // constant initializers under both layout-free and layout-aware resolution.
    for (op, lhs_off, rhs_off, expect_ok) in [
        (BinaryOp::Lt, -1_i128, 100_i128, false),
        (BinaryOp::Eq, -1, -1, false),
        (BinaryOp::Eq, 5, 5, false),
        (BinaryOp::Lt, 1, 5, false),
        (BinaryOp::Lt, 1, 4, true),
        (BinaryOp::Eq, 4, 4, true),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let arr4_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr4_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let mk_off = |cx: &mut HirContext, off: i128| {
            let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
            let (arith_op, mag) = if off < 0 {
                (BinaryOp::Sub, -off)
            } else {
                (BinaryOp::Add, off)
            };
            let lit = cx.alloc(HirNode::IntLiteral(mag), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: arith_op,
                    lhs: a_ref,
                    rhs: lit,
                },
                s,
            )
            .unwrap()
        };
        let lhs_expr = mk_off(&mut cx, lhs_off);
        let rhs_expr = mk_off(&mut cx, rhs_off);
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op,
                    lhs: lhs_expr,
                    rhs: rhs_expr,
                },
                s,
            )
            .unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: DeclFlags {
                        constexpr: true,
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![a_var, b_var]), s).unwrap();
        cx.set_root(root);

        let res_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        if expect_ok {
            assert!(
                !res_lp64.has_errors(),
                "R-10 lp64 expected valid ({op:?}, {lhs_off}, {rhs_off}), got: {:?}",
                res_lp64.diagnostics()
            );
            let b_sym_id = res_lp64.resolution(b_var).unwrap();
            assert_eq!(
                res_lp64.constexpr_value(b_sym_id),
                Some(1),
                "R-10 lp64 expected valid comparison ({op:?}, {lhs_off}, {rhs_off}) to fold to true"
            );
        } else {
            let res_free = resolve(&cx).unwrap();
            assert!(
                res_free.has_errors(),
                "R-10 layout-free must reject OOB comparison ({op:?}, {lhs_off}, {rhs_off})"
            );
            assert!(
                res_lp64.has_errors(),
                "R-10 lp64 must reject OOB comparison ({op:?}, {lhs_off}, {rhs_off})"
            );
        }

        // Also test `static int x = ...;` (non-constexpr constant initializer) in both layout-free
        // and layout-aware modes so `is_const_expr_mode_inner` bounds validation is exercised.
        let mut cx_static = HirContext::new();
        let i32_s = cx_static
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr4_s = cx_static
            .alloc_type(HirType::Array {
                element: i32_s,
                length: Some(4),
            })
            .unwrap();
        let a_s = cx_static.intern("a").unwrap();
        let x_s = cx_static.intern("x").unwrap();
        let a_var_s = cx_static
            .alloc(
                HirNode::Var {
                    name: a_s,
                    ty: arr4_s,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let mk_off_s = |cx: &mut HirContext, off: i128| {
            let a_ref = cx.alloc(HirNode::Name(a_s), s).unwrap();
            let (arith_op, mag) = if off < 0 {
                (BinaryOp::Sub, -off)
            } else {
                (BinaryOp::Add, off)
            };
            let lit = cx.alloc(HirNode::IntLiteral(mag), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: arith_op,
                    lhs: a_ref,
                    rhs: lit,
                },
                s,
            )
            .unwrap()
        };
        let lhs_s = mk_off_s(&mut cx_static, lhs_off);
        let rhs_s = mk_off_s(&mut cx_static, rhs_off);
        let cmp_s = cx_static
            .alloc(
                HirNode::Binary {
                    op,
                    lhs: lhs_s,
                    rhs: rhs_s,
                },
                s,
            )
            .unwrap();
        let x_var_s = cx_static
            .alloc(
                HirNode::Var {
                    name: x_s,
                    ty: i32_s,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        ..DeclFlags::default()
                    },
                    init: Some(HirInit::Expr(cmp_s)),
                },
                s,
            )
            .unwrap();
        let root_s = cx_static
            .alloc(HirNode::Module(vec![a_var_s, x_var_s]), s)
            .unwrap();
        cx_static.set_root(root_s);
        let res_s_free = resolve(&cx_static).unwrap();
        let res_s_lp64 = resolve_with_layout(&cx_static, Some(lp64)).unwrap();
        if expect_ok {
            assert!(
                !res_s_free.has_errors(),
                "R-10 static layout-free expected valid ({op:?}, {lhs_off}, {rhs_off}), got: {:?}",
                res_s_free.diagnostics()
            );
            assert!(
                !res_s_lp64.has_errors(),
                "R-10 static lp64 expected valid ({op:?}, {lhs_off}, {rhs_off}), got: {:?}",
                res_s_lp64.diagnostics()
            );
        } else {
            assert!(
                res_s_free.has_errors(),
                "R-10 static layout-free must reject OOB ({op:?}, {lhs_off}, {rhs_off})"
            );
            assert!(
                res_s_lp64.has_errors(),
                "R-10 static lp64 must reject OOB ({op:?}, {lhs_off}, {rhs_off})"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-2 intermediate OOB pointer arithmetic, R-3 OOB/one-past-end static member offsets, and R-4 HirNode/HirType DAG memoization and visit budgets"
)]
fn review_batch8_round6_r2_r3_r4_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let ce_flags = DeclFlags {
        constexpr: true,
        ..DeclFlags::default()
    };
    let static_flags = DeclFlags {
        storage: Some(StorageClass::Static),
        ..DeclFlags::default()
    };
    let extern_flags = DeclFlags {
        storage: Some(StorageClass::Extern),
        ..DeclFlags::default()
    };

    // R-2: Out-of-bounds intermediate static pointer arithmetic must permanently invalidate
    // layout-aware offset tracking even if a subsequent step returns to `[0, base_size]`.
    // 1. `static int a[4]; constexpr bool b = ((a - 1) + 1) == a;`
    // 2. `static int a[4]; constexpr bool b = ((a + 100) - 99) == (a + 1);`
    // 3. `static int a[4]; constexpr bool ok = ((a + 4) - 4) == a;` (valid roundtrip!)
    for (first_op, first_mag, second_op, second_mag, rhs_off, expect_lp64_ok) in [
        (BinaryOp::Sub, 1_i128, BinaryOp::Add, 1_i128, 0_i128, false),
        (
            BinaryOp::Add,
            100_i128,
            BinaryOp::Sub,
            99_i128,
            1_i128,
            false,
        ),
        (BinaryOp::Add, 4_i128, BinaryOp::Sub, 4_i128, 0_i128, true),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let arr4_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr4_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref1 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let lit1 = cx.alloc(HirNode::IntLiteral(first_mag), s).unwrap();
        let step1 = cx
            .alloc(
                HirNode::Binary {
                    op: first_op,
                    lhs: a_ref1,
                    rhs: lit1,
                },
                s,
            )
            .unwrap();
        let lit2 = cx.alloc(HirNode::IntLiteral(second_mag), s).unwrap();
        let step2 = cx
            .alloc(
                HirNode::Binary {
                    op: second_op,
                    lhs: step1,
                    rhs: lit2,
                },
                s,
            )
            .unwrap();
        let a_ref2 = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let rhs_expr = if rhs_off == 0 {
            a_ref2
        } else {
            let lit_r = cx.alloc(HirNode::IntLiteral(rhs_off), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: a_ref2,
                    rhs: lit_r,
                },
                s,
            )
            .unwrap()
        };
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: step2,
                    rhs: rhs_expr,
                },
                s,
            )
            .unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![a_var, b_var]), s).unwrap();
        cx.set_root(root);

        let res_free = resolve(&cx).unwrap();
        let res_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        if expect_lp64_ok {
            assert!(
                !res_lp64.has_errors(),
                "R-2 expected valid lp64 roundtrip, got: {:?}",
                res_lp64.diagnostics()
            );
            let b_id = res_lp64.resolution(b_var).unwrap();
            assert_eq!(res_lp64.constexpr_value(b_id), Some(1));
        } else {
            assert!(
                res_free.has_errors(),
                "R-2 layout-free must reject intermediate OOB ({first_op:?} {first_mag}, {second_op:?} {second_mag})"
            );
            assert!(
                res_lp64.has_errors(),
                "R-2 lp64 must reject intermediate OOB ({first_op:?} {first_mag}, {second_op:?} {second_mag})"
            );
        }
    }

    // R-2 case 3: `extern int a[]; constexpr bool b = ((a - 1) + 1) != nullptr;` must be rejected,
    // while `extern int a[]; constexpr bool ok = (a + 0) != nullptr;` remains valid.
    for (bad_step, expect_ok) in [(true, false), (false, true)] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let unsized_arr = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: unsized_arr,
                    flags: extern_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let ptr_expr = if bad_step {
            let one1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let sub1 = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Sub,
                        lhs: a_ref,
                        rhs: one1,
                    },
                    s,
                )
                .unwrap();
            let one2 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: sub1,
                    rhs: one2,
                },
                s,
            )
            .unwrap()
        } else {
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: a_ref,
                    rhs: zero,
                },
                s,
            )
            .unwrap()
        };
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: ptr_expr,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ne)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![a_var, b_var]), s).unwrap();
        cx.set_root(root);

        let res_free = resolve(&cx).unwrap();
        let res_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        if expect_ok {
            assert!(!res_free.has_errors(), "R-2 (a + 0) layout-free failed");
            assert!(!res_lp64.has_errors(), "R-2 (a + 0) lp64 failed");
        } else {
            assert!(
                res_free.has_errors(),
                "R-2 layout-free must reject ((a - 1) + 1) on incomplete array"
            );
            assert!(
                res_lp64.has_errors(),
                "R-2 lp64 must reject ((a - 1) + 1) on incomplete array"
            );
        }
    }

    // R-3(1): One-past-the-end struct field 0 (`&((&s + 1)->a) != nullptr`) and union field
    // (`&((&u + 1)->b) != nullptr`) must be rejected in both layout-free and lp64 modes.
    for kind in [RecordKind::Struct, RecordKind::Union] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let tag_sym = cx.intern("R").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind,
                    tag: Some(tag_sym),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b_sym),
                            ty: if kind == RecordKind::Struct {
                                i32_ty
                            } else {
                                f64_ty
                            },
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let rec_ty = cx
            .alloc_type(HirType::Tag {
                kind: if kind == RecordKind::Struct {
                    TagKind::Struct
                } else {
                    TagKind::Union
                },
                name: Some(tag_sym),
            })
            .unwrap();
        let obj_sym = cx.intern("obj").unwrap();
        let obj_var = cx
            .alloc(
                HirNode::Var {
                    name: obj_sym,
                    ty: rec_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let obj_ref = cx.alloc(HirNode::Name(obj_sym), s).unwrap();
        let addr_obj = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: obj_ref,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let past_end = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr_obj,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let accessed_field = if kind == RecordKind::Struct {
            a_sym
        } else {
            b_sym
        };
        let mem = cx
            .alloc(
                HirNode::Member {
                    base: past_end,
                    field: accessed_field,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let addr_mem = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: mem,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: addr_mem,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx.intern("bad").unwrap();
        let bad_var = cx
            .alloc(
                HirNode::Var {
                    name: bad_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ne)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, obj_var, bad_var]), s)
            .unwrap();
        cx.set_root(root);

        assert!(
            resolve(&cx).unwrap().has_errors(),
            "R-3(1) layout-free must reject one-past-end {kind:?} member access"
        );
        assert!(
            resolve_with_layout(&cx, Some(lp64)).unwrap().has_errors(),
            "R-3(1) lp64 must reject one-past-end {kind:?} member access"
        );
    }

    // R-3(2): Negative byte offset + field offset (`&(((struct S *)((char *)&s - 4))->b) == &s.a`)
    // and undersized object reinterpretation (`&(((struct S *)&x)->a / ->b) != nullptr`) must be
    // rejected in both layout-free and lp64 modes.
    {
        let mut cx = HirContext::new();
        let i8_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let ptr_i8 = cx.alloc_type(HirType::Pointer(i8_ty)).unwrap();
        let s_tag = cx.intern("S").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_s = cx.alloc_type(HirType::Pointer(s_ty)).unwrap();
        let s_sym = cx.intern("s").unwrap();
        let s_var = cx
            .alloc(
                HirNode::Var {
                    name: s_sym,
                    ty: s_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let s_ref1 = cx.alloc(HirNode::Name(s_sym), s).unwrap();
        let addr_s = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: s_ref1,
                },
                s,
            )
            .unwrap();
        let as_char = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_i8,
                    operand: addr_s,
                },
                s,
            )
            .unwrap();
        let four = cx.alloc(HirNode::IntLiteral(4), s).unwrap();
        let back4 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: as_char,
                    rhs: four,
                },
                s,
            )
            .unwrap();
        let as_s = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_s,
                    operand: back4,
                },
                s,
            )
            .unwrap();
        let mem_b = cx
            .alloc(
                HirNode::Member {
                    base: as_s,
                    field: b_sym,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let addr_b = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: mem_b,
                },
                s,
            )
            .unwrap();
        let s_ref2 = cx.alloc(HirNode::Name(s_sym), s).unwrap();
        let mem_a = cx
            .alloc(
                HirNode::Member {
                    base: s_ref2,
                    field: a_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let addr_a = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: mem_a,
                },
                s,
            )
            .unwrap();
        let eq = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: addr_b,
                    rhs: addr_a,
                },
                s,
            )
            .unwrap();
        let bad3_sym = cx.intern("bad3").unwrap();
        let bad3 = cx
            .alloc(
                HirNode::Var {
                    name: bad3_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(eq)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, s_var, bad3]), s)
            .unwrap();
        cx.set_root(root);

        assert!(
            resolve(&cx).unwrap().has_errors(),
            "R-3(2) bad3 must fail layout-free"
        );
        assert!(
            resolve_with_layout(&cx, Some(lp64)).unwrap().has_errors(),
            "R-3(2) bad3 must fail lp64"
        );
    }

    for access_b in [false, true] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let s_tag = cx.intern("S").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let b_sym = cx.intern("b").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_tag),
                    fields: vec![
                        Field {
                            name: Some(a_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(b_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let s_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_tag),
            })
            .unwrap();
        let ptr_s = cx.alloc_type(HirType::Pointer(s_ty)).unwrap();
        let x_sym = cx.intern("x").unwrap();
        let x_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let x_ref = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let addr_x = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: x_ref,
                },
                s,
            )
            .unwrap();
        let as_s = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_s,
                    operand: addr_x,
                },
                s,
            )
            .unwrap();
        let mem = cx
            .alloc(
                HirNode::Member {
                    base: as_s,
                    field: if access_b { b_sym } else { a_sym },
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let addr_m = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: mem,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: addr_m,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let bad4_sym = cx.intern("bad4").unwrap();
        let bad4 = cx
            .alloc(
                HirNode::Var {
                    name: bad4_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ne)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, x_var, bad4]), s)
            .unwrap();
        cx.set_root(root);

        assert!(
            resolve(&cx).unwrap().has_errors(),
            "R-3(2) undersized struct access (field_b={access_b}) must fail layout-free"
        );
        assert!(
            resolve_with_layout(&cx, Some(lp64)).unwrap().has_errors(),
            "R-3(2) undersized struct access (field_b={access_b}) must fail lp64"
        );
    }

    // R-3(3): Valid member accesses including trailing flexible-array member remain accepted in
    // both layout-free and lp64 modes.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let unsized_i32 = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let flex_tag = cx.intern("Flex").unwrap();
        let n_sym = cx.intern("n").unwrap();
        let data_sym = cx.intern("data").unwrap();
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(flex_tag),
                    fields: vec![
                        Field {
                            name: Some(n_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(data_sym),
                            ty: unsized_i32,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let flex_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(flex_tag),
            })
            .unwrap();
        let f_sym = cx.intern("f").unwrap();
        let f_var = cx
            .alloc(
                HirNode::Var {
                    name: f_sym,
                    ty: flex_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let f_ref1 = cx.alloc(HirNode::Name(f_sym), s).unwrap();
        let mem_n = cx
            .alloc(
                HirNode::Member {
                    base: f_ref1,
                    field: n_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let addr_n = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: mem_n,
                },
                s,
            )
            .unwrap();
        let f_ref2 = cx.alloc(HirNode::Name(f_sym), s).unwrap();
        let addr_f = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: f_ref2,
                },
                s,
            )
            .unwrap();
        let cast_f = cx
            .alloc(
                HirNode::Cast {
                    ty: ptr_i32,
                    operand: addr_f,
                },
                s,
            )
            .unwrap();
        let eq0 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: addr_n,
                    rhs: cast_f,
                },
                s,
            )
            .unwrap();
        let ok1_sym = cx.intern("ok1").unwrap();
        let ok1 = cx
            .alloc(
                HirNode::Var {
                    name: ok1_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(eq0)),
                },
                s,
            )
            .unwrap();
        let f_ref3 = cx.alloc(HirNode::Name(f_sym), s).unwrap();
        let mem_data = cx
            .alloc(
                HirNode::Member {
                    base: f_ref3,
                    field: data_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let ne_data = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: mem_data,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let ok2_sym = cx.intern("ok2").unwrap();
        let ok2 = cx
            .alloc(
                HirNode::Var {
                    name: ok2_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(ne_data)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, f_var, ok1, ok2]), s)
            .unwrap();
        cx.set_root(root);

        let r_free = resolve(&cx).unwrap();
        assert!(
            !r_free.has_errors(),
            "R-3(3) valid field 0 & flexible-array access failed layout-free: {:?}",
            r_free.diagnostics()
        );
        let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !r_lp64.has_errors(),
            "R-3(3) valid field 0 & flexible-array access failed lp64: {:?}",
            r_lp64.diagnostics()
        );
    }

    // R-4(1): 41-node acyclic integer expression DAG (`e = e + e` repeated 40 times) in both
    // `resolve_expr`, `constexpr`, `static_assert`, `eval_const_int`, `eval_const_arith_int`,
    // `is_const_expr_mode_inner`, `is_structural_const_int`, and `eval_layout_free_ice` must run
    // in O(V) without hanging.
    {
        let mut cx = HirContext::new();
        let i64_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let mut e = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        cx.set_int_literal_type(e, true, IntWidth::W64);
        for _ in 0..40 {
            e = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: e,
                        rhs: e,
                    },
                    s,
                )
                .unwrap();
        }
        let ce_sym = cx.intern("big").unwrap();
        let ce_var = cx
            .alloc(
                HirNode::Var {
                    name: ce_sym,
                    ty: i64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(e)),
                },
                s,
            )
            .unwrap();
        let expected_lit = cx.alloc(HirNode::IntLiteral(1_i128 << 40), s).unwrap();
        cx.set_int_literal_type(expected_lit, true, IntWidth::W64);
        let eq_assert = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Eq,
                    lhs: e,
                    rhs: expected_lit,
                },
                s,
            )
            .unwrap();
        let sa = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: eq_assert,
                    message: None,
                },
                s,
            )
            .unwrap();
        // Also exercise `eval_layout_free_ice` on an expression DAG containing `sizeof(long)`!
        let sz_node = cx.alloc(HirNode::SizeofType(i64_ty), s).unwrap();
        let mut sz_dag = sz_node;
        for _ in 0..40 {
            sz_dag = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: sz_dag,
                        rhs: sz_dag,
                    },
                    s,
                )
                .unwrap();
        }
        let sa_layout = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: sz_dag,
                    message: None,
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![ce_var, sa, sa_layout]), s)
            .unwrap();
        cx.set_root(root);

        let r_free = resolve(&cx).unwrap();
        assert!(
            !r_free.has_errors(),
            "R-4(1) 41-node int/sizeof DAG failed layout-free: {:?}",
            r_free.diagnostics()
        );
        let ce_id = r_free.resolution(ce_var).unwrap();
        assert_eq!(r_free.constexpr_value(ce_id), Some(1_i128 << 40));

        let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !r_lp64.has_errors(),
            "R-4(1) 41-node int/sizeof DAG failed lp64: {:?}",
            r_lp64.diagnostics()
        );
    }

    // R-4(2): 41-node float DAG, bool DAG, and static-addr ternary DAG in `constexpr` initializers.
    {
        let mut cx = HirContext::new();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();

        let one_f = cx.intern("1.0").unwrap();
        let mut f_dag = cx.alloc(HirNode::FloatLiteral(one_f), s).unwrap();
        for _ in 0..40 {
            f_dag = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: f_dag,
                        rhs: f_dag,
                    },
                    s,
                )
                .unwrap();
        }
        let d_sym = cx.intern("d").unwrap();
        let d_var = cx
            .alloc(
                HirNode::Var {
                    name: d_sym,
                    ty: f64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(f_dag)),
                },
                s,
            )
            .unwrap();

        let mut b_dag = cx.alloc(HirNode::BoolLiteral(false), s).unwrap();
        for _ in 0..40 {
            b_dag = cx
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::LogicalOr,
                        lhs: b_dag,
                        rhs: b_dag,
                    },
                    s,
                )
                .unwrap();
        }
        let b_sym = cx.intern("b").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(b_dag)),
                },
                s,
            )
            .unwrap();

        let g_sym = cx.intern("g").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: i32_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let mut p_dag = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref,
                },
                s,
            )
            .unwrap();
        let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        for _ in 0..40 {
            p_dag = cx
                .alloc(
                    HirNode::Ternary {
                        cond: zero,
                        then_expr: p_dag,
                        else_expr: p_dag,
                    },
                    s,
                )
                .unwrap();
        }
        let p_sym = cx.intern("p").unwrap();
        let p_var = cx
            .alloc(
                HirNode::Var {
                    name: p_sym,
                    ty: ptr_i32,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(p_dag)),
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let p_ne = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: p_dag,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let nonnull_sym = cx.intern("pn").unwrap();
        let nonnull_var = cx
            .alloc(
                HirNode::Var {
                    name: nonnull_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(p_ne)),
                },
                s,
            )
            .unwrap();

        let root = cx
            .alloc(
                HirNode::Module(vec![d_var, b_var, g_var, p_var, nonnull_var]),
                s,
            )
            .unwrap();
        cx.set_root(root);

        let r_free = resolve(&cx).unwrap();
        assert!(
            !r_free.has_errors(),
            "R-4(2) float/bool/static-addr DAG failed layout-free: {:?}",
            r_free.diagnostics()
        );
        let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !r_lp64.has_errors(),
            "R-4(2) float/bool/static-addr DAG failed lp64: {:?}",
            r_lp64.diagnostics()
        );
        let nonnull_id = r_lp64.resolution(nonnull_var).unwrap();
        assert_eq!(r_lp64.constexpr_value(nonnull_id), Some(1));
    }

    // R-4(3): 41-type acyclic `HirType` DAG (`p = Pointer(t); t = Function { params: [p, p], ret: void }`)
    // must resolve in O(V) with zero errors.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let mut t = void_ty;
        for _ in 0..40 {
            let p = cx.alloc_type(HirType::Pointer(t)).unwrap();
            t = cx
                .alloc_type(HirType::Function {
                    params: vec![p, p],
                    ret: void_ty,
                    variadic: false,
                })
                .unwrap();
        }
        let fp = cx.alloc_type(HirType::Pointer(t)).unwrap();
        let v_sym = cx.intern("fn_dag_ptr").unwrap();
        let v_node = cx
            .alloc(
                HirNode::Var {
                    name: v_sym,
                    ty: fp,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![v_node]), s).unwrap();
        cx.set_root(root);

        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-4(3) 41-type HirType DAG must resolve cleanly in O(V), got: {:?}",
            res.diagnostics()
        );
    }

    // R-4(4): 41-node acyclic statement DAG (`Block([s, s])` repeated 40 times) must hit the
    // bounded visit budget cleanly and report a diagnostic without hanging.
    {
        let mut cx = HirContext::new();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let mut stmt = cx.alloc(HirNode::Block(Vec::new()), s).unwrap();
        for _ in 0..40 {
            stmt = cx.alloc(HirNode::Block(vec![stmt, stmt]), s).unwrap();
        }
        let f_sym = cx.intern("dag_stmt").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(stmt),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        assert!(
            res.has_errors(),
            "R-4(4) exponential statement DAG must diagnose visit budget cleanly"
        );
    }

    // R-4(5): Sibling isolation in `ConstEvalCtx` — a depth-limit cutoff in one branch of a
    // constant expression must not poison memoization for a shallower sibling sharing a node.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let shared = cx.alloc(HirNode::IntLiteral(7), s).unwrap();
        // Wrap `shared` in 256 unary `+` nodes so evaluating `deep` hits MAX_SEMA_DEPTH at `shared`.
        let mut deep = shared;
        for _ in 0..260 {
            deep = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::Plus,
                        operand: deep,
                    },
                    s,
                )
                .unwrap();
        }
        // `shallow = shared + shared` (depth 2 -> must still fold to 14!).
        let shallow = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: shared,
                    rhs: shared,
                },
                s,
            )
            .unwrap();
        let d_sym = cx.intern("deep_v").unwrap();
        let d_var = cx
            .alloc(
                HirNode::Var {
                    name: d_sym,
                    ty: i32_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(deep)),
                },
                s,
            )
            .unwrap();
        let ok_sym = cx.intern("ok_v").unwrap();
        let ok_var = cx
            .alloc(
                HirNode::Var {
                    name: ok_sym,
                    ty: i32_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(shallow)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![d_var, ok_var]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        let ok_id = res.resolution(ok_var).unwrap();
        assert_eq!(
            res.constexpr_value(ok_id),
            Some(14),
            "R-4(5) depth cutoff in earlier expression must not poison shared sibling node"
        );

        // Intra-expression sibling isolation: in `deep_casts(sub_addr) + sub_addr`, the left
        // operand hits `MAX_SEMA_DEPTH` inside `sub_addr` during `is_addr_carrying_expr_guarded`.
        // Because `cutoff_events` prevents caching cut-off results, the shallower right sibling
        // still sees `sub_addr` as address-carrying and rejects `constexpr long bad = ...`.
        let mut cx2 = HirContext::new();
        let i64_ty = cx2
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let g_sym = cx2.intern("g").unwrap();
        let g_var = cx2
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: i64_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref = cx2.alloc(HirNode::Name(g_sym), s).unwrap();
        let addr_g = cx2
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g_ref,
                },
                s,
            )
            .unwrap();
        let sub_addr = cx2
            .alloc(
                HirNode::Cast {
                    ty: i64_ty,
                    operand: addr_g,
                },
                s,
            )
            .unwrap();
        let mut deep_addr = sub_addr;
        for _ in 0..255 {
            deep_addr = cx2
                .alloc(
                    HirNode::Cast {
                        ty: i64_ty,
                        operand: deep_addr,
                    },
                    s,
                )
                .unwrap();
        }
        let combined = cx2
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: deep_addr,
                    rhs: sub_addr,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx2.intern("bad_iso").unwrap();
        let bad_var = cx2
            .alloc(
                HirNode::Var {
                    name: bad_sym,
                    ty: i64_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(combined)),
                },
                s,
            )
            .unwrap();
        let root2 = cx2.alloc(HirNode::Module(vec![g_var, bad_var]), s).unwrap();
        cx2.set_root(root2);
        let res2 = resolve_with_layout(&cx2, Some(lp64)).unwrap();
        assert!(
            res2.has_errors(),
            "R-4(5) intra-expression sibling isolation must reject address-carrying right sibling"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-9 round-2 HIR sema regressions R-1 (layout-free zero-sized composite bounds + signed_idx==0 demotion) and R-2 (unevaluated unselected _Generic arms)"
)]
fn review_batch9_round2_r1_r2_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let static_flags = DeclFlags {
        storage: Some(StorageClass::Static),
        ..DeclFlags::default()
    };
    let ce_flags = DeclFlags {
        constexpr: true,
        ..DeclFlags::default()
    };

    // Helper: check a module with `constexpr bool` under both layout-free `resolve` and `lp64`.
    let check_both_modes = |cx: &HirContext, ce_var: HirNodeId, expect_ok: bool, label: &str| {
        let r_free = resolve(cx).unwrap();
        let r_lp64 = resolve_with_layout(cx, Some(lp64)).unwrap();
        if expect_ok {
            assert!(
                !r_free.has_errors(),
                "R-1 ({label}) layout-free must succeed, got: {:?}",
                r_free.diagnostics()
            );
            assert!(
                !r_lp64.has_errors(),
                "R-1 ({label}) lp64 must succeed, got: {:?}",
                r_lp64.diagnostics()
            );
            let sym_free = r_free.resolution(ce_var).unwrap();
            let sym_lp64 = r_lp64.resolution(ce_var).unwrap();
            assert_eq!(
                r_free.constexpr_value(sym_free),
                Some(1),
                "R-1 ({label}) layout-free must fold to 1"
            );
            assert_eq!(
                r_lp64.constexpr_value(sym_lp64),
                Some(1),
                "R-1 ({label}) lp64 must fold to 1"
            );
        } else {
            assert!(
                r_free.has_errors(),
                "R-1 ({label}) layout-free must reject out-of-bounds static pointer expression"
            );
            assert!(
                r_lp64.has_errors(),
                "R-1 ({label}) lp64 must reject out-of-bounds static pointer expression"
            );
        }
    };

    // R-1(1): `static int arr[2][0]; constexpr bool bad = (&arr[0][0] + 1) != nullptr;`
    // vs valid `constexpr bool ok = (&arr[0][0]) != nullptr;`.
    for (add_one, expect_ok, label) in [
        (true, false, "int[2][0] &arr[0][0] + 1"),
        (false, true, "int[2][0] &arr[0][0]"),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let inner_arr_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(0),
            })
            .unwrap();
        let outer_arr_ty = cx
            .alloc_type(HirType::Array {
                element: inner_arr_ty,
                length: Some(2),
            })
            .unwrap();
        let arr_sym = cx.intern("arr").unwrap();
        let arr_var = cx
            .alloc(
                HirNode::Var {
                    name: arr_sym,
                    ty: outer_arr_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let arr_ref = cx.alloc(HirNode::Name(arr_sym), s).unwrap();
        let outer_idx = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let arr0 = cx
            .alloc(
                HirNode::Index {
                    base: arr_ref,
                    index: outer_idx,
                },
                s,
            )
            .unwrap();
        let inner_idx = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let arr00 = cx
            .alloc(
                HirNode::Index {
                    base: arr0,
                    index: inner_idx,
                },
                s,
            )
            .unwrap();
        let addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: arr00,
                },
                s,
            )
            .unwrap();
        let ptr_expr = if add_one {
            let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            cx.alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr,
                    rhs: one,
                },
                s,
            )
            .unwrap()
        } else {
            addr
        };
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: ptr_expr,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let b_sym = cx.intern("b").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![arr_var, b_var]), s).unwrap();
        cx.set_root(root);
        check_both_modes(&cx, b_var, expect_ok, label);
    }

    // R-1(2): Zero-sized wrapper records (`struct Wrap { struct Empty e; }`, `struct Z1 { int a[0]; }`,
    // `struct Z2 { int : 0; }`, `struct Empty arr[3]`) must reject `(&obj + 1) != nullptr`, while
    // non-empty bit-field record (`struct NonEmptyBit { int a : 1; }`) and `int good[2][3]` succeed.
    {
        // `struct Empty {}; struct Wrap { struct Empty e; }; static struct Wrap w; constexpr bool bad = (&w + 1) != nullptr;`
        let mut cx = HirContext::new();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let empty_tag = cx.intern("Empty").unwrap();
        let empty_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(empty_tag),
                    fields: Vec::new(),
                },
                s,
            )
            .unwrap();
        let empty_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(empty_tag),
            })
            .unwrap();
        let wrap_tag = cx.intern("Wrap").unwrap();
        let e_sym = cx.intern("e").unwrap();
        let wrap_rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(wrap_tag),
                    fields: vec![Field {
                        name: Some(e_sym),
                        ty: empty_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let wrap_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(wrap_tag),
            })
            .unwrap();
        let w_sym = cx.intern("w").unwrap();
        let w_var = cx
            .alloc(
                HirNode::Var {
                    name: w_sym,
                    ty: wrap_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let w_ref = cx.alloc(HirNode::Name(w_sym), s).unwrap();
        let addr_w = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: w_ref,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let plus1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr_w,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: plus1,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx.intern("bad").unwrap();
        let bad_var = cx
            .alloc(
                HirNode::Var {
                    name: bad_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(
                HirNode::Module(vec![empty_rec, wrap_rec, w_var, bad_var]),
                s,
            )
            .unwrap();
        cx.set_root(root);
        check_both_modes(
            &cx,
            bad_var,
            false,
            "struct Wrap { struct Empty e; } &w + 1",
        );
    }

    // R-1(3): `struct Z1 { int a[0]; }`, `struct Z2 { int : 0; }`, `struct NonEmptyBit { int a : 1; }`.
    for (bit_width, expect_ok, label) in [
        (None, false, "struct Z1 { int a[0]; } &z + 1"),
        (Some(0_u64), false, "struct Z2 { int : 0; } &z + 1"),
        (
            Some(1_u64),
            true,
            "struct NonEmptyBit { int a : 1; } &z + 1",
        ),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let tag = cx.intern("Z").unwrap();
        let field = if let Some(bw) = bit_width {
            let bw_node = cx.alloc(HirNode::IntLiteral(i128::from(bw)), s).unwrap();
            Field {
                name: (bw > 0).then(|| cx.intern("a").unwrap()),
                ty: i32_ty,
                bit_width: Some(bw_node),
            }
        } else {
            let a0_ty = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: Some(0),
                })
                .unwrap();
            Field {
                name: Some(cx.intern("a").unwrap()),
                ty: a0_ty,
                bit_width: None,
            }
        };
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields: vec![field],
                },
                s,
            )
            .unwrap();
        let z_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })
            .unwrap();
        let z_sym = cx.intern("z").unwrap();
        let z_var = cx
            .alloc(
                HirNode::Var {
                    name: z_sym,
                    ty: z_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let z_ref = cx.alloc(HirNode::Name(z_sym), s).unwrap();
        let addr_z = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: z_ref,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let plus1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr_z,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: plus1,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let b_sym = cx.intern("b").unwrap();
        let b_var = cx
            .alloc(
                HirNode::Var {
                    name: b_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, z_var, b_var]), s)
            .unwrap();
        cx.set_root(root);
        check_both_modes(&cx, b_var, expect_ok, label);
    }

    // R-1(4): `struct Wrap2 { int a[2][0]; }; static struct Wrap2 w2; constexpr bool bad = (&w2.a[0][0] + 1) != nullptr;`
    // and `struct NonEmptyWrap { int x; int a[2][0]; }; static struct NonEmptyWrap nw; constexpr bool bad = (&nw.a[0][0] + 1) != nullptr;`.
    for (include_x, label) in [
        (false, "struct Wrap2 { int a[2][0]; } &w2.a[0][0] + 1"),
        (
            true,
            "struct NonEmptyWrap { int x; int a[2][0]; } &nw.a[0][0] + 1",
        ),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let zero_arr_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(0),
            })
            .unwrap();
        let nested_arr_ty = cx
            .alloc_type(HirType::Array {
                element: zero_arr_ty,
                length: Some(2),
            })
            .unwrap();
        let tag = cx.intern("Wrap2").unwrap();
        let a_sym = cx.intern("a").unwrap();
        let mut fields = Vec::new();
        if include_x {
            fields.push(Field {
                name: Some(cx.intern("x").unwrap()),
                ty: i32_ty,
                bit_width: None,
            });
        }
        fields.push(Field {
            name: Some(a_sym),
            ty: nested_arr_ty,
            bit_width: None,
        });
        let rec = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag),
                    fields,
                },
                s,
            )
            .unwrap();
        let w2_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })
            .unwrap();
        let w2_sym = cx.intern("w2").unwrap();
        let w2_var = cx
            .alloc(
                HirNode::Var {
                    name: w2_sym,
                    ty: w2_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let w2_ref = cx.alloc(HirNode::Name(w2_sym), s).unwrap();
        let mem = cx
            .alloc(
                HirNode::Member {
                    base: w2_ref,
                    field: a_sym,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let outer_idx = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let m0 = cx
            .alloc(
                HirNode::Index {
                    base: mem,
                    index: outer_idx,
                },
                s,
            )
            .unwrap();
        let inner_idx = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let m00 = cx
            .alloc(
                HirNode::Index {
                    base: m0,
                    index: inner_idx,
                },
                s,
            )
            .unwrap();
        let addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: m00,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let plus1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: plus1,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let bad_sym = cx.intern("bad").unwrap();
        let bad_var = cx
            .alloc(
                HirNode::Var {
                    name: bad_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![rec, w2_var, bad_var]), s)
            .unwrap();
        cx.set_root(root);
        check_both_modes(&cx, bad_var, false, label);
    }

    // R-1(5): Positive control — `static int good[2][3]; constexpr bool ok = (&good[0][0] + 1) != nullptr;`.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
        let inner_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let outer_ty = cx
            .alloc_type(HirType::Array {
                element: inner_ty,
                length: Some(2),
            })
            .unwrap();
        let g_sym = cx.intern("good").unwrap();
        let g_var = cx
            .alloc(
                HirNode::Var {
                    name: g_sym,
                    ty: outer_ty,
                    flags: static_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let g_ref = cx.alloc(HirNode::Name(g_sym), s).unwrap();
        let i0a = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let g0 = cx
            .alloc(
                HirNode::Index {
                    base: g_ref,
                    index: i0a,
                },
                s,
            )
            .unwrap();
        let i0b = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let g00 = cx
            .alloc(
                HirNode::Index {
                    base: g0,
                    index: i0b,
                },
                s,
            )
            .unwrap();
        let addr = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: g00,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let plus1 = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: addr,
                    rhs: one,
                },
                s,
            )
            .unwrap();
        let np = cx.alloc(HirNode::Nullptr, s).unwrap();
        let cmp = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Ne,
                    lhs: plus1,
                    rhs: np,
                },
                s,
            )
            .unwrap();
        let ok_sym = cx.intern("ok").unwrap();
        let ok_var = cx
            .alloc(
                HirNode::Var {
                    name: ok_sym,
                    ty: bool_ty,
                    flags: ce_flags,
                    init: Some(HirInit::Expr(cmp)),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![g_var, ok_var]), s).unwrap();
        cx.set_root(root);
        check_both_modes(&cx, ok_var, true, "int[2][3] &good[0][0] + 1");
    }

    // R-2: Unselected `_Generic` association expressions must be resolved as unevaluated
    // (`unevaluated_depth += 1`), so `register` array decay in unselected arms compiles cleanly
    // while selected arms still diagnose `register`-array decay (unless outer context is unevaluated).
    for (select_reg_arm, wrap_in_sizeof, use_default_for_reg, label) in [
        (
            false,
            false,
            false,
            "unselected double arm with register a[0]",
        ),
        (
            false,
            false,
            true,
            "unselected default arm with register a[0]",
        ),
        (true, false, false, "selected int arm with register a[0]"),
        (true, false, true, "selected default arm with register a[0]"),
        (
            true,
            true,
            false,
            "sizeof(_Generic) selected arm with register a[0]",
        ),
    ] {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let arr_ty = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let a_sym = cx.intern("a").unwrap();
        let reg_flags = DeclFlags {
            storage: Some(StorageClass::Register),
            ..DeclFlags::default()
        };
        let a_var = cx
            .alloc(
                HirNode::Var {
                    name: a_sym,
                    ty: arr_ty,
                    flags: reg_flags,
                    init: None,
                },
                s,
            )
            .unwrap();
        let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
        let idx0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let reg_decay = cx
            .alloc(
                HirNode::Index {
                    base: a_ref,
                    index: idx0,
                },
                s,
            )
            .unwrap();
        let lit42 = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
        let ctrl = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let associations = if use_default_for_reg {
            if select_reg_arm {
                vec![
                    GenericAssociation {
                        ty: Some(f64_ty),
                        expr: lit42,
                    },
                    GenericAssociation {
                        ty: None,
                        expr: reg_decay,
                    },
                ]
            } else {
                vec![
                    GenericAssociation {
                        ty: Some(i32_ty),
                        expr: lit42,
                    },
                    GenericAssociation {
                        ty: None,
                        expr: reg_decay,
                    },
                ]
            }
        } else if select_reg_arm {
            vec![
                GenericAssociation {
                    ty: Some(i32_ty),
                    expr: reg_decay,
                },
                GenericAssociation {
                    ty: Some(f64_ty),
                    expr: lit42,
                },
            ]
        } else {
            vec![
                GenericAssociation {
                    ty: Some(i32_ty),
                    expr: lit42,
                },
                GenericAssociation {
                    ty: Some(f64_ty),
                    expr: reg_decay,
                },
            ]
        };
        let gen_expr = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: ctrl,
                    associations,
                    selected: None,
                },
                s,
            )
            .unwrap();
        let expr = if wrap_in_sizeof {
            cx.alloc(HirNode::SizeofExpr(gen_expr), s).unwrap()
        } else {
            gen_expr
        };
        let x_sym = cx.intern("x").unwrap();
        let x_var = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: i32_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(expr)),
                },
                s,
            )
            .unwrap();
        let body = cx.alloc(HirNode::Block(vec![a_var, x_var]), s).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let func = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![func]), s).unwrap();
        cx.set_root(root);

        let res = resolve(&cx).unwrap();
        let should_succeed = !select_reg_arm || wrap_in_sizeof;
        if should_succeed {
            assert!(
                !res.has_errors(),
                "R-2 ({label}) must compile cleanly, got: {:?}",
                res.diagnostics()
            );
        } else {
            assert!(
                res.diagnostics()
                    .iter()
                    .any(|d| d.message().contains("register") && d.message().contains("array")),
                "R-2 ({label}) must diagnose register array decay, got: {:?}",
                res.diagnostics()
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-9 round-3 HIR sema regressions R-1 (constant ternary & null/func addr-carrying) and R-2 (layout-free _Generic NeedsLayout array bounds)"
)]
fn review_batch9_round3_r1_r2_hir_sema_regressions() {
    use crate::sema::{ResolveLayout, resolve_with_layout};
    use stratum_arena::Symbol;

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };
    let static_flags = DeclFlags {
        storage: Some(StorageClass::Static),
        ..DeclFlags::default()
    };
    let ce_flags = DeclFlags {
        constexpr: true,
        ..DeclFlags::default()
    };

    // --- R-1: Constant-condition ternaries and null/function pointers in address-carrying checks ---
    {
        type R1Maker<'a> = dyn Fn(&mut HirContext, [HirTypeId; 5], [Symbol; 3]) -> (HirTypeId, DeclFlags, HirNodeId)
            + 'a;

        // Helper: build a module with `int g; void f(void); constexpr int *null_p = 0;` plus one
        // extra top-level static/constexpr variable `target` whose initializer is produced by `mk`.
        let check_r1 = |expect_ok: bool, label: &str, mk: &R1Maker<'_>| {
            let mut cx = HirContext::new();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let i64_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W64,
                })
                .unwrap();
            let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
            let bool_ty = cx.alloc_type(HirType::Bool).unwrap();
            let void_ty = cx.alloc_type(HirType::Void).unwrap();
            let int_ptr_ty = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();

            let g_sym = cx.intern("g").unwrap();
            let g_var = cx
                .alloc(
                    HirNode::Var {
                        name: g_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let f_sym = cx.intern("f").unwrap();
            let f_decl = cx
                .alloc(
                    HirNode::Function {
                        name: f_sym,
                        params: Vec::new(),
                        ret: void_ty,
                        variadic: false,
                        flags: DeclFlags::default(),
                        body: None,
                    },
                    s,
                )
                .unwrap();
            let null_p_sym = cx.intern("null_p").unwrap();
            let zero = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
            let null_p_var = cx
                .alloc(
                    HirNode::Var {
                        name: null_p_sym,
                        ty: int_ptr_ty,
                        flags: ce_flags,
                        init: Some(HirInit::Expr(zero)),
                    },
                    s,
                )
                .unwrap();

            let (target_ty, target_flags, init_expr) = mk(
                &mut cx,
                [i32_ty, i64_ty, f64_ty, bool_ty, int_ptr_ty],
                [g_sym, f_sym, null_p_sym],
            );
            let target_sym = cx.intern("target").unwrap();
            let target_var = cx
                .alloc(
                    HirNode::Var {
                        name: target_sym,
                        ty: target_ty,
                        flags: target_flags,
                        init: Some(HirInit::Expr(init_expr)),
                    },
                    s,
                )
                .unwrap();
            let root = cx
                .alloc(
                    HirNode::Module(vec![g_var, f_decl, null_p_var, target_var]),
                    s,
                )
                .unwrap();
            cx.set_root(root);

            let r_free = resolve(&cx).unwrap();
            let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
            if expect_ok {
                assert!(
                    !r_free.has_errors(),
                    "R-1 ({label}) layout-free must succeed, got: {:?}",
                    r_free.diagnostics()
                );
                assert!(
                    !r_lp64.has_errors(),
                    "R-1 ({label}) lp64 must succeed, got: {:?}",
                    r_lp64.diagnostics()
                );
            } else {
                assert!(
                    r_free.has_errors(),
                    "R-1 ({label}) layout-free must reject illegal initializer"
                );
                assert!(
                    r_lp64.has_errors(),
                    "R-1 ({label}) lp64 must reject illegal initializer"
                );
            }
        };

        // 1. Illegal: `static int *p = (int *)(1 ? 123L : (long)&g);` and `constexpr` variant.
        for (flags, tag) in [(static_flags, "static"), (ce_flags, "constexpr")] {
            check_r1(
                false,
                &format!("{tag} (int *)(1 ? 123L : (long)&g)"),
                &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [g, _f, _np]| {
                    let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
                    let val123 = cx.alloc(HirNode::IntLiteral(123), s).unwrap();
                    let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
                    let addr_g = cx
                        .alloc(
                            HirNode::Unary {
                                op: UnaryOp::AddressOf,
                                operand: g_ref,
                            },
                            s,
                        )
                        .unwrap();
                    let long_g = cx
                        .alloc(
                            HirNode::Cast {
                                ty: i64_ty,
                                operand: addr_g,
                            },
                            s,
                        )
                        .unwrap();
                    let tern = cx
                        .alloc(
                            HirNode::Ternary {
                                cond: c1,
                                then_expr: val123,
                                else_expr: long_g,
                            },
                            s,
                        )
                        .unwrap();
                    let cast = cx
                        .alloc(
                            HirNode::Cast {
                                ty: int_ptr,
                                operand: tern,
                            },
                            s,
                        )
                        .unwrap();
                    (int_ptr, flags, cast)
                },
            );
        }

        // 2. Illegal: `static int *p = (int *)((1 ? 100L : (long)&g) + 23L);`
        check_r1(
            false,
            "static (int *)((1 ? 100L : (long)&g) + 23L)",
            &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [g, _f, _np]| {
                let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
                let val100 = cx.alloc(HirNode::IntLiteral(100), s).unwrap();
                let val23 = cx.alloc(HirNode::IntLiteral(23), s).unwrap();
                let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
                let addr_g = cx
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::AddressOf,
                            operand: g_ref,
                        },
                        s,
                    )
                    .unwrap();
                let long_g = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: addr_g,
                        },
                        s,
                    )
                    .unwrap();
                let tern = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c1,
                            then_expr: val100,
                            else_expr: long_g,
                        },
                        s,
                    )
                    .unwrap();
                let sum = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Add,
                            lhs: tern,
                            rhs: val23,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: int_ptr,
                            operand: sum,
                        },
                        s,
                    )
                    .unwrap();
                (int_ptr, static_flags, cast)
            },
        );

        // 3. Illegal: `static int *p = (int *)((long)(0 ? &g : (int *)0) + 123L);`
        check_r1(
            false,
            "static (int *)((long)(0 ? &g : (int *)0) + 123L)",
            &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [g, _f, _np]| {
                let c0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
                let z = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
                let val123 = cx.alloc(HirNode::IntLiteral(123), s).unwrap();
                let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
                let addr_g = cx
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::AddressOf,
                            operand: g_ref,
                        },
                        s,
                    )
                    .unwrap();
                let null_cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: int_ptr,
                            operand: z,
                        },
                        s,
                    )
                    .unwrap();
                let tern = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c0,
                            then_expr: addr_g,
                            else_expr: null_cast,
                        },
                        s,
                    )
                    .unwrap();
                let as_long = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: tern,
                        },
                        s,
                    )
                    .unwrap();
                let sum = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Add,
                            lhs: as_long,
                            rhs: val123,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: int_ptr,
                            operand: sum,
                        },
                        s,
                    )
                    .unwrap();
                (int_ptr, static_flags, cast)
            },
        );

        // 4. Illegal: `(int *)((long)null_p + 123L)`, `(int *)((long)(int *){0} + 123L)`,
        //    `(int *)((long)f + 123L)`, `(int *)((long)f - 123L)`, `(int *)f + 1`.
        for (flags, tag) in [(static_flags, "static"), (ce_flags, "constexpr")] {
            check_r1(
                false,
                &format!("{tag} (int *)((long)null_p + 123L)"),
                &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [_g, _f, np]| {
                    let np_ref = cx.alloc(HirNode::Name(np), s).unwrap();
                    let as_long = cx
                        .alloc(
                            HirNode::Cast {
                                ty: i64_ty,
                                operand: np_ref,
                            },
                            s,
                        )
                        .unwrap();
                    let val123 = cx.alloc(HirNode::IntLiteral(123), s).unwrap();
                    let sum = cx
                        .alloc(
                            HirNode::Binary {
                                op: BinaryOp::Add,
                                lhs: as_long,
                                rhs: val123,
                            },
                            s,
                        )
                        .unwrap();
                    let cast = cx
                        .alloc(
                            HirNode::Cast {
                                ty: int_ptr,
                                operand: sum,
                            },
                            s,
                        )
                        .unwrap();
                    (int_ptr, flags, cast)
                },
            );

            check_r1(
                false,
                &format!("{tag} (int *)((long)f + 123L)"),
                &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [_g, f, _np]| {
                    let f_ref = cx.alloc(HirNode::Name(f), s).unwrap();
                    let as_long = cx
                        .alloc(
                            HirNode::Cast {
                                ty: i64_ty,
                                operand: f_ref,
                            },
                            s,
                        )
                        .unwrap();
                    let val123 = cx.alloc(HirNode::IntLiteral(123), s).unwrap();
                    let sum = cx
                        .alloc(
                            HirNode::Binary {
                                op: BinaryOp::Add,
                                lhs: as_long,
                                rhs: val123,
                            },
                            s,
                        )
                        .unwrap();
                    let cast = cx
                        .alloc(
                            HirNode::Cast {
                                ty: int_ptr,
                                operand: sum,
                            },
                            s,
                        )
                        .unwrap();
                    (int_ptr, flags, cast)
                },
            );
        }

        check_r1(
            false,
            "static (int *)((long)(int *){0} + 123L)",
            &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [_g, _f, _np]| {
                let z = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
                let cl = cx
                    .alloc(
                        HirNode::CompoundLiteral {
                            ty: int_ptr,
                            init: HirInit::List(vec![InitEntry {
                                designators: Vec::new(),
                                value: HirInit::Expr(z),
                            }]),
                        },
                        s,
                    )
                    .unwrap();
                let as_long = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: cl,
                        },
                        s,
                    )
                    .unwrap();
                let val123 = cx.alloc(HirNode::IntLiteral(123), s).unwrap();
                let sum = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Add,
                            lhs: as_long,
                            rhs: val123,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: int_ptr,
                            operand: sum,
                        },
                        s,
                    )
                    .unwrap();
                (int_ptr, static_flags, cast)
            },
        );

        check_r1(
            false,
            "static (int *)f + 1",
            &|cx, [_i32, _i64, _f64, _b, int_ptr], [_g, f, _np]| {
                let f_ref = cx.alloc(HirNode::Name(f), s).unwrap();
                let fp = cx
                    .alloc(
                        HirNode::Cast {
                            ty: int_ptr,
                            operand: f_ref,
                        },
                        s,
                    )
                    .unwrap();
                let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
                let add = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Add,
                            lhs: fp,
                            rhs: one,
                        },
                        s,
                    )
                    .unwrap();
                (int_ptr, static_flags, add)
            },
        );

        // 5. Valid C cases that must NOT be falsely rejected:
        //    `static long x = (1 ? 42L : (long)&g);`
        //    `static double d = (double)(1 ? 42L : (long)&g);`
        //    `static _Bool b = (1 ? 42L : (long)&g);`
        //    `static int *q = &g + (1 ? 0L : (long)&g);`
        //    `static long x = (long)null_p;`
        check_r1(true, "static long x = (1 ? 42L : (long)&g)", &|cx,
                                                                 [
            _i32,
            i64_ty,
            _f64,
            _b,
            _int_ptr,
        ],
                                                                 [
            g,
            _f,
            _np,
        ]| {
            let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let l42 = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
            let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
            let addr_g = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: g_ref,
                    },
                    s,
                )
                .unwrap();
            let long_g = cx
                .alloc(
                    HirNode::Cast {
                        ty: i64_ty,
                        operand: addr_g,
                    },
                    s,
                )
                .unwrap();
            let tern = cx
                .alloc(
                    HirNode::Ternary {
                        cond: c1,
                        then_expr: l42,
                        else_expr: long_g,
                    },
                    s,
                )
                .unwrap();
            (i64_ty, static_flags, tern)
        });

        check_r1(
            true,
            "static double d = (double)(1 ? 42L : (long)&g)",
            &|cx, [_i32, i64_ty, f64_ty, _b, _int_ptr], [g, _f, _np]| {
                let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
                let l42 = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
                let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
                let addr_g = cx
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::AddressOf,
                            operand: g_ref,
                        },
                        s,
                    )
                    .unwrap();
                let long_g = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: addr_g,
                        },
                        s,
                    )
                    .unwrap();
                let tern = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c1,
                            then_expr: l42,
                            else_expr: long_g,
                        },
                        s,
                    )
                    .unwrap();
                let cast = cx
                    .alloc(
                        HirNode::Cast {
                            ty: f64_ty,
                            operand: tern,
                        },
                        s,
                    )
                    .unwrap();
                (f64_ty, static_flags, cast)
            },
        );

        check_r1(true, "static _Bool b = (1 ? 42L : (long)&g)", &|cx,
                                                                  [
            _i32,
            i64_ty,
            _f64,
            bool_ty,
            _int_ptr,
        ],
                                                                  [
            g,
            _f,
            _np,
        ]| {
            let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let l42 = cx.alloc(HirNode::IntLiteral(42), s).unwrap();
            let g_ref = cx.alloc(HirNode::Name(g), s).unwrap();
            let addr_g = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: g_ref,
                    },
                    s,
                )
                .unwrap();
            let long_g = cx
                .alloc(
                    HirNode::Cast {
                        ty: i64_ty,
                        operand: addr_g,
                    },
                    s,
                )
                .unwrap();
            let tern = cx
                .alloc(
                    HirNode::Ternary {
                        cond: c1,
                        then_expr: l42,
                        else_expr: long_g,
                    },
                    s,
                )
                .unwrap();
            (bool_ty, static_flags, tern)
        });

        check_r1(
            true,
            "static int *q = &g + (1 ? 0L : (long)&g)",
            &|cx, [_i32, i64_ty, _f64, _b, int_ptr], [g, _f, _np]| {
                let c1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
                let l0 = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
                let g_ref1 = cx.alloc(HirNode::Name(g), s).unwrap();
                let addr_g1 = cx
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::AddressOf,
                            operand: g_ref1,
                        },
                        s,
                    )
                    .unwrap();
                let g_ref2 = cx.alloc(HirNode::Name(g), s).unwrap();
                let addr_g2 = cx
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::AddressOf,
                            operand: g_ref2,
                        },
                        s,
                    )
                    .unwrap();
                let long_g = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: addr_g2,
                        },
                        s,
                    )
                    .unwrap();
                let tern = cx
                    .alloc(
                        HirNode::Ternary {
                            cond: c1,
                            then_expr: l0,
                            else_expr: long_g,
                        },
                        s,
                    )
                    .unwrap();
                let sum = cx
                    .alloc(
                        HirNode::Binary {
                            op: BinaryOp::Add,
                            lhs: addr_g1,
                            rhs: tern,
                        },
                        s,
                    )
                    .unwrap();
                (int_ptr, static_flags, sum)
            },
        );

        check_r1(
            true,
            "static long x = (long)null_p",
            &|cx, [_i32, i64_ty, _f64, _b, _int_ptr], [_g, _f, np]| {
                let np_ref = cx.alloc(HirNode::Name(np), s).unwrap();
                let as_long = cx
                    .alloc(
                        HirNode::Cast {
                            ty: i64_ty,
                            operand: np_ref,
                        },
                        s,
                    )
                    .unwrap();
                (i64_ty, static_flags, as_long)
            },
        );
    }

    // --- R-2: Layout-free `_Generic` with `ArrayBound::NeedsLayout` ---
    {
        // Helper to create `elem[sizeof(sz_ty)]`.
        let mk_sizeof_arr = |cx: &mut HirContext, elem: HirTypeId, sz_ty: HirTypeId| -> HirTypeId {
            let sz_expr = cx.alloc(HirNode::SizeofType(sz_ty), s).unwrap();
            let arr_ty = cx
                .alloc_type(HirType::Array {
                    element: elem,
                    length: None,
                })
                .unwrap();
            cx.set_array_length_expr(arr_ty, sz_expr);
            arr_ty
        };

        // 1. `int a[4]; _Generic(&a, int (*)[sizeof(double)]: 1, default: 2)`:
        //    layout-free must diagnose target layout required (NOT select branch 0!);
        //    LP64 must resolve cleanly and select `default` (index 1).
        {
            let mut cx = HirContext::new();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
            let arr4 = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: Some(4),
                })
                .unwrap();
            let arr_sz_dbl = mk_sizeof_arr(&mut cx, i32_ty, f64_ty);
            let ptr_arr_sz_dbl = cx.alloc_type(HirType::Pointer(arr_sz_dbl)).unwrap();
            let a_sym = cx.intern("a").unwrap();
            let a_var = cx
                .alloc(
                    HirNode::Var {
                        name: a_sym,
                        ty: arr4,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
            let ctrl = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: a_ref,
                    },
                    s,
                )
                .unwrap();
            let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
            let gen_node = cx
                .alloc(
                    HirNode::GenericSelection {
                        controlling: ctrl,
                        associations: vec![
                            GenericAssociation {
                                ty: Some(ptr_arr_sz_dbl),
                                expr: e1,
                            },
                            GenericAssociation { ty: None, expr: e2 },
                        ],
                        selected: None,
                    },
                    s,
                )
                .unwrap();
            let x_sym = cx.intern("x").unwrap();
            let x_var = cx
                .alloc(
                    HirNode::Var {
                        name: x_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: Some(HirInit::Expr(gen_node)),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![a_var, x_var]), s).unwrap();
            cx.set_root(root);

            let r_free = resolve(&cx).unwrap();
            assert!(
                r_free.has_errors()
                    && r_free
                        .diagnostics()
                        .iter()
                        .any(|d| d.message().contains("target layout")),
                "R-2(1) layout-free must require target layout, got: {:?}",
                r_free.diagnostics()
            );
            assert_eq!(
                r_free.generic_selection(gen_node),
                None,
                "R-2(1) layout-free must not record a bogus selection"
            );

            let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
            assert!(
                !r_lp64.has_errors(),
                "R-2(1) LP64 must succeed cleanly, got: {:?}",
                r_lp64.diagnostics()
            );
            assert_eq!(
                r_lp64.generic_selection(gen_node),
                Some(1),
                "R-2(1) LP64 must select `default` (index 1)"
            );
        }

        // 2. `int a[4]; _Generic(&a, int (*)[sizeof(char)]: 1, int (*)[sizeof(double)]: 2, default: 3)`
        //    and `_Generic(1, int[sizeof(char)]: 1, int[sizeof(double)]: 2, default: 3)`:
        //    layout-free must diagnose target layout required (NOT false duplicate / multiple match);
        //    LP64 must resolve cleanly and select `default` (index 2).
        for (ptr_mode, label) in [(true, "ptr-to-array"), (false, "array-nonmatch")] {
            let mut cx = HirContext::new();
            let i8_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W8,
                })
                .unwrap();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
            let arr4 = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: Some(4),
                })
                .unwrap();
            let arr_ch = mk_sizeof_arr(&mut cx, i32_ty, i8_ty);
            let arr_dbl = mk_sizeof_arr(&mut cx, i32_ty, f64_ty);
            let assoc0_ty = if ptr_mode {
                cx.alloc_type(HirType::Pointer(arr_ch)).unwrap()
            } else {
                arr_ch
            };
            let assoc1_ty = if ptr_mode {
                cx.alloc_type(HirType::Pointer(arr_dbl)).unwrap()
            } else {
                arr_dbl
            };
            let a_sym = cx.intern("a").unwrap();
            let a_var = cx
                .alloc(
                    HirNode::Var {
                        name: a_sym,
                        ty: arr4,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let ctrl = if ptr_mode {
                let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
                cx.alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: a_ref,
                    },
                    s,
                )
                .unwrap()
            } else {
                cx.alloc(HirNode::IntLiteral(1), s).unwrap()
            };
            let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
            let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
            let gen_node = cx
                .alloc(
                    HirNode::GenericSelection {
                        controlling: ctrl,
                        associations: vec![
                            GenericAssociation {
                                ty: Some(assoc0_ty),
                                expr: e1,
                            },
                            GenericAssociation {
                                ty: Some(assoc1_ty),
                                expr: e2,
                            },
                            GenericAssociation { ty: None, expr: e3 },
                        ],
                        selected: None,
                    },
                    s,
                )
                .unwrap();
            let x_sym = cx.intern("x").unwrap();
            let x_var = cx
                .alloc(
                    HirNode::Var {
                        name: x_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: Some(HirInit::Expr(gen_node)),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![a_var, x_var]), s).unwrap();
            cx.set_root(root);

            let r_free = resolve(&cx).unwrap();
            assert!(
                r_free
                    .diagnostics()
                    .iter()
                    .any(|d| d.message().contains("target layout")),
                "R-2(2 {label}) layout-free must require target layout, got: {:?}",
                r_free.diagnostics()
            );
            assert!(
                !r_free
                    .diagnostics()
                    .iter()
                    .any(|d| d.message().contains("duplicate") || d.message().contains("multiple")),
                "R-2(2 {label}) layout-free must not emit false duplicate/multiple errors, got: {:?}",
                r_free.diagnostics()
            );

            let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
            assert!(
                !r_lp64.has_errors(),
                "R-2(2 {label}) LP64 must succeed cleanly, got: {:?}",
                r_lp64.diagnostics()
            );
            assert_eq!(
                r_lp64.generic_selection(gen_node),
                Some(2),
                "R-2(2 {label}) LP64 must select `default` (index 2)"
            );
        }

        // 3. Unambiguous non-dependent `_Generic`:
        //    `int a[4]; _Generic(&a, double (*)[sizeof(double)]: 1, int (*)[4]: 2, default: 3)`
        //    must select index 1 in BOTH layout-free and LP64 modes with zero diagnostics.
        {
            let mut cx = HirContext::new();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
            let arr4 = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: Some(4),
                })
                .unwrap();
            let ptr_arr4 = cx.alloc_type(HirType::Pointer(arr4)).unwrap();
            let dbl_arr_sz = mk_sizeof_arr(&mut cx, f64_ty, f64_ty);
            let ptr_dbl_arr_sz = cx.alloc_type(HirType::Pointer(dbl_arr_sz)).unwrap();
            let a_sym = cx.intern("a").unwrap();
            let a_var = cx
                .alloc(
                    HirNode::Var {
                        name: a_sym,
                        ty: arr4,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
            let ctrl = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: a_ref,
                    },
                    s,
                )
                .unwrap();
            let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
            let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
            let gen_node = cx
                .alloc(
                    HirNode::GenericSelection {
                        controlling: ctrl,
                        associations: vec![
                            GenericAssociation {
                                ty: Some(ptr_dbl_arr_sz),
                                expr: e1,
                            },
                            GenericAssociation {
                                ty: Some(ptr_arr4),
                                expr: e2,
                            },
                            GenericAssociation { ty: None, expr: e3 },
                        ],
                        selected: None,
                    },
                    s,
                )
                .unwrap();
            let x_sym = cx.intern("x").unwrap();
            let x_var = cx
                .alloc(
                    HirNode::Var {
                        name: x_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: Some(HirInit::Expr(gen_node)),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![a_var, x_var]), s).unwrap();
            cx.set_root(root);

            let r_free = resolve(&cx).unwrap();
            assert!(
                !r_free.has_errors(),
                "R-2(3) layout-free unambiguous `_Generic` must succeed, got: {:?}",
                r_free.diagnostics()
            );
            assert_eq!(r_free.generic_selection(gen_node), Some(1));

            let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
            assert!(
                !r_lp64.has_errors(),
                "R-2(3) LP64 unambiguous `_Generic` must succeed, got: {:?}",
                r_lp64.diagnostics()
            );
            assert_eq!(r_lp64.generic_selection(gen_node), Some(1));
        }

        // 4. Genuine layout-independent duplicate:
        //    `int a[4]; _Generic(&a, int (*)[sizeof(double)]: 1, int (*)[]: 2, default: 3)`
        //    must diagnose duplicate compatible type in BOTH layout-free and LP64 modes.
        {
            let mut cx = HirContext::new();
            let i32_ty = cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
            let arr4 = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: Some(4),
                })
                .unwrap();
            let arr_unsized = cx
                .alloc_type(HirType::Array {
                    element: i32_ty,
                    length: None,
                })
                .unwrap();
            let arr_sz_dbl = mk_sizeof_arr(&mut cx, i32_ty, f64_ty);
            let ptr_arr_sz_dbl = cx.alloc_type(HirType::Pointer(arr_sz_dbl)).unwrap();
            let ptr_arr_unsized = cx.alloc_type(HirType::Pointer(arr_unsized)).unwrap();
            let a_sym = cx.intern("a").unwrap();
            let a_var = cx
                .alloc(
                    HirNode::Var {
                        name: a_sym,
                        ty: arr4,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    s,
                )
                .unwrap();
            let a_ref = cx.alloc(HirNode::Name(a_sym), s).unwrap();
            let ctrl = cx
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: a_ref,
                    },
                    s,
                )
                .unwrap();
            let e1 = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
            let e2 = cx.alloc(HirNode::IntLiteral(2), s).unwrap();
            let e3 = cx.alloc(HirNode::IntLiteral(3), s).unwrap();
            let gen_node = cx
                .alloc(
                    HirNode::GenericSelection {
                        controlling: ctrl,
                        associations: vec![
                            GenericAssociation {
                                ty: Some(ptr_arr_sz_dbl),
                                expr: e1,
                            },
                            GenericAssociation {
                                ty: Some(ptr_arr_unsized),
                                expr: e2,
                            },
                            GenericAssociation { ty: None, expr: e3 },
                        ],
                        selected: None,
                    },
                    s,
                )
                .unwrap();
            let x_sym = cx.intern("x").unwrap();
            let x_var = cx
                .alloc(
                    HirNode::Var {
                        name: x_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: Some(HirInit::Expr(gen_node)),
                    },
                    s,
                )
                .unwrap();
            let root = cx.alloc(HirNode::Module(vec![a_var, x_var]), s).unwrap();
            cx.set_root(root);

            let r_free = resolve(&cx).unwrap();
            assert!(
                r_free
                    .diagnostics()
                    .iter()
                    .any(|d| d.message().contains("duplicate compatible type")),
                "R-2(4) layout-free must still diagnose `int (*)[sizeof(double)]` vs `int (*)[]` as duplicate, got: {:?}",
                r_free.diagnostics()
            );
            let r_lp64 = resolve_with_layout(&cx, Some(lp64)).unwrap();
            assert!(
                r_lp64
                    .diagnostics()
                    .iter()
                    .any(|d| d.message().contains("duplicate compatible type")),
                "R-2(4) LP64 must diagnose duplicate, got: {:?}",
                r_lp64.diagnostics()
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 9 Round 4 R-3, R-4, R-5, R-6, and R-13 HIR regressions"
)]
fn review_batch9_round4_nonblocking_hir_fixes() {
    use crate::sema::{ResolveLayout, resolve_with_layout};

    let s = make_span();
    let lp64 = ResolveLayout {
        pointer_bytes: 8,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
        int_width: IntWidth::W32,
    };

    // R-3: `resolve_function` must not clobber top-level return alias resolution with parameter typedefs.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let f64_ty = cx.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let ret_sym = cx.intern("RetT").unwrap();
        let param_sym = cx.intern("ParamT").unwrap();
        let td_ret = cx
            .alloc(
                HirNode::TypeAlias {
                    name: ret_sym,
                    ty: i32_ty,
                },
                s,
            )
            .unwrap();
        let td_param = cx
            .alloc(
                HirNode::TypeAlias {
                    name: param_sym,
                    ty: f64_ty,
                },
                s,
            )
            .unwrap();
        let ret_named = cx.alloc_type(HirType::Named(ret_sym)).unwrap();
        let param_named = cx.alloc_type(HirType::Named(param_sym)).unwrap();
        let f_sym = cx.intern("f").unwrap();
        let h_sym = cx.intern("h").unwrap();
        let x_sym = cx.intern("x").unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let fn_f = cx
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(x_sym),
                        ty: param_named,
                    }],
                    ret: ret_named,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let fn_h = cx
            .alloc(
                HirNode::Function {
                    name: h_sym,
                    params: vec![Param {
                        name: Some(x_sym),
                        ty: param_named,
                    }],
                    ret: void_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                s,
            )
            .unwrap();
        let root = cx
            .alloc(HirNode::Module(vec![td_ret, td_param, fn_f, fn_h]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "unexpected errors: {:?}",
            res.diagnostics()
        );
        let ret_sym_id = res.resolution(td_ret).unwrap();
        let param_sym_id = res.resolution(td_param).unwrap();
        assert_eq!(res.node_type_alias_resolution(fn_f), Some(ret_sym_id));
        assert_eq!(res.node_type_alias_resolution(fn_h), None);
        assert_eq!(
            res.node_type_alias_resolution_for(fn_f, param_named),
            Some(param_sym_id)
        );
        assert_eq!(
            res.node_type_alias_resolution_for(fn_h, param_named),
            Some(param_sym_id)
        );
    }

    // R-4: `resolve_var` refining file-scope symbol bumps `env_epoch` before resolving its
    // initializer so shared `HirNode::Name` DAG expressions see the refined complete type.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let x_sym = cx.intern("x").unwrap();
        let arr_unsized = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let decl1 = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: arr_unsized,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        ..DeclFlags::default()
                    },
                    init: None,
                },
                s,
            )
            .unwrap();
        let shared_x = cx.alloc(HirNode::Name(x_sym), s).unwrap();
        let addr_x = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: shared_x,
                },
                s,
            )
            .unwrap();
        let sz_addr = cx.alloc(HirNode::SizeofExpr(addr_x), s).unwrap();
        let arr_sized = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        cx.set_array_length_expr(arr_sized, sz_addr);
        let sz_x = cx.alloc(HirNode::SizeofExpr(shared_x), s).unwrap();
        let eight = cx.alloc(HirNode::IntLiteral(8), s).unwrap();
        let idx_expr = cx
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Div,
                    lhs: sz_x,
                    rhs: eight,
                },
                s,
            )
            .unwrap();
        let one = cx.alloc(HirNode::IntLiteral(1), s).unwrap();
        let decl2 = cx
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: arr_sized,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(idx_expr)],
                        value: HirInit::Expr(one),
                    }])),
                },
                s,
            )
            .unwrap();
        let root = cx.alloc(HirNode::Module(vec![decl1, decl2]), s).unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-4 refined file-scope variable must see updated env_epoch in shared DAG init: {:?}",
            res.diagnostics()
        );
        assert_eq!(res.const_value(idx_expr), Some(4));
        assert!(matches!(
            res.ty(res.node_type(shared_x).unwrap()),
            ResolvedType::Array {
                length: Some(8),
                ..
            }
        ));
    }

    // R-5: `restrict` requires a pointer to an object (non-function) type.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let void_ty = cx.alloc_type(HirType::Void).unwrap();
        let ptr_void = cx.alloc_type(HirType::Pointer(void_ty)).unwrap();
        let ptr_i32 = cx.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let fn_ty = cx
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let ptr_fn = cx.alloc_type(HirType::Pointer(fn_ty)).unwrap();
        let restrict_q = Qualifiers {
            is_restrict: true,
            ..Qualifiers::default()
        };
        let ok_void_p = cx
            .alloc_type(HirType::Qualified {
                inner: ptr_void,
                qualifiers: restrict_q,
            })
            .unwrap();
        let ok_int_p = cx
            .alloc_type(HirType::Qualified {
                inner: ptr_i32,
                qualifiers: restrict_q,
            })
            .unwrap();
        let arr_ptr = cx
            .alloc_type(HirType::Array {
                element: ptr_i32,
                length: Some(2),
            })
            .unwrap();
        let ok_arr_ptr = cx
            .alloc_type(HirType::Qualified {
                inner: arr_ptr,
                qualifiers: restrict_q,
            })
            .unwrap();
        let v1 = alloc_var(&mut cx, "vp", ok_void_p, None, s);
        let v2 = alloc_var(&mut cx, "ip", ok_int_p, None, s);
        let v3 = alloc_var(&mut cx, "ap", ok_arr_ptr, None, s);
        let root = cx.alloc(HirNode::Module(vec![v1, v2, v3]), s).unwrap();
        cx.set_root(root);
        let res = resolve(&cx).unwrap();
        assert!(
            !res.has_errors(),
            "valid restrict pointers failed: {:?}",
            res.diagnostics()
        );

        for bad_inner in [i32_ty, ptr_fn] {
            let mut bad_cx = HirContext::new();
            let b_i32 = bad_cx
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let b_fn = bad_cx
                .alloc_type(HirType::Function {
                    params: Vec::new(),
                    ret: b_i32,
                    variadic: false,
                })
                .unwrap();
            let b_fn_ptr = bad_cx.alloc_type(HirType::Pointer(b_fn)).unwrap();
            let target = if bad_inner == i32_ty { b_i32 } else { b_fn_ptr };
            let bad_q = bad_cx
                .alloc_type(HirType::Qualified {
                    inner: target,
                    qualifiers: restrict_q,
                })
                .unwrap();
            let v = alloc_var(&mut bad_cx, "bad", bad_q, None, s);
            let r = bad_cx.alloc(HirNode::Module(vec![v]), s).unwrap();
            bad_cx.set_root(r);
            let bres = resolve(&bad_cx).unwrap();
            assert!(
                bres.diagnostics()
                    .iter()
                    .any(|d| d.message().contains("restrict")),
                "R-5 invalid restrict target must be diagnosed, got: {:?}",
                bres.diagnostics()
            );
        }
    }

    // R-6: Union containing struct with flexible array member is valid (C11 §6.7.2.1p3),
    // while embedding that union in a struct or array remains rejected.
    {
        let mut cx = HirContext::new();
        let i32_ty = cx
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let fam_arr = cx
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let fam_sym = cx.intern("Fam").unwrap();
        let u_sym = cx.intern("U").unwrap();
        let n_sym = cx.intern("n").unwrap();
        let d_sym = cx.intern("data").unwrap();
        let f_sym = cx.intern("f").unwrap();
        let k_sym = cx.intern("k").unwrap();
        let rec_fam = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(fam_sym),
                    fields: vec![
                        Field {
                            name: Some(n_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(d_sym),
                            ty: fam_arr,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let fam_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(fam_sym),
            })
            .unwrap();
        let rec_u = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u_sym),
                    fields: vec![
                        Field {
                            name: Some(f_sym),
                            ty: fam_ty,
                            bit_width: None,
                        },
                        Field {
                            name: Some(k_sym),
                            ty: i32_ty,
                            bit_width: None,
                        },
                    ],
                },
                s,
            )
            .unwrap();
        let u_ty = cx
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(u_sym),
            })
            .unwrap();
        let v_u = alloc_var(&mut cx, "gv", u_ty, None, s);
        let root = cx
            .alloc(HirNode::Module(vec![rec_fam, rec_u, v_u]), s)
            .unwrap();
        cx.set_root(root);
        let res = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            !res.has_errors(),
            "R-6 union containing FAM struct must be accepted: {:?}",
            res.diagnostics()
        );

        // Embedding `union U` in a `struct` or array must still be rejected.
        let bad_s_sym = cx.intern("BadS").unwrap();
        let rec_bad_s = cx
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(bad_s_sym),
                    fields: vec![Field {
                        name: Some(f_sym),
                        ty: u_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let bad_arr = cx
            .alloc_type(HirType::Array {
                element: u_ty,
                length: Some(2),
            })
            .unwrap();
        let v_bad_arr = alloc_var(&mut cx, "ba", bad_arr, None, s);
        let root2 = cx
            .alloc(
                HirNode::Module(vec![rec_fam, rec_u, rec_bad_s, v_bad_arr]),
                s,
            )
            .unwrap();
        cx.set_root(root2);
        let res2 = resolve_with_layout(&cx, Some(lp64)).unwrap();
        assert!(
            res2.diagnostics()
                .iter()
                .filter(|d| d.message().contains("flexible array member"))
                .count()
                >= 2,
            "R-6 embedding FAM-containing union in struct or array must fail: {:?}",
            res2.diagnostics()
        );
    }

    // R-13: `f64_to_f128_bits` and `f128_bits_to_f64` quiet signaling NaNs unconditionally.
    {
        let f64_snan = f64::from_bits(0x7ff0_0000_0000_0001);
        let widened = crate::float_lit::f64_to_f128_bits(f64_snan);
        assert_ne!(
            widened & (1_u128 << 111),
            0,
            "R-13 f64 sNaN must quiet bit 111 in f128: {widened:#034x}"
        );
        let f128_snan = (0x7fff_u128 << 112) | (1_u128 << 110);
        let narrowed = crate::float_lit::f128_bits_to_f64(f128_snan).to_bits();
        assert_ne!(
            narrowed & (1_u64 << 51),
            0,
            "R-13 f128 sNaN must quiet bit 51 in f64: {narrowed:#018x}"
        );
    }
}

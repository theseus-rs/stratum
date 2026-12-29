//! Comprehensive coverage tests for `stratum_hir::sema_analyzer`.

#![expect(
    clippy::similar_names,
    reason = "integration coverage fixtures systematically enumerate parallel C type/expression variants"
)]

use core::cell::RefCell;
use stratum_diagnostics::{SourceMap, Span};
use stratum_hir::{
    BinaryOp, CharEncoding, DeclFlags, Designator, EnumVariant, Field, FloatRank,
    GenericAssociation, HirContext, HirInit, HirNode, HirNodeId, HirType, HirTypeId, InitEntry,
    IntRank, IntWidth, Param, PostfixOp, Qualifiers, RecordKind, ResolveLayout, ResolvedHir,
    StorageClass, StringEncoding, TagKind, UnaryOp, resolve, resolve_with_layout,
};

struct H {
    cx: RefCell<HirContext>,
    span: Span,
}

#[expect(
    dead_code,
    clippy::unwrap_used,
    reason = "test builder helpers panic on arena/resolve errors and are shared across test groups"
)]
impl H {
    fn next_node_id_offset(&self, offset: usize) -> HirNodeId {
        let raw = u32::try_from(self.cx.borrow().node_count() + offset).unwrap();
        HirNodeId::from_raw(raw)
    }

    fn next_node_id(&self) -> HirNodeId {
        self.next_node_id_offset(0)
    }

    fn new() -> Self {
        let mut map = SourceMap::new();
        let file = map
            .add_root("cov.c", "int main(void) { return 0; }")
            .unwrap();
        Self {
            cx: RefCell::new(HirContext::new()),
            span: Span::new(file, 0, 1),
        }
    }

    fn cx(&self) -> core::cell::RefMut<'_, HirContext> {
        self.cx.borrow_mut()
    }

    fn sym(&self, s: &str) -> stratum_arena::Symbol {
        self.cx.borrow_mut().intern(s).unwrap()
    }

    fn ty(&self, t: HirType) -> HirTypeId {
        self.cx.borrow_mut().alloc_type(t).unwrap()
    }

    fn n(&self, node: HirNode) -> HirNodeId {
        self.cx.borrow_mut().alloc(node, self.span).unwrap()
    }

    fn void(&self) -> HirTypeId {
        self.ty(HirType::Void)
    }

    fn bool_t(&self) -> HirTypeId {
        self.ty(HirType::Bool)
    }

    fn i8(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: true,
            width: IntWidth::W8,
        })
    }

    fn u8(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: false,
            width: IntWidth::W8,
        })
    }

    fn i16(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: true,
            width: IntWidth::W16,
        })
    }

    fn u16(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: false,
            width: IntWidth::W16,
        })
    }

    fn i32(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
    }

    fn u32(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })
    }

    fn i64(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: true,
            width: IntWidth::W64,
        })
    }

    fn u64(&self) -> HirTypeId {
        self.ty(HirType::Int {
            signed: false,
            width: IntWidth::W64,
        })
    }

    fn int_ranked(&self, signed: bool, width: IntWidth, rank: IntRank) -> HirTypeId {
        let id = self.ty(HirType::Int { signed, width });
        self.cx.borrow_mut().set_int_type_rank(id, rank);
        id
    }

    fn f32(&self) -> HirTypeId {
        self.ty(HirType::Float { bits: 32 })
    }

    fn f64(&self) -> HirTypeId {
        self.ty(HirType::Float { bits: 64 })
    }

    fn f128(&self) -> HirTypeId {
        self.ty(HirType::Float { bits: 128 })
    }

    fn float_ranked(&self, bits: u32, rank: FloatRank) -> HirTypeId {
        let id = self.ty(HirType::Float { bits });
        self.cx.borrow_mut().set_float_type_rank(id, rank);
        id
    }

    fn ptr(&self, inner: HirTypeId) -> HirTypeId {
        self.ty(HirType::Pointer(inner))
    }

    fn arr(&self, element: HirTypeId, length: Option<u64>) -> HirTypeId {
        self.ty(HirType::Array { element, length })
    }

    fn arr_expr(&self, element: HirTypeId, expr: HirNodeId) -> HirTypeId {
        let id = self.arr(element, None);
        self.cx.borrow_mut().set_array_length_expr(id, expr);
        id
    }

    fn fn_ty(&self, params: Vec<HirTypeId>, ret: HirTypeId, variadic: bool) -> HirTypeId {
        self.ty(HirType::Function {
            params,
            ret,
            variadic,
        })
    }

    fn qual(&self, inner: HirTypeId, qualifiers: Qualifiers) -> HirTypeId {
        self.ty(HirType::Qualified { inner, qualifiers })
    }

    fn const_ty(&self, inner: HirTypeId) -> HirTypeId {
        self.qual(
            inner,
            Qualifiers {
                is_const: true,
                ..Qualifiers::default()
            },
        )
    }

    fn atomic_ty(&self, inner: HirTypeId) -> HirTypeId {
        self.qual(
            inner,
            Qualifiers {
                is_atomic: true,
                ..Qualifiers::default()
            },
        )
    }

    fn restrict_ty(&self, inner: HirTypeId) -> HirTypeId {
        self.qual(
            inner,
            Qualifiers {
                is_restrict: true,
                ..Qualifiers::default()
            },
        )
    }

    fn tag(&self, kind: TagKind, name: Option<&str>) -> HirTypeId {
        let sym = name.map(|s| self.sym(s));
        self.ty(HirType::Tag { kind, name: sym })
    }

    fn named(&self, name: &str) -> HirTypeId {
        let sym = self.sym(name);
        self.ty(HirType::Named(sym))
    }

    fn int(&self, v: i128) -> HirNodeId {
        self.n(HirNode::IntLiteral(v))
    }

    fn int_typed(&self, v: i128, signed: bool, width: IntWidth, rank: IntRank) -> HirNodeId {
        let id = self.int(v);
        self.cx.borrow_mut().set_int_literal_type(id, signed, width);
        self.cx.borrow_mut().set_int_literal_rank(id, rank);
        id
    }

    fn flt(&self, text: &str) -> HirNodeId {
        let sym = self.sym(text);
        self.n(HirNode::FloatLiteral(sym))
    }

    fn str_lit(&self, text: &str, enc: StringEncoding) -> HirNodeId {
        let sym = self.sym(text);
        let id = self.n(HirNode::StringLiteral(sym));
        self.cx.borrow_mut().set_string_literal_encoding(id, enc);
        id
    }

    fn ch_lit(&self, value: u32, encoding: CharEncoding) -> HirNodeId {
        self.n(HirNode::CharLiteral { value, encoding })
    }

    fn name(&self, s: &str) -> HirNodeId {
        let sym = self.sym(s);
        self.n(HirNode::Name(sym))
    }

    fn bin(&self, op: BinaryOp, lhs: HirNodeId, rhs: HirNodeId) -> HirNodeId {
        self.n(HirNode::Binary { op, lhs, rhs })
    }

    fn un(&self, op: UnaryOp, operand: HirNodeId) -> HirNodeId {
        self.n(HirNode::Unary { op, operand })
    }

    fn post(&self, op: PostfixOp, operand: HirNodeId) -> HirNodeId {
        self.n(HirNode::Postfix { op, operand })
    }

    fn cast(&self, ty: HirTypeId, operand: HirNodeId) -> HirNodeId {
        self.n(HirNode::Cast { ty, operand })
    }

    fn assign(&self, op: Option<BinaryOp>, target: HirNodeId, value: HirNodeId) -> HirNodeId {
        self.n(HirNode::Assign { op, target, value })
    }

    fn call(&self, callee: HirNodeId, args: Vec<HirNodeId>) -> HirNodeId {
        self.n(HirNode::Call { callee, args })
    }

    fn member(&self, base: HirNodeId, field: &str, arrow: bool) -> HirNodeId {
        let sym = self.sym(field);
        self.n(HirNode::Member {
            base,
            field: sym,
            arrow,
        })
    }

    fn idx(&self, base: HirNodeId, index: HirNodeId) -> HirNodeId {
        self.n(HirNode::Index { base, index })
    }

    fn ternary(&self, cond: HirNodeId, then_expr: HirNodeId, else_expr: HirNodeId) -> HirNodeId {
        self.n(HirNode::Ternary {
            cond,
            then_expr,
            else_expr,
        })
    }

    fn comma(&self, lhs: HirNodeId, rhs: HirNodeId) -> HirNodeId {
        self.n(HirNode::Comma { lhs, rhs })
    }

    fn generic(&self, controlling: HirNodeId, associations: Vec<GenericAssociation>) -> HirNodeId {
        self.n(HirNode::GenericSelection {
            controlling,
            associations,
            selected: None,
        })
    }

    fn clit(&self, ty: HirTypeId, init: HirInit) -> HirNodeId {
        self.n(HirNode::CompoundLiteral { ty, init })
    }

    fn expr_stmt(&self, e: HirNodeId) -> HirNodeId {
        self.n(HirNode::ExprStmt(Some(e)))
    }

    fn block(&self, stmts: Vec<HirNodeId>) -> HirNodeId {
        self.n(HirNode::Block(stmts))
    }

    fn var(&self, name: &str, ty: HirTypeId, flags: DeclFlags, init: Option<HirInit>) -> HirNodeId {
        let sym = self.sym(name);
        self.n(HirNode::Var {
            name: sym,
            ty,
            flags,
            init,
        })
    }

    fn typedef(&self, name: &str, ty: HirTypeId) -> HirNodeId {
        let sym = self.sym(name);
        self.n(HirNode::TypeAlias { name: sym, ty })
    }

    fn func(
        &self,
        name: &str,
        params: Vec<(Option<&str>, HirTypeId)>,
        ret: HirTypeId,
        variadic: bool,
        flags: DeclFlags,
        body: Option<HirNodeId>,
    ) -> HirNodeId {
        let sym = self.sym(name);
        let ps = params
            .into_iter()
            .map(|(n, ty)| Param {
                name: n.map(|s| self.sym(s)),
                ty,
            })
            .collect();
        self.n(HirNode::Function {
            name: sym,
            params: ps,
            ret,
            variadic,
            flags,
            body,
        })
    }

    fn record(&self, kind: RecordKind, tag: Option<&str>, fields: Vec<Field>) -> HirNodeId {
        let sym = tag.map(|s| self.sym(s));
        self.n(HirNode::Record {
            kind,
            tag: sym,
            fields,
        })
    }

    fn field(&self, name: Option<&str>, ty: HirTypeId, bit_width: Option<HirNodeId>) -> Field {
        Field {
            name: name.map(|s| self.sym(s)),
            ty,
            bit_width,
        }
    }

    fn enum_def(&self, tag: Option<&str>, variants: Vec<(&str, Option<HirNodeId>)>) -> HirNodeId {
        let sym = tag.map(|s| self.sym(s));
        let vs = variants
            .into_iter()
            .map(|(n, v)| EnumVariant {
                name: self.sym(n),
                value: v,
            })
            .collect();
        self.n(HirNode::Enumeration {
            tag: sym,
            variants: vs,
        })
    }

    fn resolve_items(&self, items: Vec<HirNodeId>) -> ResolvedHir {
        let root = self.n(HirNode::Module(items));
        self.cx.borrow_mut().set_root(root);
        resolve(&self.cx.borrow()).unwrap()
    }

    fn resolve_items_layout(&self, items: Vec<HirNodeId>, layout: ResolveLayout) -> ResolvedHir {
        let root = self.n(HirNode::Module(items));
        self.cx.borrow_mut().set_root(root);
        resolve_with_layout(&self.cx.borrow(), Some(layout)).unwrap()
    }
}

const LP64: ResolveLayout = ResolveLayout {
    pointer_bytes: 8,
    pointer_align: 8,
    max_int_align: 8,
    f128_align: 16,
    int_width: IntWidth::W32,
};

const AVR16: ResolveLayout = ResolveLayout {
    pointer_bytes: 2,
    pointer_align: 1,
    max_int_align: 1,
    f128_align: 1,
    int_width: IntWidth::W16,
};

fn flags_storage(s: StorageClass) -> DeclFlags {
    DeclFlags {
        storage: Some(s),
        ..DeclFlags::default()
    }
}

fn flags_constexpr() -> DeclFlags {
    DeclFlags {
        constexpr: true,
        ..DeclFlags::default()
    }
}

fn flags_tls(storage: Option<StorageClass>) -> DeclFlags {
    DeclFlags {
        storage,
        thread_local: true,
        ..DeclFlags::default()
    }
}

fn has_err(r: &ResolvedHir, needle: &str) -> bool {
    r.diagnostics().iter().any(|d| d.message().contains(needle))
}

#[test]
fn region1_scopes_and_static_asserts() {
    // pop_scope with only last_anon_struct / last_anon_union / last_anon_enum / value_types
    let h = H::new();
    let i32_t = h.i32();
    let void_t = h.void();
    let anon_s = h.record(RecordKind::Struct, None, vec![]);
    let anon_u = h.record(RecordKind::Union, None, vec![]);
    let anon_e = h.enum_def(None, vec![]);
    let b1 = h.block(vec![anon_s]);
    let b2 = h.block(vec![anon_u]);
    let b3 = h.block(vec![anon_e]);
    let fbody = h.block(vec![b1, b2, b3]);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(fbody),
    );

    // Static assertions (layout-free):
    // 1) non-integer condition (float)
    let flt = h.flt("1.5");
    let sa_non_int = h.n(HirNode::StaticAssert {
        cond: flt,
        message: None,
    });
    // 2) failed ICE with message & without message
    let z0 = h.int(0);
    let msg = h.sym("boom");
    let sa_fail_msg = h.n(HirNode::StaticAssert {
        cond: z0,
        message: Some(msg),
    });
    let z1 = h.int(0);
    let sa_fail_nomsg = h.n(HirNode::StaticAssert {
        cond: z1,
        message: None,
    });
    // 3) layout-free ICE yielding Value(0) with & without msg and Value(1)
    let sz_int = h.n(HirNode::SizeofType(i32_t));
    let z2 = h.int(0);
    let lf_zero_1 = h.bin(BinaryOp::LogicalAnd, z2, sz_int);
    let sa_lf_fail_msg = h.n(HirNode::StaticAssert {
        cond: lf_zero_1,
        message: Some(msg),
    });
    let z3 = h.int(0);
    let sz_int2 = h.n(HirNode::SizeofType(i32_t));
    let lf_zero_2 = h.bin(BinaryOp::LogicalAnd, z3, sz_int2);
    let sa_lf_fail_nomsg = h.n(HirNode::StaticAssert {
        cond: lf_zero_2,
        message: None,
    });
    let one = h.int(1);
    let sz_int3 = h.n(HirNode::SizeofType(i32_t));
    let lf_one = h.bin(BinaryOp::LogicalOr, one, sz_int3);
    let sa_lf_ok = h.n(HirNode::StaticAssert {
        cond: lf_one,
        message: None,
    });
    // 4) layout-free ICE Invalid (non-const var)
    let gx = h.var("gx", i32_t, DeclFlags::default(), None);
    let gx_ref = h.name("gx");
    let sa_lf_invalid = h.n(HirNode::StaticAssert {
        cond: gx_ref,
        message: None,
    });

    let res = h.resolve_items(vec![
        main_f,
        sa_non_int,
        sa_fail_msg,
        sa_fail_nomsg,
        sa_lf_fail_msg,
        sa_lf_fail_nomsg,
        sa_lf_ok,
        gx,
        sa_lf_invalid,
    ]);
    assert!(has_err(&res, "not an integer constant expression"));
    assert!(has_err(&res, "static assertion failed: boom"));
    assert!(has_err(&res, "static assertion failed"));

    // Static assertion with layout & non-ICE expr
    let h2 = H::new();
    let i32_2 = h2.i32();
    let v = h2.var("v", i32_2, DeclFlags::default(), None);
    let vr = h2.name("v");
    let sa = h2.n(HirNode::StaticAssert {
        cond: vr,
        message: None,
    });
    let res2 = h2.resolve_items_layout(vec![v, sa], LP64);
    assert!(has_err(&res2, "not an integer constant expression"));
}

fn build_add_tree(h: &H, depth: u32) -> HirNodeId {
    if depth == 0 {
        h.int(1)
    } else {
        let l = build_add_tree(h, depth - 1);
        let r = build_add_tree(h, depth - 1);
        h.bin(BinaryOp::Add, l, r)
    }
}

fn build_null_tree(h: &H, depth: u32) -> HirNodeId {
    if depth == 0 {
        h.n(HirNode::Nullptr)
    } else {
        let l = build_null_tree(h, depth - 1);
        let r = build_null_tree(h, depth - 1);
        h.ternary(h.int(1), l, r)
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers function declarations, prototypes, redeclarations, and compatibility checks"
)]
fn region1_functions_decls_and_compat() {
    let h = H::new();
    let void_t = h.void();
    let i32_t = h.i32();
    let i64_long = h.int_ranked(true, IntWidth::W64, IntRank::Long);
    let i64_ll = h.int_ranked(true, IntWidth::W64, IntRank::LongLong);
    let const_void = h.const_ty(void_t);

    // 1) Function definition with incomplete struct return type
    let s_inc_ty = h.tag(TagKind::Struct, Some("IncRet"));
    let empty_b = h.block(vec![]);
    let f_inc_ret = h.func(
        "f_inc_ret",
        vec![],
        s_inc_ty,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );

    // 2) typedef function: without body + with func_decl_specifier_type + unresolved alias + non-func alias
    let fn_t = h.fn_ty(vec![i32_t], i32_t, false);
    let td_fn = h.typedef("FnT", fn_t);
    let td_int = h.typedef("IntT", i32_t);
    let named_fnt = h.named("FnT");
    let f_td_decl = h.func(
        "f_td_decl",
        vec![],
        i32_t,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().set_func_typedef_alias(f_td_decl, td_fn);
    h.cx().set_func_decl_specifier_type(f_td_decl, named_fnt);
    // Alias node pointing to non-function typedef -> falls through try_resolve_typedef_function
    let f_td_nonfn = h.func(
        "f_td_nonfn",
        vec![],
        i32_t,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().set_func_typedef_alias(f_td_nonfn, td_int);
    // Alias node not yet resolved -> falls through
    let unres_node = h.int(0);
    let f_td_unres = h.func(
        "f_td_unres",
        vec![],
        i32_t,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().set_func_typedef_alias(f_td_unres, unres_node);

    // 3) Function with decl_hoisted, invalid void params, duplicate param names, invalid storage classes
    let hoisted_s = h.record(RecordKind::Struct, Some("HoistS"), vec![]);
    let f_hoist = h.func("f_hoist", vec![], void_t, false, DeclFlags::default(), None);
    h.cx().set_decl_hoisted(f_hoist, vec![hoisted_s]);

    let f_void_2 = h.func(
        "f_void_2",
        vec![(None, void_t), (None, i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_void_var = h.func(
        "f_void_var",
        vec![(None, void_t)],
        void_t,
        true,
        DeclFlags::default(),
        None,
    );
    let f_void_named = h.func(
        "f_void_named",
        vec![(Some("v"), void_t)],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    let f_void_qual = h.func(
        "f_void_qual",
        vec![(None, const_void)],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    let f_dup_param = h.func(
        "f_dup_param",
        vec![(Some("a"), i32_t), (Some("a"), i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_tls = h.func("f_tls", vec![], void_t, false, flags_tls(None), None);
    let f_ce = h.func("f_ce", vec![], void_t, false, flags_constexpr(), None);
    let f_reg = h.func(
        "f_reg",
        vec![],
        void_t,
        false,
        flags_storage(StorageClass::Register),
        None,
    );

    // 4) Nested function definition in a module-level block (`self.func.is_none() && self.scopes.len() > 1`)
    let nested_f = h.func(
        "nested_f",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    let mod_blk = h.block(vec![nested_f]);

    // 5) Static + non-static + inline + noreturn flag merging + redecl in same block & enclosing block
    let f_st1 = h.func(
        "f_st",
        vec![],
        void_t,
        false,
        flags_storage(StorageClass::Static),
        None,
    );
    let f_st2 = h.func(
        "f_st",
        vec![],
        void_t,
        false,
        DeclFlags {
            inline: true,
            noreturn: true,
            ..DeclFlags::default()
        },
        None,
    );
    let f_st3 = h.func(
        "f_st",
        vec![],
        void_t,
        false,
        flags_storage(StorageClass::Static),
        None,
    );

    // 6) function_types_compatible: prototype vs unprototyped def, rank mismatch
    let f_proto_then_unp_1 = h.func(
        "f_p_u",
        vec![(None, i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_proto_then_unp_2 = h.func(
        "f_p_u",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    h.cx().mark_unprototyped_function(f_proto_then_unp_2);

    let f_proto0_then_unp_1 = h.func("f_p0_u", vec![], void_t, false, DeclFlags::default(), None);
    let f_proto0_then_unp_2 = h.func(
        "f_p0_u",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    h.cx().mark_unprototyped_function(f_proto0_then_unp_2);

    let f_unp_then_proto_1 = h.func(
        "f_u_p",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    h.cx().mark_unprototyped_function(f_unp_then_proto_1);
    let f_unp_then_proto_2 = h.func(
        "f_u_p",
        vec![(None, i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );

    let f_unp_then_proto0_1 = h.func(
        "f_u_p0",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(empty_b),
    );
    h.cx().mark_unprototyped_function(f_unp_then_proto0_1);
    let f_unp_then_proto0_2 = h.func("f_u_p0", vec![], void_t, false, DeclFlags::default(), None);

    let f_rank_1 = h.func(
        "f_rank",
        vec![(None, i64_long)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_rank_2 = h.func(
        "f_rank",
        vec![(None, i64_ll)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );

    // 7) Block-scope function redeclarations: same block & nested block (enclosing linked lookup)
    let blk_fn1 = h.func("blk_fn", vec![], void_t, false, DeclFlags::default(), None);
    let blk_fn2 = h.func("blk_fn", vec![], void_t, false, DeclFlags::default(), None);
    let blk_fn3 = h.func("blk_fn", vec![], void_t, false, DeclFlags::default(), None);
    let inner_b = h.block(vec![blk_fn3]);
    let arr_u = h.arr(i32_t, None);
    let arr_3 = h.arr(i32_t, Some(3));
    let ptr_u = h.ptr(arr_u);
    let ptr_3 = h.ptr(arr_3);
    // Block-scope function with value_types override redeclared in same & inner block
    let f_ov_top = h.func(
        "f_ov",
        vec![(None, ptr_u)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_ov_b1 = h.func(
        "f_ov",
        vec![(None, ptr_3)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_ov_b2 = h.func(
        "f_ov",
        vec![(None, ptr_3)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_ov_inner = h.func(
        "f_ov",
        vec![(None, ptr_3)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let inner_ov = h.block(vec![f_ov_inner]);
    let driver_body = h.block(vec![blk_fn1, blk_fn2, inner_b, f_ov_b1, f_ov_b2, inner_ov]);
    let driver = h.func(
        "driver",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(driver_body),
    );

    let res = h.resolve_items(vec![
        f_inc_ret,
        td_fn,
        td_int,
        f_td_decl,
        f_td_nonfn,
        f_td_unres,
        f_hoist,
        f_void_2,
        f_void_var,
        f_void_named,
        f_void_qual,
        f_dup_param,
        f_tls,
        f_ce,
        f_reg,
        mod_blk,
        f_st1,
        f_st2,
        f_st3,
        f_proto_then_unp_1,
        f_proto_then_unp_2,
        f_proto0_then_unp_1,
        f_proto0_then_unp_2,
        f_unp_then_proto_1,
        f_unp_then_proto_2,
        f_unp_then_proto0_1,
        f_unp_then_proto0_2,
        f_rank_1,
        f_rank_2,
        f_ov_top,
        driver,
    ]);
    assert!(has_err(&res, "incomplete return type"));
    assert!(has_err(&res, "invalid `void` parameter"));
    assert!(has_err(&res, "redefinition of parameter"));
    assert!(has_err(&res, "invalid storage-class specifier"));
    assert!(has_err(&res, "conflicting types for `f_p_u`"));
    assert!(has_err(&res, "conflicting types for `f_u_p`"));
    assert!(has_err(&res, "conflicting types for `f_rank`"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers variable declarations, extern linkage, constexpr, and tentative array completion"
)]
fn region2_vars_externs_constexpr_and_tentative() {
    let h = H::new();
    let i32_t = h.i32();
    let i8_t = h.i8();
    let f32_t = h.f32();
    let f64_t = h.f64();
    let f128_t = h.f128();
    let bool_t = h.bool_t();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let const_i32 = h.const_ty(i32_t);
    let arr_u = h.arr(i32_t, None);
    let arr_2 = h.arr(i32_t, Some(2));
    let arr_3 = h.arr(i32_t, Some(3));

    // File-scope storage/specifier errors
    let v_reg = h.var("v_reg", i32_t, flags_storage(StorageClass::Register), None);
    let v_auto = h.var("v_auto", i32_t, flags_storage(StorageClass::Auto), None);
    let v_inl = h.var(
        "v_inl",
        i32_t,
        DeclFlags {
            inline: true,
            ..DeclFlags::default()
        },
        None,
    );
    let v_nr = h.var(
        "v_nr",
        i32_t,
        DeclFlags {
            noreturn: true,
            ..DeclFlags::default()
        },
        None,
    );
    // File-scope void var with initializer
    let z0 = h.int(0);
    let v_void = h.var(
        "v_void",
        void_t,
        flags_storage(StorageClass::Extern),
        Some(HirInit::Expr(z0)),
    );

    // File-scope conflicting _Thread_local & qualifiers
    let v_tls1 = h.var("v_tls", i32_t, flags_tls(None), None);
    let v_tls2 = h.var("v_tls", i32_t, DeclFlags::default(), None);
    let v_q1 = h.var("v_q", i32_t, DeclFlags::default(), None);
    let v_q2 = h.var("v_q", const_i32, DeclFlags::default(), None);
    // File-scope static + tentative + _Thread_local merging with hidden extern
    let v_st_tls1 = h.var(
        "v_st_tls",
        i32_t,
        flags_tls(Some(StorageClass::Static)),
        None,
    );
    let v_st_tls2 = h.var(
        "v_st_tls",
        i32_t,
        flags_tls(Some(StorageClass::Extern)),
        None,
    );

    // Tentative incomplete struct/enum with static (internal linkage -> no duplicate error in complete_tentative_arrays)
    let inc_s_ty = h.tag(TagKind::Struct, Some("TentIncS"));
    let inc_e_ty = h.tag(TagKind::Enum, Some("TentIncE"));
    let st_inc_s = h.var(
        "st_inc_s",
        inc_s_ty,
        flags_storage(StorageClass::Static),
        None,
    );
    let st_inc_e = h.var(
        "st_inc_e",
        inc_e_ty,
        flags_storage(StorageClass::Static),
        None,
    );

    // Tentative array conflicting with hidden block-scope extern length (both in complete_tentative_arrays & init-inferred)
    let ext_hid_t1 = h.var(
        "tent_conf",
        arr_3,
        flags_storage(StorageClass::Extern),
        None,
    );
    let ext_hid_t2 = h.var(
        "init_conf",
        arr_3,
        flags_storage(StorageClass::Extern),
        None,
    );
    let ext_hid_def = h.var("hid_def", i32_t, flags_storage(StorageClass::Extern), None);
    let ext_hid_bad = h.var("hid_bad", i32_t, flags_storage(StorageClass::Extern), None);
    let ext_hid_q = h.var("hid_q", i32_t, flags_storage(StorageClass::Extern), None);
    let ext_hid_tls = h.var(
        "hid_tls",
        i32_t,
        flags_tls(Some(StorageClass::Extern)),
        None,
    );
    let b_hid = h.block(vec![
        ext_hid_t1,
        ext_hid_t2,
        ext_hid_def,
        ext_hid_bad,
        ext_hid_q,
        ext_hid_tls,
    ]);
    let f_hid = h.func(
        "f_hid",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(b_hid),
    );
    let tent_conf = h.var("tent_conf", arr_u, DeclFlags::default(), None);
    let one = h.int(1);
    let init_conf = h.var(
        "init_conf",
        arr_u,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }])),
    );
    let hid_def = h.var("hid_def", i32_t, flags_storage(StorageClass::Extern), None);
    let hid_bad = h.var("hid_bad", f64_t, DeclFlags::default(), None);
    let hid_q = h.var("hid_q", const_i32, DeclFlags::default(), None);
    let hid_tls = h.var("hid_tls", i32_t, flags_tls(None), None);

    // Block-scope externs: with init + var_init_hoisted, same-block redecl, enclosing-block redecl,
    // conflicting tls, conflicting types (visible & hidden), redeclared as different symbol kind
    let init_val = h.int(5);
    let init_hoist = h.record(RecordKind::Struct, Some("InitHoistS"), vec![]);
    let blk_ext_init = h.var(
        "blk_ext_init",
        i32_t,
        flags_storage(StorageClass::Extern),
        Some(HirInit::Expr(init_val)),
    );
    h.cx().set_var_init_hoisted(blk_ext_init, vec![init_hoist]);

    let blk_tls_bad = h.var("blk_tls_bad", i32_t, flags_tls(None), None);

    let bx1 = h.var("bx", arr_u, flags_storage(StorageClass::Extern), None);
    let bx2 = h.var("bx", arr_2, flags_storage(StorageClass::Extern), None);
    let bx3 = h.var("bx", arr_2, flags_storage(StorageClass::Extern), None);
    let bx_bad_q = h.var("bx", const_i32, flags_storage(StorageClass::Extern), None);
    let bx_bad_tls = h.var("bx", arr_2, flags_tls(Some(StorageClass::Extern)), None);
    let bx_inner = h.var("bx", arr_2, flags_storage(StorageClass::Extern), None);
    let bx_inner_blk = h.block(vec![bx_inner]);

    // Hidden extern conflicting with another block's extern
    let bh1 = h.var("bh", arr_2, flags_storage(StorageClass::Extern), None);
    let bh_blk1 = h.block(vec![bh1]);
    let bh2 = h.var("bh", arr_3, flags_storage(StorageClass::Extern), None);
    let bh_blk2 = h.block(vec![bh2]);

    // Hidden compat conflict when visible type matches (file `int hc[];`, blk1 `extern int hc[2];`, blk2 `extern int hc[3];`)
    let hc_top = h.var("hc", arr_u, DeclFlags::default(), None);
    let hc1 = h.var("hc", arr_2, flags_storage(StorageClass::Extern), None);
    let hc_b1 = h.block(vec![hc1]);
    let hc2 = h.var("hc", arr_3, flags_storage(StorageClass::Extern), None);
    let hc_b2 = h.block(vec![hc2]);

    // Block-scope extern redeclaring a function in same scope
    let bf_decl = h.func("bf_sym", vec![], void_t, false, DeclFlags::default(), None);
    let bf_as_var = h.var("bf_sym", i32_t, flags_storage(StorageClass::Extern), None);

    // Block-scope VLA + _Thread_local static + constexpr corner cases
    let n_var = h.var("n", i32_t, DeclFlags::default(), None);
    let n_ref1 = h.name("n");
    let vla_t1 = h.arr_expr(i32_t, n_ref1);
    let n_ref2 = h.name("n");
    let vla_t2 = h.arr_expr(i32_t, n_ref2);
    let n_ref3 = h.name("n");
    let sz_t = h.n(HirNode::SizeofType(i32_t));
    let nl_arr = h.arr_expr(i32_t, sz_t);

    let tls_vla = h.var(
        "tls_vla",
        vla_t1,
        flags_tls(Some(StorageClass::Static)),
        None,
    );
    let ce_vla = h.var(
        "ce_vla",
        vla_t2,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_nl = h.var(
        "ce_nl",
        nl_arr,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_noinit = h.var("ce_noinit", i32_t, flags_constexpr(), None);
    let ce_ext = h.var(
        "ce_ext",
        i32_t,
        DeclFlags {
            storage: Some(StorageClass::Extern),
            constexpr: true,
            ..DeclFlags::default()
        },
        Some(HirInit::Expr(one)),
    );
    // Block-scope _Thread_local static with non-const init
    let tls_nonconst = h.var(
        "tls_nc",
        i32_t,
        flags_tls(Some(StorageClass::Static)),
        Some(HirInit::Expr(n_ref3)),
    );
    // VLA with invalid bound AND initializer
    let neg1 = h.int(-1);
    let bad_arr = h.arr_expr(i32_t, neg1);
    let vla_bad_init = h.var(
        "vla_bad_init",
        bad_arr,
        DeclFlags::default(),
        Some(HirInit::List(vec![])),
    );

    // Constexpr empty brace inits, non-scalar inits, out-of-range int, restrict qualifier, repeated struct
    let ce_b_emp = h.var(
        "ce_b_emp",
        bool_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_i_emp = h.var(
        "ce_i_emp",
        i32_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_f32_emp = h.var(
        "ce_f32_emp",
        f32_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_f64_emp = h.var(
        "ce_f64_emp",
        f64_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_f128_emp = h.var(
        "ce_f128_emp",
        f128_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let ce_p_emp = h.var(
        "ce_p_emp",
        ptr_void,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let two_items = HirInit::List(vec![
        InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        },
        InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        },
    ]);
    let ce_b_ns = h.var(
        "ce_b_ns",
        bool_t,
        flags_constexpr(),
        Some(two_items.clone()),
    );
    let ce_i_ns = h.var("ce_i_ns", i32_t, flags_constexpr(), Some(two_items.clone()));
    let ce_f_ns = h.var("ce_f_ns", f64_t, flags_constexpr(), Some(two_items.clone()));
    let ce_p_ns = h.var("ce_p_ns", ptr_void, flags_constexpr(), Some(two_items));
    let big_c = h.int(200);
    let ce_i8_oor = h.var(
        "ce_i8_oor",
        i8_t,
        flags_constexpr(),
        Some(HirInit::Expr(big_c)),
    );
    let p_rest = h.restrict_ty(ptr_void);
    let ce_rest = h.var(
        "ce_rest",
        p_rest,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    // Struct with two fields of same sub-struct (hits visited_types & visited_records in type_has_forbidden_constexpr_qualifier)
    let f_a = h.field(Some("a"), i32_t, None);
    let sub_s = h.record(RecordKind::Struct, Some("SubCe"), vec![f_a]);
    let sub_s_t = h.tag(TagKind::Struct, Some("SubCe"));
    let f_s1 = h.field(Some("s1"), sub_s_t, None);
    let f_s2 = h.field(Some("s2"), sub_s_t, None);
    let outer_s = h.record(RecordKind::Struct, Some("OuterCe"), vec![f_s1, f_s2]);
    let outer_s_t = h.tag(TagKind::Struct, Some("OuterCe"));
    let ce_outer = h.var(
        "ce_outer",
        outer_s_t,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    // Constexpr pointer initialized via ptr cast from 0 (`(void*)(int*)0`) -> hits is_const_int_via_ptr_cast_guarded path
    let z_lit = h.int(0);
    let ptr_i32 = h.ptr(i32_t);
    let cast_p1 = h.cast(ptr_i32, z_lit);
    let cast_int = h.cast(i32_t, cast_p1);
    let cast_p2 = h.cast(ptr_void, cast_int);
    let ce_p_via = h.var(
        "ce_p_via",
        ptr_void,
        flags_constexpr(),
        Some(HirInit::Expr(cast_p2)),
    );

    // Block-scope VLA typedef and NeedsLayout typedef and redeclaration
    let n_ref4 = h.name("n");
    let td_vla_t = h.arr_expr(i32_t, n_ref4);
    let td_vla1 = h.typedef("TdVla", td_vla_t);
    let td_vla2 = h.typedef("TdVla", td_vla_t);
    let sz_t2 = h.n(HirNode::SizeofType(i32_t));
    let td_nl_t = h.arr_expr(i32_t, sz_t2);
    let td_nl = h.typedef("TdNl", td_nl_t);
    let td_hoist_s = h.record(RecordKind::Struct, Some("TdHoist"), vec![]);
    let td_h = h.typedef("TdH", i32_t);
    h.cx().set_decl_hoisted(td_h, vec![td_hoist_s]);

    let body = h.block(vec![
        blk_ext_init,
        blk_tls_bad,
        bx1,
        bx2,
        bx3,
        bx_bad_q,
        bx_bad_tls,
        bx_inner_blk,
        bh_blk1,
        bh_blk2,
        hc_b1,
        hc_b2,
        bf_decl,
        bf_as_var,
        n_var,
        tls_vla,
        ce_vla,
        ce_nl,
        ce_noinit,
        ce_ext,
        tls_nonconst,
        vla_bad_init,
        ce_b_emp,
        ce_i_emp,
        ce_f32_emp,
        ce_f64_emp,
        ce_f128_emp,
        ce_p_emp,
        ce_b_ns,
        ce_i_ns,
        ce_f_ns,
        ce_p_ns,
        ce_i8_oor,
        ce_rest,
        sub_s,
        outer_s,
        ce_outer,
        ce_p_via,
        td_vla1,
        td_vla2,
        td_nl,
        td_h,
    ]);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(body),
    );

    // File-scope constexpr with NeedsLayout & VLA
    let sz_top = h.n(HirNode::SizeofType(i32_t));
    let top_nl_arr = h.arr_expr(i32_t, sz_top);
    let top_ce_nl = h.var(
        "top_ce_nl",
        top_nl_arr,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let gx_ref = h.name("v_q");
    let top_vla_arr = h.arr_expr(i32_t, gx_ref);
    let top_ce_vla = h.var(
        "top_ce_vla",
        top_vla_arr,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );

    let res = h.resolve_items(vec![
        v_reg, v_auto, v_inl, v_nr, v_void, v_tls1, v_tls2, v_q1, v_q2, v_st_tls1, v_st_tls2,
        st_inc_s, st_inc_e, f_hid, tent_conf, init_conf, hid_def, hid_bad, hid_q, hid_tls, hc_top,
        top_ce_nl, top_ce_vla, main_f,
    ]);
    assert!(has_err(&res, "cannot have `register` or `auto`"));
    assert!(has_err(&res, "function specifier `inline` or `_Noreturn`"));
    assert!(has_err(&res, "must also be `static` or `extern`"));
    assert!(has_err(&res, "cannot have an initializer in block scope"));
    assert!(has_err(&res, "conflicting `_Thread_local`"));
    assert!(has_err(&res, "redeclared as a different kind of symbol"));
    assert!(has_err(&res, "cannot have a variably modified type"));
    assert!(has_err(&res, "must have an initializer"));
    assert!(has_err(&res, "not representable in target integer type"));
    assert!(has_err(&res, "incomplete type `void`"));
    assert!(has_err(&res, "conflicting types for `tent_conf`"));
    assert!(has_err(&res, "conflicting types for `init_conf`"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers composite types, rank-shape composition, and initializer length inference"
)]
fn region2_composite_types_and_init_advancement() {
    let h = H::new();
    let i32_t = h.i32();
    let i32_ranked = h.int_ranked(true, IntWidth::W32, IntRank::Int);
    let f64_t = h.f64();
    let f64_ranked = h.float_ranked(64, FloatRank::Double);
    let void_t = h.void();

    // Enum + int composite both ways
    let e_def = h.enum_def(Some("CE"), vec![("CE0", None)]);
    let e_t = h.tag(TagKind::Enum, Some("CE"));
    let f_ei1 = h.func("f_ei", vec![], e_t, false, DeclFlags::default(), None);
    let f_ei2 = h.func("f_ei", vec![], i32_t, false, DeclFlags::default(), None);
    let f_ie1 = h.func("f_ie", vec![], i32_t, false, DeclFlags::default(), None);
    let f_ie2 = h.func("f_ie", vec![], e_t, false, DeclFlags::default(), None);

    // Unprototyped + prototyped, unprototyped + unprototyped, variadic + variadic, pointer + memo hit
    let arr_u = h.arr(i32_t, None);
    let arr_3 = h.arr(i32_t, Some(3));
    let ptr_au = h.ptr(arr_u);
    let ptr_a3 = h.ptr(arr_3);
    let sz_i = h.n(HirNode::SizeofType(i32_t));
    let arr_nl = h.arr_expr(i32_t, sz_i);
    let ptr_anl = h.ptr(arr_nl);

    let f_up1 = h.func("f_up", vec![], i32_t, false, DeclFlags::default(), None);
    h.cx().mark_unprototyped_function(f_up1);
    let f_up2 = h.func(
        "f_up",
        vec![(None, i32_t)],
        i32_ranked,
        false,
        DeclFlags::default(),
        None,
    );

    let f_uu1 = h.func("f_uu", vec![], f64_t, false, DeclFlags::default(), None);
    h.cx().mark_unprototyped_function(f_uu1);
    let f_uu2 = h.func(
        "f_uu",
        vec![],
        f64_ranked,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().mark_unprototyped_function(f_uu2);

    // Two identical param pairs in prototype trigger memo cache in composite_rank_shape + BuildPointer + BuildFunction
    let f_pp1 = h.func(
        "f_pp",
        vec![(None, ptr_au), (None, ptr_au)],
        void_t,
        true,
        DeclFlags::default(),
        None,
    );
    let f_pp2 = h.func(
        "f_pp",
        vec![(None, ptr_a3), (None, ptr_a3)],
        void_t,
        true,
        DeclFlags::default(),
        None,
    );

    // Array NeedsLayout + Unsized and Unsized + Unsized inside pointer
    let arr_u_r = h.arr(i32_ranked, None);
    let ptr_au_r = h.ptr(arr_u_r);
    let f_nl1 = h.func(
        "f_nl",
        vec![(None, ptr_anl), (None, ptr_au)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    let f_nl2 = h.func(
        "f_nl",
        vec![(None, ptr_au), (None, ptr_au_r)],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );

    // Array length inference edge cases:
    // 1) int a[] = { "hello" } (string doesn't match element type)
    let hello = h.str_lit("hello", StringEncoding::Narrow);
    let a_str_bad = h.var(
        "a_str_bad",
        arr_u,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(hello),
        }])),
    );
    // 2) [u64::MAX] followed by positional -> cursor_overflowed
    let u64_max = h.int_typed(
        i128::from(u64::MAX),
        false,
        IntWidth::W64,
        IntRank::LongLong,
    );
    let one = h.int(1);
    let a_ovf = h.var(
        "a_ovf",
        arr_u,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Index(u64_max)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    // 3) Brace-elided struct init with void expr, repeated sub-struct (memo), zero-len array,
    //    and designated anonymous sub-struct field (`path.len() > 1`)
    let f_void_call = h.func("fv", vec![], void_t, false, DeclFlags::default(), None);
    let fv_ref = h.name("fv");
    let fv_call = h.call(fv_ref, vec![]);
    let f_x = h.field(Some("x"), i32_t, None);
    let s_inner = h.record(RecordKind::Struct, Some("SIn"), vec![f_x]);
    let s_inner_t = h.tag(TagKind::Struct, Some("SIn"));
    let f_a = h.field(Some("a"), s_inner_t, None);
    let f_b = h.field(Some("b"), s_inner_t, None);
    let s_pair = h.record(RecordKind::Struct, Some("SPair"), vec![f_a, f_b]);
    let s_pair_t = h.tag(TagKind::Struct, Some("SPair"));
    let arr_pair = h.arr(s_pair_t, None);

    let f_anon_k = h.field(Some("k"), i32_t, None);
    let anon_sub = h.record(RecordKind::Struct, None, vec![f_anon_k]);
    let anon_sub_t = h.tag(TagKind::Struct, None);
    let f_anon_mem = h.field(None, anon_sub_t, None);
    let f_tail = h.field(Some("t"), i32_t, None);
    let s_with_anon = h.record(RecordKind::Struct, Some("SAnon"), vec![f_anon_mem, f_tail]);
    let s_with_anon_t = h.tag(TagKind::Struct, Some("SAnon"));
    let arr_anon = h.arr(s_with_anon_t, None);

    // Zero-length array inside struct
    let arr_z0 = h.arr(i32_t, Some(0));
    let f_z = h.field(Some("z"), arr_z0, None);
    let f_w = h.field(Some("w"), i32_t, None);
    let s_zlen = h.record(RecordKind::Struct, Some("SZ"), vec![f_z, f_w]);
    let s_zlen_t = h.tag(TagKind::Struct, Some("SZ"));
    let arr_zlen = h.arr(s_zlen_t, None);

    // Incomplete struct in array init
    let s_inc_t = h.tag(TagKind::Struct, Some("SIncInit"));
    let arr_inc = h.arr(s_inc_t, None);

    let k_sym = h.sym("k");
    let idx0 = h.int(0);
    let v_pair = h.var(
        "v_pair",
        arr_pair,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(fv_call),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let v_anon = h.var(
        "v_anon",
        arr_anon,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(idx0), Designator::Field(k_sym)],
            value: HirInit::Expr(one),
        }])),
    );
    let v_zlen = h.var(
        "v_zlen",
        arr_zlen,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }])),
    );
    let v_inc = h.var(
        "v_inc",
        arr_inc,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }])),
    );

    let body = h.block(vec![v_pair, v_anon, v_zlen, v_inc]);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(body),
    );

    let _res = h.resolve_items(vec![
        e_def,
        f_ei1,
        f_ei2,
        f_ie1,
        f_ie2,
        f_up1,
        f_up2,
        f_uu1,
        f_uu2,
        f_pp1,
        f_pp2,
        f_nl1,
        f_nl2,
        a_str_bad,
        a_ovf,
        f_void_call,
        s_inner,
        s_pair,
        anon_sub,
        s_with_anon,
        s_zlen,
        main_f,
    ]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers records, enums, switch statements, and for-loop scopes"
)]
fn region3_records_enums_switch_and_for() {
    let h = H::new();
    let i32_t = h.i32();
    let f32_t = h.f32();
    let void_t = h.void();
    let atomic_i32 = h.atomic_ty(i32_t);
    let arr_u = h.arr(i32_t, None);
    let neg1 = h.int(-1);
    let arr_bad = h.arr_expr(i32_t, neg1);
    let err_t = h.named("NoSuchType");

    // Record errors: invalid bound field, invalid FAMs (in union, only field, non-last, unnamed, bitfield),
    // unnamed Error field, unnamed non-record non-bitfield, _Atomic bitfield, Error/float bitfield,
    // bitfield exceeding type width
    let w3 = h.int(3);
    let w64 = h.int(64);
    let f_bad_arr = h.field(Some("ba"), arr_bad, None);
    let f_fam_only = h.field(Some("fam"), arr_u, None);
    let f_u_fam = h.field(Some("uf"), arr_u, None);
    let f_nonlast = h.field(Some("nl"), arr_u, None);
    let f_after = h.field(Some("af"), i32_t, None);
    let f_un_fam = h.field(None, arr_u, None);
    let f_bf_fam = h.field(Some("bf_fam"), arr_u, Some(w3));
    let f_un_err = h.field(None, err_t, None);
    let f_un_int = h.field(None, i32_t, None);
    let f_at_bf = h.field(Some("atbf"), atomic_i32, Some(w3));
    let f_err_bf = h.field(Some("ebf"), err_t, Some(w3));
    let f_flt_bf = h.field(Some("fbf"), f32_t, Some(w3));
    let f_big_bf = h.field(Some("bigbf"), i32_t, Some(w64));

    let s_only = h.record(RecordKind::Struct, Some("SOnly"), vec![f_fam_only]);
    let u_fam = h.record(RecordKind::Union, Some("UFam"), vec![f_u_fam]);
    let s_misc = h.record(
        RecordKind::Struct,
        Some("SMisc"),
        vec![
            f_bad_arr, f_nonlast, f_after, f_un_fam, f_bf_fam, f_un_err, f_un_int, f_at_bf,
            f_err_bf, f_flt_bf, f_big_bf,
        ],
    );

    // ForwardRecord redeclarations: same kind, wrong record kind, enum tag
    let fs_sym = h.sym("FwdS");
    let fwd1 = h.n(HirNode::ForwardRecord {
        kind: RecordKind::Struct,
        tag: fs_sym,
    });
    let fwd2 = h.n(HirNode::ForwardRecord {
        kind: RecordKind::Struct,
        tag: fs_sym,
    });
    let fwd3 = h.n(HirNode::ForwardRecord {
        kind: RecordKind::Union,
        tag: fs_sym,
    });
    let e_fwd_def = h.enum_def(Some("FwdE"), vec![("FE0", None)]);
    let fe_sym = h.sym("FwdE");
    let fwd_e = h.n(HirNode::ForwardRecord {
        kind: RecordKind::Struct,
        tag: fe_sym,
    });

    // Enum errors & big values: out of range (< i64::MIN, > u64::MAX), duplicate enumerator,
    // explicit large value followed by uninitialized (fits & doesn't fit), u64::MAX overflow
    let too_lo = h.int(i128::from(i64::MIN) - 1);
    let too_hi = h.int(i128::from(u64::MAX) + 1);
    let big_i64 = h.int_typed(
        i128::from(i32::MAX) + 10,
        true,
        IntWidth::W64,
        IntRank::LongLong,
    );
    let i64_max = h.int_typed(i128::from(i64::MAX), true, IntWidth::W64, IntRank::LongLong);
    let u64_max = h.int_typed(
        i128::from(u64::MAX),
        false,
        IntWidth::W64,
        IntRank::LongLong,
    );
    let e_big = h.enum_def(
        Some("EBig"),
        vec![
            ("ELO", Some(too_lo)),
            ("EHI", Some(too_hi)),
            ("EDUP", None),
            ("EDUP", None),
            ("EB1", Some(big_i64)),
            ("EB2", None),
            ("EMAX", Some(i64_max)),
            ("EMAX1", None),
            ("EUMAX", Some(u64_max)),
            ("EUMAX1", None),
        ],
    );

    // Module-level case/default (self.func.is_none())
    let c1_v = h.int(1);
    let emp_s = h.n(HirNode::ExprStmt(None));
    let top_case = h.n(HirNode::Case {
        value: c1_v,
        body: emp_s,
    });
    let top_def = h.n(HirNode::Default { body: emp_s });

    // Inside function: switch non-int, switch Error, switch jumping over VLA to case & default,
    // for-init with _Thread_local
    let n_var = h.var("n", i32_t, DeclFlags::default(), None);
    let n_ref = h.name("n");
    let vla_t = h.arr_expr(i32_t, n_ref);
    let vla_decl = h.var("vla", vla_t, DeclFlags::default(), None);
    let c2_v = h.int(2);
    let case_vla = h.n(HirNode::Case {
        value: c2_v,
        body: emp_s,
    });
    let def_vla = h.n(HirNode::Default { body: emp_s });
    let sw_body = h.block(vec![vla_decl, case_vla, def_vla]);
    let n_ref2 = h.name("n");
    let sw_vla = h.n(HirNode::Switch {
        scrutinee: n_ref2,
        body: sw_body,
    });

    let flt = h.flt("1.5");
    let emp_blk = h.block(vec![]);
    let sw_flt = h.n(HirNode::Switch {
        scrutinee: flt,
        body: emp_blk,
    });
    let unkn = h.name("undeclared_sw");
    let sw_err = h.n(HirNode::Switch {
        scrutinee: unkn,
        body: emp_blk,
    });

    let for_tls = h.var("fi", i32_t, flags_tls(None), None);
    let for_stmt = h.n(HirNode::For {
        init: Some(for_tls),
        cond: None,
        step: None,
        body: emp_blk,
    });

    let fbody = h.block(vec![n_var, sw_vla, sw_flt, sw_err, for_stmt]);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(fbody),
    );

    let res = h.resolve_items(vec![
        s_only, u_fam, s_misc, fwd1, fwd2, fwd3, e_fwd_def, fwd_e, e_big, top_case, top_def, main_f,
    ]);
    assert!(has_err(&res, "flexible array member"));
    assert!(has_err(&res, "bit-field cannot have `_Atomic` type"));
    assert!(has_err(&res, "bit-field must have integer type"));
    assert!(has_err(&res, "exceeds type width"));
    assert!(has_err(&res, "redeclared with different kind"));
    assert!(has_err(&res, "not an integer constant expression"));
    assert!(has_err(&res, "redeclaration of enumerator"));
    assert!(has_err(&res, "`case` label outside of `switch`"));
    assert!(has_err(&res, "`default` label outside of `switch`"));
    assert!(has_err(&res, "variably modified declaration via `case`"));
    assert!(has_err(&res, "variably modified declaration via `default`"));
    assert!(has_err(&res, "`switch` controlling expression"));

    // 16-bit int enum widths (W32 signed, W32 unsigned, W64 LongLong)
    let h16 = H::new();
    let v_i32 = h16.int(100_000);
    let v_u32 = h16.int(3_000_000_000);
    let v_i64 = h16.int(5_000_000_000);
    let e_s32 = h16.enum_def(Some("ES32"), vec![("A32", Some(v_i32))]);
    let e_u32 = h16.enum_def(Some("EU32"), vec![("U32", Some(v_u32))]);
    let e_s64 = h16.enum_def(Some("ES64"), vec![("A64", Some(v_i64))]);
    let res16 = h16.resolve_items_layout(vec![e_s32, e_u32, e_s64], AVR16);
    assert!(!res16.has_errors());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers const float, arith-int, float-cmp, and f128-to-int evaluation matrix"
)]
fn region4_const_arith_int_and_float_eval() {
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let bool_t = h.bool_t();
    let f32_t = h.f32();
    let f64_t = h.f64();
    let f128_t = h.f128();
    let void_t = h.void();
    let e_def = h.enum_def(Some("FE"), vec![("FE0", None), ("FE1", None)]);
    let e_t = h.tag(TagKind::Enum, Some("FE"));

    let mut items = vec![e_def];
    let g_rt = h.var("g_rt", i32_t, DeclFlags::default(), None);
    items.push(g_rt);

    // Helper: push a constexpr var initialized with an expression
    let add_ce = |h: &H, items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        let v = h.var(name, ty, flags_constexpr(), Some(HirInit::Expr(e)));
        items.push(v);
    };
    let add_st = |h: &H, items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        let v = h.var(
            name,
            ty,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(e)),
        );
        items.push(v);
    };

    // Unary ops in eval_const_arith_int_guarded (!1.5, +(int)1.5, -(int)1.5, ~(int)1.5)
    let f15 = h.flt("1.5");
    let c_i15 = h.cast(i32_t, f15);
    let e_not = h.un(UnaryOp::Not, f15);
    let e_plus = h.un(UnaryOp::Plus, c_i15);
    let e_neg = h.un(UnaryOp::Neg, c_i15);
    let e_bnot = h.un(UnaryOp::BitNot, c_i15);
    let e_cbool = h.cast(bool_t, f15);
    let e_cint2 = h.cast(i32_t, e_plus);
    add_ce(&h, &mut items, "ci_not", i32_t, e_not);
    add_ce(&h, &mut items, "ci_plus", i32_t, e_plus);
    add_ce(&h, &mut items, "ci_neg", i32_t, e_neg);
    add_ce(&h, &mut items, "ci_bnot", i32_t, e_bnot);
    add_ce(&h, &mut items, "ci_cbool", i32_t, e_cbool);
    add_ce(&h, &mut items, "ci_cint2", i32_t, e_cint2);

    // Logical && / || in eval_const_arith_int_guarded (all 4 truth paths + short-circuit)
    let f0 = h.flt("0.0");
    let f25 = h.flt("2.5");
    let a_tt = h.bin(BinaryOp::LogicalAnd, f15, f25);
    let a_ft = h.bin(BinaryOp::LogicalAnd, f0, f25);
    let o_tf = h.bin(BinaryOp::LogicalOr, f15, f0);
    let o_ft = h.bin(BinaryOp::LogicalOr, f0, f25);
    add_ce(&h, &mut items, "ci_att", i32_t, a_tt);
    add_ce(&h, &mut items, "ci_aft", i32_t, a_ft);
    add_ce(&h, &mut items, "ci_otf", i32_t, o_tf);
    add_ce(&h, &mut items, "ci_oft", i32_t, o_ft);

    // Float comparisons (all 6 ops x 32/64/128) + int comparison of arith-int + binary arith-int
    let f15f = h.flt("1.5f");
    let f25f = h.flt("2.5f");
    let f15l = h.flt("1.5L");
    let f25l = h.flt("2.5L");
    for (idx, op) in [
        BinaryOp::Eq,
        BinaryOp::Ne,
        BinaryOp::Lt,
        BinaryOp::Le,
        BinaryOp::Gt,
        BinaryOp::Ge,
    ]
    .into_iter()
    .enumerate()
    {
        let c32 = h.bin(op, f15f, f25f);
        let c64 = h.bin(op, f15, f25);
        let c128 = h.bin(op, f15l, f25l);
        add_ce(&h, &mut items, &format!("cmp32_{idx}"), i32_t, c32);
        add_ce(&h, &mut items, &format!("cmp64_{idx}"), i32_t, c64);
        add_ce(&h, &mut items, &format!("cmp128_{idx}"), i32_t, c128);
    }
    let c_int_cmp = h.bin(BinaryOp::Lt, c_i15, e_plus);
    let c_int_add = h.bin(BinaryOp::Add, c_i15, e_plus);
    let c_mixed_f = h.bin(BinaryOp::Eq, f15, c_i15);
    add_ce(&h, &mut items, "ci_icmp", i32_t, c_int_cmp);
    add_ce(&h, &mut items, "ci_iadd", i32_t, c_int_add);
    add_ce(&h, &mut items, "ci_mxf", i32_t, c_mixed_f);

    // Ternary in eval_const_arith_int_guarded (true, false, untaken non-const)
    let rt_ref = h.name("g_rt");
    let t_t = h.ternary(f15, c_i15, e_neg);
    let t_f = h.ternary(f0, c_i15, e_neg);
    let t_nc = h.ternary(f15, c_i15, rt_ref);
    add_ce(&h, &mut items, "ci_tt", i32_t, t_t);
    add_ce(&h, &mut items, "ci_tf", i32_t, t_f);
    add_ce(&h, &mut items, "ci_tnc", i32_t, t_nc);

    // File-scope CompoundLiterals in eval_const_arith_int_guarded (bool/int/float/struct x empty/expr/nonscalar)
    let cl_b_e = h.clit(bool_t, HirInit::List(vec![]));
    let cl_b_x = h.clit(bool_t, HirInit::Expr(f15));
    let cl_b_ns = h.clit(
        bool_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f0),
            },
        ]),
    );
    let cl_i_e = h.clit(i32_t, HirInit::List(vec![]));
    let cl_i_x = h.clit(i32_t, HirInit::Expr(f15));
    let cl_i_ns = h.clit(
        i32_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f0),
            },
        ]),
    );
    let cl_f64_x = h.clit(f64_t, HirInit::Expr(f15));
    // Add 0 + cl so eval_const_arith_int_guarded handles cl directly
    let cl_b_e_plus = h.bin(BinaryOp::Add, cl_b_e, c_i15);
    let cl_b_x_plus = h.bin(BinaryOp::Add, cl_b_x, c_i15);
    let cl_b_ns_plus = h.bin(BinaryOp::Add, cl_b_ns, c_i15);
    let cl_i_e_plus = h.bin(BinaryOp::Add, cl_i_e, c_i15);
    let cl_i_x_plus = h.bin(BinaryOp::Add, cl_i_x, c_i15);
    let cl_i_ns_plus = h.bin(BinaryOp::Add, cl_i_ns, c_i15);
    let cl_f_as_int = h.cast(i32_t, cl_f64_x);
    add_ce(&h, &mut items, "cl_be", i32_t, cl_b_e_plus);
    add_ce(&h, &mut items, "cl_bx", i32_t, cl_b_x_plus);
    add_ce(&h, &mut items, "cl_bns", i32_t, cl_b_ns_plus);
    add_ce(&h, &mut items, "cl_ie", i32_t, cl_i_e_plus);
    add_ce(&h, &mut items, "cl_ix", i32_t, cl_i_x_plus);
    add_ce(&h, &mut items, "cl_ins", i32_t, cl_i_ns_plus);
    add_ce(&h, &mut items, "cl_fi", i32_t, cl_f_as_int);

    // Float unary + / - for f32, f64, f128
    let p32 = h.un(UnaryOp::Plus, f15f);
    let n32 = h.un(UnaryOp::Neg, f15f);
    let n128 = h.un(UnaryOp::Neg, f15l);
    add_ce(&h, &mut items, "fu_p32", f32_t, p32);
    add_ce(&h, &mut items, "fu_n32", f32_t, n32);
    add_ce(&h, &mut items, "fu_n128", f128_t, n128);

    // Float binary +, -, *, / for f32, f64, f128, including div-by-zero, overflow, NaN in strict & non-strict
    let f0f = h.flt("0.0f");
    let f0l = h.flt("0.0L");
    let huge_f32 = h.flt("1e38f");
    let huge_f64 = h.flt("1e308");
    let huge_f128 = h.flt("1e4932L");
    for (idx, op) in [BinaryOp::Add, BinaryOp::Sub, BinaryOp::Mul, BinaryOp::Div]
        .into_iter()
        .enumerate()
    {
        let b32 = h.bin(op, f15f, f25f);
        let b64 = h.bin(op, f15, f25);
        let b128 = h.bin(op, f15l, f25l);
        add_ce(&h, &mut items, &format!("fb32_{idx}"), f32_t, b32);
        add_ce(&h, &mut items, &format!("fb64_{idx}"), f64_t, b64);
        add_ce(&h, &mut items, &format!("fb128_{idx}"), f128_t, b128);
    }
    let div0_32 = h.bin(BinaryOp::Div, f15f, f0f);
    let div0_64 = h.bin(BinaryOp::Div, f15, f0);
    let div0_128 = h.bin(BinaryOp::Div, f15l, f0l);
    let ovf_32 = h.bin(BinaryOp::Mul, huge_f32, huge_f32);
    let ovf_64 = h.bin(BinaryOp::Mul, huge_f64, huge_f64);
    let ovf_128 = h.bin(BinaryOp::Mul, huge_f128, huge_f128);
    let nan_32 = h.bin(BinaryOp::Div, f0f, f0f);
    let nan_128 = h.bin(BinaryOp::Div, f0l, f0l);
    let inf_f64 = h.bin(BinaryOp::Div, f15, f0);
    let inf_add_f64 = h.bin(BinaryOp::Add, inf_f64, f15);
    add_ce(&h, &mut items, "f_d0_32", f32_t, div0_32);
    add_ce(&h, &mut items, "f_d0_64", f64_t, div0_64);
    add_ce(&h, &mut items, "f_d0_128", f128_t, div0_128);
    add_ce(&h, &mut items, "f_ov_32", f32_t, ovf_32);
    add_ce(&h, &mut items, "f_ov_64", f64_t, ovf_64);
    add_ce(&h, &mut items, "f_ov_128", f128_t, ovf_128);
    add_ce(&h, &mut items, "f_nan_32", f32_t, nan_32);
    add_ce(&h, &mut items, "f_nan_128", f128_t, nan_128);
    // Non-strict (static, non-constexpr) float overflow & div0 -> exercises strict=false!
    add_st(&h, &mut items, "st_d0_32", i32_t, h.cast(i32_t, div0_32));
    add_st(&h, &mut items, "st_d0_64", i32_t, h.cast(i32_t, div0_64));
    add_st(&h, &mut items, "st_d0_128", i32_t, h.cast(i32_t, div0_128));
    add_st(&h, &mut items, "st_ov_32", i32_t, h.cast(i32_t, ovf_32));
    add_st(&h, &mut items, "st_ov_128", i32_t, h.cast(i32_t, ovf_128));
    add_st(
        &h,
        &mut items,
        "st_inf_add",
        i32_t,
        h.cast(i32_t, inf_add_f64),
    );
    // Non-strict narrowing conversions (f64->f32, f128->f32, f128->f64, int->f32/f64/f128)
    let int7 = h.int(7);
    let c_32_64 = h.cast(f32_t, f15);
    let c_32_128_ok = h.cast(f32_t, f15l);
    let c_32_128_ovf = h.cast(f32_t, huge_f128);
    let c_64_32 = h.cast(f64_t, f15f);
    let c_64_128_ok = h.cast(f64_t, f15l);
    let c_64_128_ovf = h.cast(f64_t, huge_f128);
    let c_128_32 = h.cast(f128_t, f15f);
    let c_128_64 = h.cast(f128_t, f15);
    let c_32_int = h.cast(f32_t, int7);
    let c_64_int = h.cast(f64_t, int7);
    let c_128_int = h.cast(f128_t, int7);
    let c_32_ovf_st = h.cast(f32_t, huge_f64);
    add_ce(&h, &mut items, "c32_64", f32_t, c_32_64);
    add_ce(&h, &mut items, "c32_128", f32_t, c_32_128_ok);
    add_ce(&h, &mut items, "c32_128_ov", f32_t, c_32_128_ovf);
    add_ce(&h, &mut items, "c64_32", f64_t, c_64_32);
    add_ce(&h, &mut items, "c64_128", f64_t, c_64_128_ok);
    add_ce(&h, &mut items, "c64_128_ov", f64_t, c_64_128_ovf);
    add_ce(&h, &mut items, "c128_32", f128_t, c_128_32);
    add_ce(&h, &mut items, "c128_64", f128_t, c_128_64);
    add_ce(&h, &mut items, "c32_i", f32_t, c_32_int);
    add_ce(&h, &mut items, "c64_i", f64_t, c_64_int);
    add_ce(&h, &mut items, "c128_i", f128_t, c_128_int);
    add_st(&h, &mut items, "st_c32_ov", f32_t, c_32_ovf_st);
    add_st(
        &h,
        &mut items,
        "st_c32_128ov",
        i32_t,
        h.cast(i32_t, c_32_128_ovf),
    );
    add_st(
        &h,
        &mut items,
        "st_c64_128ov",
        i32_t,
        h.cast(i32_t, c_64_128_ovf),
    );

    // Float compound literals (32/64/128 x Empty/Expr/NonScalar) & float ternaries (32/64/128 + non-const untaken)
    let cl_f32_e = h.clit(f32_t, HirInit::List(vec![]));
    let cl_f32_x = h.clit(f32_t, HirInit::Expr(f15f));
    let cl_f64_e = h.clit(f64_t, HirInit::List(vec![]));
    let cl_f128_e = h.clit(f128_t, HirInit::List(vec![]));
    let cl_f128_x = h.clit(f128_t, HirInit::Expr(f15l));
    let cl_f64_ns = h.clit(
        f64_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f25),
            },
        ]),
    );
    add_ce(&h, &mut items, "clf32e", f32_t, cl_f32_e);
    add_ce(&h, &mut items, "clf32x", f32_t, cl_f32_x);
    add_ce(&h, &mut items, "clf64e", f64_t, cl_f64_e);
    add_ce(&h, &mut items, "clf128e", f128_t, cl_f128_e);
    add_ce(&h, &mut items, "clf128x", f128_t, cl_f128_x);
    add_ce(&h, &mut items, "clf64ns", f64_t, cl_f64_ns);

    let one = h.int(1);
    let zero = h.int(0);
    let tf32 = h.ternary(one, f15f, f25f);
    let tf64 = h.ternary(zero, f15, f25);
    let tf128 = h.ternary(one, f15l, f25l);
    let tf_bad_un = h.ternary(one, f15, rt_ref);
    add_ce(&h, &mut items, "tf32", f32_t, tf32);
    add_ce(&h, &mut items, "tf64", f64_t, tf64);
    add_ce(&h, &mut items, "tf128", f128_t, tf128);
    add_ce(&h, &mut items, "tfbad", f64_t, tf_bad_un);

    // cast_const_float_to_int & cast_const_f128_to_int full matrix:
    // f64 -> enum (finite & inf), f64 -> unsigned
    // f128 -> enum, signed (+, -, frac<1, overflow+, overflow-, exp in 113..128, exp>=128, inf),
    //         unsigned (+, -0.5, -2.0, overflow)
    let f_e_ok = h.cast(e_t, f15);
    let f_e_inf = h.cast(e_t, div0_64);
    let f_u_ok = h.cast(u32_t, f15);
    let f128_e = h.cast(e_t, f15l);
    let f128_small = h.flt("0.5L");
    let f128_neg_small = h.flt("-0.5L");
    let f128_neg2 = h.flt("-2.5L");
    let f128_exp115 = h.flt("1e35L");
    let f128_exp200 = h.flt("1e60L");
    let f128_neg_big = h.flt("-1e20L");
    let f128_pos_big = h.flt("1e20L");
    add_ce(&h, &mut items, "c_f_e", e_t, f_e_ok);
    add_st(&h, &mut items, "c_f_e_inf", e_t, f_e_inf);
    add_ce(&h, &mut items, "c_f_u", u32_t, f_u_ok);
    add_ce(&h, &mut items, "c128_e", e_t, f128_e);
    add_ce(&h, &mut items, "c128_s_ok", i32_t, h.cast(i32_t, f15l));
    add_ce(
        &h,
        &mut items,
        "c128_s_sm",
        i32_t,
        h.cast(i32_t, f128_small),
    );
    add_ce(
        &h,
        &mut items,
        "c128_s_neg",
        i32_t,
        h.cast(i32_t, f128_neg2),
    );
    add_st(
        &h,
        &mut items,
        "c128_s_nbig",
        i32_t,
        h.cast(i32_t, f128_neg_big),
    );
    add_st(
        &h,
        &mut items,
        "c128_s_pbig",
        i32_t,
        h.cast(i32_t, f128_pos_big),
    );
    add_st(
        &h,
        &mut items,
        "c128_s_e115",
        i32_t,
        h.cast(i32_t, f128_exp115),
    );
    add_st(
        &h,
        &mut items,
        "c128_s_e200",
        i32_t,
        h.cast(i32_t, f128_exp200),
    );
    add_ce(&h, &mut items, "c128_u_ok", u32_t, h.cast(u32_t, f15l));
    add_ce(
        &h,
        &mut items,
        "c128_u_nsm",
        u32_t,
        h.cast(u32_t, f128_neg_small),
    );
    add_st(
        &h,
        &mut items,
        "c128_u_neg",
        u32_t,
        h.cast(u32_t, f128_neg2),
    );
    add_st(
        &h,
        &mut items,
        "c128_u_big",
        u32_t,
        h.cast(u32_t, f128_pos_big),
    );
    add_ce(&h, &mut items, "c128_bool", bool_t, h.cast(bool_t, f15l));

    // Invalid binary op on float (Rem) -> hits `_ => None` in eval_const_float_mode
    let bad_f32_rem = h.bin(BinaryOp::Rem, f15f, f25f);
    let bad_f64_rem = h.bin(BinaryOp::Rem, f15, f25);
    let bad_f128_rem = h.bin(BinaryOp::Rem, f15l, f25l);
    add_ce(&h, &mut items, "bad_r32", f32_t, bad_f32_rem);
    add_ce(&h, &mut items, "bad_r64", f64_t, bad_f64_rem);
    add_ce(&h, &mut items, "bad_r128", f128_t, bad_f128_rem);
    let _ = void_t;

    let _res = h.resolve_items(items);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers addr carry, ptr-cast const int, constexpr struct/bitfield/array init lists"
)]
fn region4_addr_carry_ptr_cast_and_const_init_lists() {
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let i8_t = h.i8();
    let bool_t = h.bool_t();
    let f32_t = h.f32();
    let f64_t = h.f64();
    let f128_t = h.f128();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let ptr_i32 = h.ptr(i32_t);
    let arr2_i32 = h.arr(i32_t, Some(2));
    let arr_u_i32 = h.arr(i32_t, None);

    let e_def = h.enum_def(Some("IE"), vec![("IE0", None), ("IE1", None)]);
    let e_t = h.tag(TagKind::Enum, Some("IE"));

    let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
    let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
    let f_fn = h.func("ff", vec![], void_t, false, DeclFlags::default(), None);
    let g1_ref = h.name("g1");
    let g2_ref = h.name("g2");
    let ff_ref = h.name("ff");
    let addr_g1 = h.un(UnaryOp::AddressOf, g1_ref);
    let addr_g2 = h.un(UnaryOp::AddressOf, g2_ref);
    let addr_ff = h.un(UnaryOp::AddressOf, ff_ref);

    // AddrCarry::join via binary (both sides carry) and ternary (non-const cond, object + func + none)
    let sub_ptrs = h.bin(BinaryOp::Sub, addr_g1, addr_g2);
    let st_sub = h.var(
        "st_sub",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(sub_ptrs)),
    );
    let tern_oo = h.ternary(g1_ref, addr_g1, addr_g2);
    let tern_of = h.ternary(g1_ref, addr_g1, addr_ff);
    let tern_on = h.ternary(g1_ref, addr_g1, h.n(HirNode::Nullptr));
    let tern_fn = h.ternary(g1_ref, addr_ff, h.n(HirNode::Nullptr));
    let st_too = h.var(
        "st_too",
        ptr_void,
        DeclFlags::default(),
        Some(HirInit::Expr(tern_oo)),
    );
    let st_tof = h.var(
        "st_tof",
        ptr_void,
        DeclFlags::default(),
        Some(HirInit::Expr(tern_of)),
    );
    let st_ton = h.var(
        "st_ton",
        ptr_void,
        DeclFlags::default(),
        Some(HirInit::Expr(tern_on)),
    );
    let st_tfn = h.var(
        "st_tfn",
        ptr_void,
        DeclFlags::default(),
        Some(HirInit::Expr(tern_fn)),
    );

    // File-scope CL array (AddrCarry::OBJECT) & empty ptr CL (AddrCarry::NONE)
    let one = h.int(1);
    let zero = h.int(0);
    let cl_arr = h.clit(
        arr2_i32,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let cl_ptr_e = h.clit(ptr_void, HirInit::List(vec![]));
    let st_cla = h.var(
        "st_cla",
        ptr_i32,
        DeclFlags::default(),
        Some(HirInit::Expr(cl_arr)),
    );
    let st_clpe = h.var(
        "st_clpe",
        ptr_void,
        DeclFlags::default(),
        Some(HirInit::Expr(cl_ptr_e)),
    );

    // is_const_int_via_ptr_cast_guarded full coverage:
    let p0 = h.cast(ptr_void, zero);
    let cl_p0_e = h.clit(ptr_void, HirInit::List(vec![]));
    let cl_p0_x = h.clit(ptr_void, HirInit::Expr(p0));
    let cl_p0_ns = h.clit(
        ptr_void,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p0),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p0),
            },
        ]),
    );
    let f15 = h.flt("1.5");
    let t_p0_t = h.ternary(one, p0, p0);
    let t_p0_f = h.ternary(zero, p0, p0);
    let t_p0_flt = h.ternary(f15, p0, p0);
    let t_p0_nc = h.ternary(g1_ref, p0, p0);
    let t_p0_badun = h.ternary(one, p0, g1_ref);
    let t_p0_nonnull = h.ternary(one, addr_g1, p0);
    let cast_dbl_p0 = h.cast(f64_t, p0);
    let p_int_via = h.cast(i32_t, p0);
    let p_int_via2 = h.cast(i32_t, p_int_via);
    let st_pc1 = h.var(
        "st_pc1",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, p0))),
    );
    let st_pc2 = h.var(
        "st_pc2",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, cl_p0_e))),
    );
    let st_pc3 = h.var(
        "st_pc3",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, cl_p0_x))),
    );
    let st_pc4 = h.var(
        "st_pc4",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, cl_p0_ns))),
    );
    let st_pc5 = h.var(
        "st_pc5",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_t))),
    );
    let st_pc6 = h.var(
        "st_pc6",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_f))),
    );
    let st_pc7 = h.var(
        "st_pc7",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_flt))),
    );
    let st_pc8 = h.var(
        "st_pc8",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_nc))),
    );
    let st_pc9 = h.var(
        "st_pc9",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_badun))),
    );
    let st_pc10 = h.var(
        "st_pc10",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, t_p0_nonnull))),
    );
    let st_pc11 = h.var(
        "st_pc11",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.cast(i32_t, cast_dbl_p0))),
    );
    let st_pc12 = h.var(
        "st_pc12",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(p_int_via2)),
    );
    // Direct int initialized from ptr-like without cast (exercises L5285-5290)
    let st_pc13 = h.var(
        "st_pc13",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(p0)),
    );
    let st_pc14 = h.var(
        "st_pc14",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h.n(HirNode::Nullptr))),
    );

    // Constexpr struct with bool, int, enum, signed/unsigned/enum bit-fields (covers int_fits_bit_width!),
    // f32, f64, f128, nested struct (shared CL for memo!), and union with anonymous struct
    let w3 = h.int(3);
    let f_b = h.field(Some("b"), bool_t, None);
    let f_i = h.field(Some("i"), i8_t, None);
    let f_sb = h.field(Some("sb"), i32_t, Some(w3));
    let f_ub = h.field(Some("ub"), u32_t, Some(w3));
    let f_eb = h.field(Some("eb"), e_t, Some(w3));
    let f_f32 = h.field(Some("f32v"), f32_t, None);
    let f_f64 = h.field(Some("f64v"), f64_t, None);
    let f_f128 = h.field(Some("f128v"), f128_t, None);
    let s_bf = h.record(
        RecordKind::Struct,
        Some("SBf"),
        vec![f_b, f_i, f_sb, f_ub, f_eb, f_f32, f_f64, f_f128],
    );
    let s_bf_t = h.tag(TagKind::Struct, Some("SBf"));

    // Valid constexpr SBf (covers int_fits_bit_width signed/unsigned/enum true)
    let neg4 = h.int(-4);
    let seven = h.int(7);
    let f15f = h.flt("1.5f");
    let f15l = h.flt("1.5L");
    let ce_sbf_ok = h.var(
        "ce_sbf_ok",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(neg4),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(seven),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15f),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15l),
            },
        ])),
    );
    // Invalid constexpr SBf cases: bool from float, int from float, int non-const, int out-of-range,
    // signed bitfield overflow (4), unsigned bitfield overflow (8), unsigned bitfield neg (-1),
    // float from addr, float from ptr, float non-const, excess elements
    let four = h.int(4);
    let eight = h.int(8);
    let neg1 = h.int(-1);
    let two00 = h.int(200);
    let ce_sbf_b1 = h.var(
        "ce_sbf_b1",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(f15),
            },
        ])),
    );
    let ce_sbf_b2 = h.var(
        "ce_sbf_b2",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(g1_ref),
            },
        ])),
    );
    let ce_sbf_b3 = h.var(
        "ce_sbf_b3",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(two00),
            },
        ])),
    );
    let ce_sbf_b4 = h.var(
        "ce_sbf_b4",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(four),
            },
        ])),
    );
    let ce_sbf_b5 = h.var(
        "ce_sbf_b5",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(eight),
            },
        ])),
    );
    let ce_sbf_b6 = h.var(
        "ce_sbf_b6",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(neg1),
            },
        ])),
    );
    let ce_sbf_b7 = h.var(
        "ce_sbf_b7",
        s_bf_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(addr_g1),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p0),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(g1_ref),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );

    // Constexpr struct containing another struct initialized from same CL twice (memo hit!), wrong record, non-CL
    let f_x = h.field(Some("x"), i32_t, None);
    let s_sm = h.record(RecordKind::Struct, Some("SSm"), vec![f_x]);
    let s_sm_t = h.tag(TagKind::Struct, Some("SSm"));
    let f_y = h.field(Some("y"), i32_t, None);
    let s_oth = h.record(RecordKind::Struct, Some("SOth"), vec![f_y]);
    let s_oth_t = h.tag(TagKind::Struct, Some("SOth"));
    let f_p1 = h.field(Some("p1"), s_sm_t, None);
    let f_p2 = h.field(Some("p2"), s_sm_t, None);
    let s_pair = h.record(RecordKind::Struct, Some("SP2"), vec![f_p1, f_p2]);
    let s_pair_t = h.tag(TagKind::Struct, Some("SP2"));
    let cl_sm = h.clit(
        s_sm_t,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let cl_oth = h.clit(
        s_oth_t,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let st_pair_memo = h.var(
        "st_pair_memo",
        s_pair_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(cl_sm),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(cl_sm),
            },
        ])),
    );
    let st_pair_bad = h.var(
        "st_pair_bad",
        s_pair_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(cl_oth),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let g_sm = h.var("g_sm", s_sm_t, DeclFlags::default(), None);
    let g_sm_ref = h.name("g_sm");
    let st_noncl_rec = h.var(
        "st_noncl_rec",
        s_sm_t,
        DeclFlags::default(),
        Some(HirInit::Expr(g_sm_ref)),
    );

    // Designator edge cases in static/constexpr init lists:
    // negative idx, out-of-bounds idx, u64::MAX on unsized array, incomplete struct,
    // union with anonymous struct designated init, excess elements in constexpr array & scalar
    let idx_neg = h.int(-1);
    let idx_oob = h.int(10);
    let idx_umax = h.int_typed(
        i128::from(u64::MAX),
        false,
        IntWidth::W64,
        IntRank::LongLong,
    );
    let st_des_bad = h.var(
        "st_des_bad",
        arr2_i32,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Index(idx_neg)],
                value: HirInit::Expr(g1_ref),
            },
            InitEntry {
                designators: vec![Designator::Index(idx_oob)],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let st_des_umax = h.var(
        "st_des_umax",
        arr_u_i32,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(idx_umax)],
            value: HirInit::Expr(one),
        }])),
    );
    let ce_arr_excess = h.var(
        "ce_arr_excess",
        arr2_i32,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let ce_scalar_excess = h.var(
        "ce_scalar_excess",
        i32_t,
        flags_constexpr(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    // Incomplete record in static init list
    let inc_r_t = h.tag(TagKind::Struct, Some("IncStaticRec"));
    let x_sym = h.sym("x");
    let st_inc_r = h.var(
        "st_inc_r",
        inc_r_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(x_sym)],
            value: HirInit::Expr(g1_ref),
        }])),
    );
    // Union with anonymous struct designated init (valid & failing inner)
    let f_ak = h.field(Some("ak"), i32_t, None);
    let anon_in_u = h.record(RecordKind::Struct, None, vec![f_ak]);
    let anon_in_u_t = h.tag(TagKind::Struct, None);
    let f_au = h.field(None, anon_in_u_t, None);
    let f_u2 = h.field(Some("u2"), i32_t, None);
    let u_anon = h.record(RecordKind::Union, Some("UAnon"), vec![f_au, f_u2]);
    let u_anon_t = h.tag(TagKind::Union, Some("UAnon"));
    let ak_sym = h.sym("ak");
    let u2_sym = h.sym("u2");
    let st_ua_ok = h.var(
        "st_ua_ok",
        u_anon_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(ak_sym)],
            value: HirInit::Expr(one),
        }])),
    );
    let st_ua_bad = h.var(
        "st_ua_bad",
        u_anon_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(ak_sym)],
            value: HirInit::Expr(g1_ref),
        }])),
    );
    let st_ua_bad2 = h.var(
        "st_ua_bad2",
        u_anon_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(u2_sym)],
            value: HirInit::Expr(g1_ref),
        }])),
    );
    let bad_f_sym = h.sym("no_such_field");
    let st_ua_badf = h.var(
        "st_ua_badf",
        u_anon_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(bad_f_sym)],
            value: HirInit::Expr(g1_ref),
        }])),
    );

    // Block-scope static struct initialized with block-scope CL (`self.func.is_some()` -> false)
    let cl_sm_blk = h.clit(
        s_sm_t,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let blk_st_rec = h.var(
        "blk_st_rec",
        s_sm_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(cl_sm_blk)),
    );
    let fbody = h.block(vec![blk_st_rec]);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(fbody),
    );

    // Shared ptr init expr in array to hit const_ptr_init_memo + unevaluated ptr ternary
    let p_tern_nc = h.ternary(g1_ref, addr_g1, p0);
    let ptr_arr = h.arr(ptr_void, Some(3));
    let st_parr = h.var(
        "st_parr",
        ptr_arr,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p_tern_nc),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p_tern_nc),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(p0),
            },
        ])),
    );

    let _res = h.resolve_items(vec![
        e_def,
        g1,
        g2,
        f_fn,
        st_sub,
        st_too,
        st_tof,
        st_ton,
        st_tfn,
        st_cla,
        st_clpe,
        st_pc1,
        st_pc2,
        st_pc3,
        st_pc4,
        st_pc5,
        st_pc6,
        st_pc7,
        st_pc8,
        st_pc9,
        st_pc10,
        st_pc11,
        st_pc12,
        st_pc13,
        st_pc14,
        s_bf,
        ce_sbf_ok,
        ce_sbf_b1,
        ce_sbf_b2,
        ce_sbf_b3,
        ce_sbf_b4,
        ce_sbf_b5,
        ce_sbf_b6,
        ce_sbf_b7,
        s_sm,
        s_oth,
        s_pair,
        st_pair_memo,
        st_pair_bad,
        g_sm,
        st_noncl_rec,
        st_des_bad,
        st_des_umax,
        ce_arr_excess,
        ce_scalar_excess,
        st_inc_r,
        anon_in_u,
        u_anon,
        st_ua_ok,
        st_ua_bad,
        st_ua_bad2,
        st_ua_badf,
        st_parr,
        main_f,
    ]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers eval_const_bool, ptr cmp, static addr/base, const_expr_mode, and decay helpers"
)]
fn region5_const_bool_ptr_cmp_static_addr_and_const_expr() {
    // Run with LP64 layout first to exercise layout-enabled pointer comparisons, offsets, shifts, etc.
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let bool_t = h.bool_t();
    let f64_t = h.f64();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let ptr_i32 = h.ptr(i32_t);
    let arr4_i32 = h.arr(i32_t, Some(4));

    let e_def = h.enum_def(Some("E5"), vec![("E5A", None), ("E5B", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E5"));
    let inc_e_t = h.tag(TagKind::Enum, Some("IncE5"));

    let f_ak = h.field(Some("ak"), i32_t, None);
    let anon_s = h.record(RecordKind::Struct, None, vec![f_ak]);
    let anon_s_t = h.tag(TagKind::Struct, None);
    let w3 = h.int(3);
    let f_anon = h.field(None, anon_s_t, None);
    let f_bf = h.field(Some("bf"), i32_t, Some(w3));
    let f_arr = h.field(Some("arr"), arr4_i32, None);
    let arr_u = h.arr(i32_t, None);
    let f_fam = h.field(Some("fam"), arr_u, None);
    let s5 = h.record(
        RecordKind::Struct,
        Some("S5"),
        vec![f_anon, f_bf, f_arr, f_fam],
    );
    let s5_t = h.tag(TagKind::Struct, Some("S5"));

    let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
    let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
    let garr = h.var("garr", arr4_i32, DeclFlags::default(), None);
    let g_tls_arr = h.var("gtls", arr4_i32, flags_tls(None), None);
    let g_s5 = h.var("gs5", s5_t, DeclFlags::default(), None);
    let g_e5 = h.var("ge5", e_t, DeclFlags::default(), None);
    let g_ince = h.var("gince", inc_e_t, flags_storage(StorageClass::Extern), None);
    let fn5 = h.func("fn5", vec![], void_t, false, DeclFlags::default(), None);

    let g1_ref = h.name("g1");
    let g2_ref = h.name("g2");
    let garr_ref = h.name("garr");
    let gtls_ref = h.name("gtls");
    let gs5_ref = h.name("gs5");
    let ge5_ref = h.name("ge5");
    let gince_ref = h.name("gince");
    let fn5_ref = h.name("fn5");
    let addr_g1 = h.un(UnaryOp::AddressOf, g1_ref);
    let addr_g2 = h.un(UnaryOp::AddressOf, g2_ref);
    let addr_fn5 = h.un(UnaryOp::AddressOf, fn5_ref);
    let addr_garr = h.un(UnaryOp::AddressOf, garr_ref);
    let addr_ge5 = h.un(UnaryOp::AddressOf, ge5_ref);
    let addr_gince = h.un(UnaryOp::AddressOf, gince_ref);
    let deref_fn5 = h.un(UnaryOp::Deref, addr_fn5);
    let deref_arr = h.un(UnaryOp::Deref, addr_garr);
    let np = h.n(HirNode::Nullptr);
    let str5 = h.str_lit("abc", StringEncoding::Narrow);
    let zero = h.int(0);
    let one = h.int(1);
    let two = h.int(2);
    let f15 = h.flt("1.5");
    let f0 = h.flt("0.0");

    let mut items = vec![
        e_def, anon_s, s5, g1, g2, garr, g_tls_arr, g_s5, g_e5, g_ince, fn5,
    ];
    let add_ce = |h: &H, items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(name, ty, flags_constexpr(), Some(HirInit::Expr(e))));
    };
    let add_st = |h: &H, items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(
            name,
            ty,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(e)),
        ));
    };

    // Constexpr pointers: null, object, function
    add_ce(&h, &mut items, "cp_null", ptr_void, np);
    add_ce(&h, &mut items, "cp_obj", ptr_i32, addr_g1);
    let fn_t = h.fn_ty(vec![], void_t, false);
    let fn_ptr_t = h.ptr(fn_t);
    add_ce(&h, &mut items, "cp_fn", fn_ptr_t, fn5_ref);

    // eval_const_bool_guarded via constexpr bool:
    // string literal, cp_null, cp_obj, fn5, gtls_arr, *&fn5, *&garr, !&g1, CLs (array/bool/ptr/int/struct),
    // casts (bool/ptr-nonnull/ptr-int1/int/struct), &&, ||, ptr cmps, arith-int cmp & expr
    let cp_null_r = h.name("cp_null");
    let cp_obj_r = h.name("cp_obj");
    add_ce(&h, &mut items, "b_str", bool_t, str5);
    add_ce(&h, &mut items, "b_cpn", bool_t, cp_null_r);
    add_ce(&h, &mut items, "b_cpo", bool_t, cp_obj_r);
    add_ce(&h, &mut items, "b_fn", bool_t, fn5_ref);
    add_ce(&h, &mut items, "b_tls", bool_t, gtls_ref);
    add_ce(&h, &mut items, "b_dfn", bool_t, deref_fn5);
    add_ce(&h, &mut items, "b_darr", bool_t, deref_arr);
    add_ce(
        &h,
        &mut items,
        "b_notp",
        bool_t,
        h.un(UnaryOp::Not, addr_g1),
    );
    add_ce(&h, &mut items, "b_notz", bool_t, h.un(UnaryOp::Not, zero));
    add_ce(&h, &mut items, "b_notf", bool_t, h.un(UnaryOp::Not, f15));

    // File-scope CLs in eval_const_bool_guarded
    let cl_a = h.clit(
        arr4_i32,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let cl_be = h.clit(bool_t, HirInit::List(vec![]));
    let cl_bx = h.clit(bool_t, HirInit::Expr(addr_g1));
    let cl_bns = h.clit(
        bool_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ]),
    );
    let cl_pe = h.clit(ptr_void, HirInit::List(vec![]));
    let cl_pz = h.clit(ptr_void, HirInit::Expr(zero));
    let cl_pnp = h.clit(ptr_void, HirInit::Expr(np));
    let cl_pg = h.clit(ptr_void, HirInit::Expr(addr_g1));
    let cl_p1 = h.clit(ptr_void, HirInit::Expr(one));
    let cl_pns = h.clit(
        ptr_void,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(np),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(np),
            },
        ]),
    );
    add_ce(&h, &mut items, "b_cla", bool_t, cl_a);
    add_ce(&h, &mut items, "b_clbe", bool_t, cl_be);
    add_ce(&h, &mut items, "b_clbx", bool_t, cl_bx);
    add_ce(&h, &mut items, "b_clbns", bool_t, cl_bns);
    add_ce(&h, &mut items, "b_clpe", bool_t, cl_pe);
    add_ce(&h, &mut items, "b_clpz", bool_t, cl_pz);
    add_ce(&h, &mut items, "b_clpnp", bool_t, cl_pnp);
    add_ce(&h, &mut items, "b_clpg", bool_t, cl_pg);
    add_ce(&h, &mut items, "b_clp1", bool_t, cl_p1);
    add_ce(&h, &mut items, "b_clpns", bool_t, cl_pns);

    // Casts & logical ops & ternaries in eval_const_bool_guarded
    let c_b_p = h.cast(bool_t, addr_g1);
    let c_p_1 = h.cast(ptr_void, one);
    let c_i_f = h.cast(i32_t, f15);
    add_ce(&h, &mut items, "b_cbp", bool_t, c_b_p);
    add_ce(&h, &mut items, "b_cp1", bool_t, c_p_1);
    add_ce(&h, &mut items, "b_cif", bool_t, c_i_f);
    add_ce(
        &h,
        &mut items,
        "b_cif_add",
        bool_t,
        h.bin(BinaryOp::Add, c_i_f, one),
    );
    add_ce(
        &h,
        &mut items,
        "b_cif_eq",
        bool_t,
        h.bin(BinaryOp::Eq, c_i_f, one),
    );
    add_ce(
        &h,
        &mut items,
        "b_and_t",
        bool_t,
        h.bin(BinaryOp::LogicalAnd, addr_g1, addr_g2),
    );
    add_ce(
        &h,
        &mut items,
        "b_and_f",
        bool_t,
        h.bin(BinaryOp::LogicalAnd, np, addr_g1),
    );
    add_ce(
        &h,
        &mut items,
        "b_or_t",
        bool_t,
        h.bin(BinaryOp::LogicalOr, addr_g1, np),
    );
    add_ce(
        &h,
        &mut items,
        "b_or_f",
        bool_t,
        h.bin(BinaryOp::LogicalOr, np, addr_g1),
    );
    add_ce(
        &h,
        &mut items,
        "b_t_badun",
        bool_t,
        h.ternary(addr_g1, one, g1_ref),
    );

    // Pointer comparisons (eval_const_ptr_cmp + is_const_expr_mode_inner Eq/Ne/Lt/Le/Gt/Ge)
    let p_a0 = h.bin(BinaryOp::Add, garr_ref, zero);
    let p_a1 = h.bin(BinaryOp::Add, one, garr_ref); // int + ptr!
    let p_a2 = h.bin(BinaryOp::Add, garr_ref, c_i_f); // ptr + arith_int!
    add_ce(
        &h,
        &mut items,
        "pc_np_g_eq",
        bool_t,
        h.bin(BinaryOp::Eq, np, addr_g1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_np_g_ne",
        bool_t,
        h.bin(BinaryOp::Ne, np, addr_g1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_g_np_eq",
        bool_t,
        h.bin(BinaryOp::Eq, addr_g1, np),
    );
    add_ce(
        &h,
        &mut items,
        "pc_g_np_ne",
        bool_t,
        h.bin(BinaryOp::Ne, addr_g1, np),
    );
    add_ce(
        &h,
        &mut items,
        "pc_np_np",
        bool_t,
        h.bin(BinaryOp::Eq, np, np),
    );
    add_ce(
        &h,
        &mut items,
        "pc_fn_eq",
        bool_t,
        h.bin(BinaryOp::Eq, fn5_ref, fn5_ref),
    );
    add_ce(
        &h,
        &mut items,
        "pc_fn_ne",
        bool_t,
        h.bin(BinaryOp::Ne, fn5_ref, fn5_ref),
    );
    add_ce(
        &h,
        &mut items,
        "pc_g12_eq",
        bool_t,
        h.bin(BinaryOp::Eq, addr_g1, addr_g2),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_eq",
        bool_t,
        h.bin(BinaryOp::Eq, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_ne",
        bool_t,
        h.bin(BinaryOp::Ne, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_lt",
        bool_t,
        h.bin(BinaryOp::Lt, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_le",
        bool_t,
        h.bin(BinaryOp::Le, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_gt",
        bool_t,
        h.bin(BinaryOp::Gt, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a01_ge",
        bool_t,
        h.bin(BinaryOp::Ge, p_a0, p_a1),
    );
    add_ce(
        &h,
        &mut items,
        "pc_a02_lt",
        bool_t,
        h.bin(BinaryOp::Lt, p_a0, p_a2),
    );
    add_ce(
        &h,
        &mut items,
        "pc_fn_lt",
        bool_t,
        h.bin(BinaryOp::Lt, fn5_ref, fn5_ref),
    );
    add_ce(
        &h,
        &mut items,
        "pc_g12_lt",
        bool_t,
        h.bin(BinaryOp::Lt, addr_g1, addr_g2),
    );
    add_ce(
        &h,
        &mut items,
        "pc_bad_lt",
        bool_t,
        h.bin(BinaryOp::Lt, addr_g1, g1_ref),
    );

    // Static addr/lvalue addr: member_field_path (anon), bitfield, fam, array member, string index,
    // reversed index `1[garr]`, index with arith_int, deref of ptr, CL addr, enum/incomplete enum
    let m_ak = h.member(gs5_ref, "ak", false);
    let m_bf = h.member(gs5_ref, "bf", false);
    let m_arr = h.member(gs5_ref, "arr", false);
    let m_fam = h.member(gs5_ref, "fam", false);
    let addr_ak = h.un(UnaryOp::AddressOf, m_ak);
    let addr_bf = h.un(UnaryOp::AddressOf, m_bf);
    let addr_fam = h.un(UnaryOp::AddressOf, m_fam);
    let idx_rev = h.idx(one, garr_ref);
    let addr_rev = h.un(UnaryOp::AddressOf, idx_rev);
    let idx_f = h.idx(garr_ref, c_i_f);
    let addr_idxf = h.un(UnaryOp::AddressOf, idx_f);
    let idx_str = h.idx(str5, zero);
    let addr_str0 = h.un(UnaryOp::AddressOf, idx_str);
    let addr_str = h.un(UnaryOp::AddressOf, str5);
    let deref_g1 = h.un(UnaryOp::Deref, addr_g1);
    let addr_dg1 = h.un(UnaryOp::AddressOf, deref_g1);
    let idx_ptr = h.idx(cp_obj_r, zero);
    let addr_idxp = h.un(UnaryOp::AddressOf, idx_ptr);
    let addr_cla = h.un(UnaryOp::AddressOf, cl_a);
    let cl_p_g1 = h.clit(ptr_i32, HirInit::Expr(addr_g1));
    let ptr_c0 = h.cast(ptr_void, zero);
    let fn_plus0 = h.bin(BinaryOp::Add, fn5_ref, zero);
    add_ce(&h, &mut items, "sa_ak", ptr_i32, addr_ak);
    add_st(&h, &mut items, "sa_bf", ptr_void, addr_bf);
    add_ce(&h, &mut items, "sa_marr", ptr_i32, m_arr);
    add_ce(&h, &mut items, "sa_fam", ptr_void, addr_fam);
    add_ce(&h, &mut items, "sa_rev", ptr_i32, addr_rev);
    add_ce(&h, &mut items, "sa_idxf", ptr_i32, addr_idxf);
    add_ce(&h, &mut items, "sa_str0", ptr_void, addr_str0);
    add_st(&h, &mut items, "sa_str", ptr_void, addr_str);
    add_ce(&h, &mut items, "sa_dg1", ptr_i32, addr_dg1);
    add_ce(&h, &mut items, "sa_idxp", ptr_i32, addr_idxp);
    add_ce(&h, &mut items, "sa_cla", ptr_void, addr_cla);
    add_ce(&h, &mut items, "sa_clpg", ptr_void, cl_p_g1);
    add_ce(&h, &mut items, "sa_c0", ptr_void, ptr_c0);
    add_ce(&h, &mut items, "sa_ge5", ptr_void, addr_ge5);
    add_ce(&h, &mut items, "sa_gince", ptr_void, addr_gince);
    add_st(&h, &mut items, "sa_fn0", ptr_void, fn_plus0);
    add_ce(
        &h,
        &mut items,
        "sa_sb_same",
        ptr_void,
        h.ternary(g1_ref, addr_g1, addr_g1),
    );

    // is_const_expr_mode_inner: alignof(expr/bf/type), sizeof(expr/bf), self-ref constexpr,
    // neg overflow on arith-int, deref static decay (valid & null & untaken), short-circuit && / ||,
    // div/rem by 0 on arith-int, shift bad/neg/enum/bool, casts to enum/bool/void/overflow-float,
    // _Generic in const expr and static addr, untaken branches (evaluated = false)
    let ao_e = h.n(HirNode::AlignofExpr(g1_ref));
    let ao_bf = h.n(HirNode::AlignofExpr(m_bf));
    let ao_t = h.n(HirNode::AlignofType(i32_t));
    let so_e = h.n(HirNode::SizeofExpr(g1_ref));
    let so_bf = h.n(HirNode::SizeofExpr(m_bf));
    add_st(&h, &mut items, "ce_aoe", i32_t, ao_e);
    add_st(&h, &mut items, "ce_aobf", i32_t, ao_bf);
    add_st(&h, &mut items, "ce_aot", i32_t, ao_t);
    add_st(&h, &mut items, "ce_soe", i32_t, so_e);
    add_st(&h, &mut items, "ce_sobf", i32_t, so_bf);

    // Self-referencing constexpr
    let self_r = h.name("ce_self");
    add_ce(&h, &mut items, "ce_self", i32_t, self_r);

    // Negation overflow on arith-int (INT_MIN from float)
    let f_imin = h.flt("-2147483648.0");
    let ci_imin = h.cast(i32_t, f_imin);
    let neg_imin = h.un(UnaryOp::Neg, ci_imin);
    add_st(&h, &mut items, "st_neg_imin", i32_t, neg_imin);

    // Deref static decay: valid (*&garr, *&fn5), null (*(int(*)[4])0), untaken (0 ? *(int(*)[4])0 : garr)
    let ptr_arr4 = h.ptr(arr4_i32);
    let null_arr4 = h.cast(ptr_arr4, zero);
    let deref_null_arr = h.un(UnaryOp::Deref, null_arr4);
    let untaken_deref = h.ternary(zero, deref_null_arr, garr_ref);
    add_st(&h, &mut items, "st_da_ok", ptr_i32, deref_arr);
    add_st(&h, &mut items, "st_df_ok", fn_ptr_t, deref_fn5);
    add_st(&h, &mut items, "st_da_null", ptr_i32, deref_null_arr);
    add_st(&h, &mut items, "st_da_un", ptr_i32, untaken_deref);

    // Div/rem by 0 and shifts (bad count, neg lhs, enum, bool) in arith-int path
    let ci_0 = h.cast(i32_t, f0);
    let ci_neg1 = h.cast(i32_t, h.flt("-1.0"));
    let ci_40 = h.cast(i32_t, h.flt("40.0"));
    let ce_e5a = h.name("E5A");
    let b_true = h.n(HirNode::BoolLiteral(true));
    add_st(
        &h,
        &mut items,
        "st_div0_a",
        i32_t,
        h.bin(BinaryOp::Div, c_i_f, ci_0),
    );
    add_st(
        &h,
        &mut items,
        "st_shl_bad",
        i32_t,
        h.bin(BinaryOp::Shl, c_i_f, ci_40),
    );
    add_st(
        &h,
        &mut items,
        "st_shl_neg",
        i32_t,
        h.bin(BinaryOp::Shl, ci_neg1, c_i_f),
    );
    add_st(
        &h,
        &mut items,
        "st_shl_en",
        i32_t,
        h.bin(BinaryOp::Shl, ce_e5a, ci_40),
    );
    add_st(
        &h,
        &mut items,
        "st_shl_b",
        i32_t,
        h.bin(BinaryOp::Shl, b_true, ci_40),
    );
    add_st(
        &h,
        &mut items,
        "st_shl_u",
        u32_t,
        h.bin(BinaryOp::Shr, h.cast(u32_t, f15), ci_40),
    );

    // Casts to enum (nullptr, &g1, (void*)0, overflowing float 1e40, valid int) & bool & void
    let huge_f = h.flt("1e40");
    add_st(&h, &mut items, "st_ce_np", e_t, h.cast(e_t, np));
    add_st(&h, &mut items, "st_ce_addr", e_t, h.cast(e_t, addr_g1));
    add_st(&h, &mut items, "st_ce_p0", e_t, h.cast(e_t, ptr_c0));
    add_st(&h, &mut items, "st_ce_ovf", e_t, h.cast(e_t, huge_f));
    add_st(&h, &mut items, "st_ce_ok", e_t, h.cast(e_t, c_i_f));
    add_st(&h, &mut items, "st_ci_np", i32_t, h.cast(i32_t, np));
    add_st(&h, &mut items, "st_ci_ovf", i32_t, h.cast(i32_t, huge_f));
    add_st(&h, &mut items, "st_cb_ok", bool_t, h.cast(bool_t, f15));
    add_st(&h, &mut items, "st_cv_bad", i32_t, h.cast(void_t, one));

    // _Generic in const expr and in static address expr
    let gen_c = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: c_i_f,
        }],
    );
    let gen_addr_target = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: g1_ref,
        }],
    );
    let addr_gen = h.un(UnaryOp::AddressOf, gen_addr_target);
    add_st(&h, &mut items, "st_genc", i32_t, gen_c);
    add_st(&h, &mut items, "st_gena", ptr_i32, addr_gen);

    // Untaken branches (evaluated = false) for +, -, ==, <, float, int, ptr cast, logical short-circuit
    let un_padd = h.ternary(zero, h.bin(BinaryOp::Add, one, addr_g1), addr_g1);
    let un_psub = h.ternary(zero, h.bin(BinaryOp::Sub, addr_g1, one), addr_g1);
    let un_peq = h.ternary(zero, h.bin(BinaryOp::Eq, addr_g1, addr_g2), one);
    let un_plt = h.ternary(zero, h.bin(BinaryOp::Lt, addr_g1, addr_g2), one);
    let un_fadd = h.ternary(zero, h.bin(BinaryOp::Add, f15, f15), f15);
    let un_iadd = h.ternary(zero, h.bin(BinaryOp::Add, c_i_f, c_i_f), c_i_f);
    let un_pcast = h.ternary(zero, h.cast(ptr_void, one), np);
    let un_fcast = h.ternary(zero, h.cast(f64_t, one), f15);
    let sc_and = h.bin(BinaryOp::LogicalAnd, f0, h.bin(BinaryOp::Div, c_i_f, ci_0));
    let sc_or = h.bin(BinaryOp::LogicalOr, f15, h.bin(BinaryOp::Div, c_i_f, ci_0));
    add_st(&h, &mut items, "st_un_padd", ptr_i32, un_padd);
    add_st(&h, &mut items, "st_un_psub", ptr_i32, un_psub);
    add_st(&h, &mut items, "st_un_peq", i32_t, un_peq);
    add_st(&h, &mut items, "st_un_plt", i32_t, un_plt);
    add_st(&h, &mut items, "st_un_fadd", f64_t, un_fadd);
    add_st(&h, &mut items, "st_un_iadd", i32_t, un_iadd);
    add_st(&h, &mut items, "st_un_pc", ptr_void, un_pcast);
    add_st(&h, &mut items, "st_un_fc", f64_t, un_fcast);
    add_st(&h, &mut items, "st_sc_and", i32_t, sc_and);
    add_st(&h, &mut items, "st_sc_or", i32_t, sc_or);

    // Function with static local var/array, static TLS local array, local constexpr var, and VLA sizeof
    let loc_st_i = h.var("ls_i", i32_t, flags_storage(StorageClass::Static), None);
    let loc_st_a = h.var("ls_a", arr4_i32, flags_storage(StorageClass::Static), None);
    let loc_tls_a = h.var(
        "lt_a",
        arr4_i32,
        flags_tls(Some(StorageClass::Static)),
        None,
    );
    let loc_ce_i = h.var("lce_i", i32_t, flags_constexpr(), Some(HirInit::Expr(two)));
    let lsi_r = h.name("ls_i");
    let lsa_r = h.name("ls_a");
    let lta_r = h.name("lt_a");
    let lce_r = h.name("lce_i");
    let p_lsi = h.var(
        "p_lsi",
        ptr_i32,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.un(UnaryOp::AddressOf, lsi_r))),
    );
    let p_lsa = h.var(
        "p_lsa",
        ptr_i32,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(lsa_r)),
    );
    let b_lsa = h.var(
        "b_lsa",
        bool_t,
        flags_constexpr(),
        Some(HirInit::Expr(lsa_r)),
    );
    let b_lta = h.var(
        "b_lta",
        bool_t,
        flags_constexpr(),
        Some(HirInit::Expr(lta_r)),
    );
    let st_lce = h.var(
        "st_lce",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(BinaryOp::Add, lce_r, c_i_f))),
    );
    // Param & VLA sizeof in static init
    let p_ref = h.name("param0");
    let vla_ty = h.arr_expr(i32_t, p_ref);
    let vla_v = h.var("vla_v", vla_ty, DeclFlags::default(), None);
    let vla_r = h.name("vla_v");
    let so_vla = h.n(HirNode::SizeofExpr(vla_r));
    let st_param = h.var(
        "st_param",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(p_ref)),
    );
    let st_sovla = h.var(
        "st_sovla",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(so_vla)),
    );
    let st_p_param = h.var(
        "st_pp",
        ptr_i32,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.un(UnaryOp::AddressOf, p_ref))),
    );
    let fbody = h.block(vec![
        loc_st_i, loc_st_a, loc_tls_a, loc_ce_i, p_lsi, p_lsa, b_lsa, b_lta, st_lce, vla_v,
        st_param, st_sovla, st_p_param,
    ]);
    let f_loc = h.func(
        "f_loc",
        vec![(Some("param0"), i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        Some(fbody),
    );
    items.push(f_loc);

    let _res = h.resolve_items_layout(items, LP64);

    // Also test layout-free enum cast from (void*)0 and pointer add/cmp without layout!
    let h_nl = H::new();
    let i32_nl = h_nl.i32();
    let ptr_v_nl = h_nl.ptr(h_nl.void());
    let e_nl = h_nl.enum_def(Some("ENL"), vec![("ENL0", None)]);
    let e_nl_t = h_nl.tag(TagKind::Enum, Some("ENL"));
    let z_nl = h_nl.int(0);
    let p0_nl = h_nl.cast(ptr_v_nl, z_nl);
    let st_ce_nl = h_nl.var(
        "st_ce_nl",
        e_nl_t,
        DeclFlags::default(),
        Some(HirInit::Expr(h_nl.cast(e_nl_t, p0_nl))),
    );
    let g_nl = h_nl.var("g_nl", i32_nl, DeclFlags::default(), None);
    let g_nl_r = h_nl.name("g_nl");
    let addr_gnl = h_nl.un(UnaryOp::AddressOf, g_nl_r);
    let p1_nl = h_nl.bin(BinaryOp::Add, addr_gnl, h_nl.int(1));
    let b_nl_onepast = h_nl.var(
        "b_nl_op",
        h_nl.bool_t(),
        flags_constexpr(),
        Some(HirInit::Expr(h_nl.bin(BinaryOp::Eq, p1_nl, addr_gnl))),
    );
    let _res_nl = h_nl.resolve_items(vec![e_nl, st_ce_nl, g_nl, b_nl_onepast]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers init lists, lvalues, modifiable/inc/dec/compound-assign, casts, and float ranks"
)]
fn region6_inits_exprs_lvalues_and_checks() {
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let i8_t = h.i8();
    let f64_t = h.f64();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let ptr_i32 = h.ptr(i32_t);
    let err_t = h.named("MissingT6");
    let ptr_err = h.ptr(err_t);
    let arr3_i8 = h.arr(i8_t, Some(3));
    let arr2_i32 = h.arr(i32_t, Some(2));
    let arr_u_i32 = h.arr(i32_t, None);
    let const_i32 = h.const_ty(i32_t);

    let e_def = h.enum_def(Some("E6"), vec![("E6A", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E6"));
    let inc_e_t = h.tag(TagKind::Enum, Some("IncE6"));
    let inc_s_t = h.tag(TagKind::Struct, Some("IncS6"));

    // Records: struct with const field, struct with nested const struct, struct with const array,
    // struct with FAM & char array & nested struct, union with 2 fields, struct with unnamed non-record field
    let f_ci = h.field(Some("ci"), const_i32, None);
    let s_c1 = h.record(RecordKind::Struct, Some("SC1"), vec![f_ci]);
    let s_c1_t = h.tag(TagKind::Struct, Some("SC1"));
    let f_sc_a = h.field(Some("a"), s_c1_t, None);
    let f_sc_b = h.field(Some("b"), s_c1_t, None);
    let s_c2 = h.record(RecordKind::Struct, Some("SC2"), vec![f_sc_a, f_sc_b]);
    let s_c2_t = h.tag(TagKind::Struct, Some("SC2"));
    let arr_ci = h.arr(const_i32, Some(2));
    let f_ca = h.field(Some("ca"), arr_ci, None);
    let s_ca = h.record(RecordKind::Struct, Some("SCA"), vec![f_ca]);
    let s_ca_t = h.tag(TagKind::Struct, Some("SCA"));

    let f_x = h.field(Some("x"), i32_t, None);
    let s_sm = h.record(RecordKind::Struct, Some("SSm6"), vec![f_x]);
    let s_sm_t = h.tag(TagKind::Struct, Some("SSm6"));
    let f_sub = h.field(Some("sub"), s_sm_t, None);
    let f_str = h.field(Some("str"), arr3_i8, None);
    let f_err = h.field(Some("ef"), err_t, None);
    let f_fam = h.field(Some("fam"), arr_u_i32, None);
    let s_big = h.record(
        RecordKind::Struct,
        Some("SBig6"),
        vec![f_sub, f_str, f_err, f_fam],
    );
    let s_big_t = h.tag(TagKind::Struct, Some("SBig6"));

    let f_u1 = h.field(Some("u1"), i32_t, None);
    let f_u2 = h.field(Some("u2"), i32_t, None);
    let u6 = h.record(RecordKind::Union, Some("U6"), vec![f_u1, f_u2]);
    let u6_t = h.tag(TagKind::Union, Some("U6"));

    let f_un_int = h.field(None, i32_t, None);
    let s_un = h.record(RecordKind::Struct, Some("SUn6"), vec![f_un_int]);
    let s_un_t = h.tag(TagKind::Struct, Some("SUn6"));

    let fn_void = h.func("fn_v6", vec![], void_t, false, DeclFlags::default(), None);
    let fn_t = h.fn_ty(vec![], void_t, false);

    // File-scope nested non-const CL with _Generic (triggers init_contains_reported_nonconst_cl)
    let gx = h.var("gx6", i32_t, DeclFlags::default(), None);
    let gx_r = h.name("gx6");
    let inner_nc_cl = h.clit(i32_t, HirInit::Expr(gx_r));
    let gen_nc_cl = h.generic(
        h.int(0),
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: inner_nc_cl,
        }],
    );
    let outer_nc_cl = h.clit(
        s_sm_t,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(gen_nc_cl),
        }]),
    );
    let st_nc_cl = h.var(
        "st_nc_cl",
        s_sm_t,
        DeclFlags::default(),
        Some(HirInit::Expr(outer_nc_cl)),
    );
    let cl_err = h.clit(err_t, HirInit::List(vec![]));
    let st_cl_err = h.var(
        "st_cl_err",
        i32_t,
        DeclFlags::default(),
        Some(HirInit::Expr(cl_err)),
    );

    // Build function body with all Region 6 checks
    let mut stmts = Vec::new();
    let one = h.int(1);
    let zero = h.int(0);
    let f15 = h.flt("1.5");
    let np = h.n(HirNode::Nullptr);

    let v_i = h.var("vi", i32_t, DeclFlags::default(), None);
    let v_e = h.var("ve", e_t, DeclFlags::default(), None);
    let v_ie = h.var("vie", inc_e_t, flags_storage(StorageClass::Extern), None);
    let v_is = h.var("vis", inc_s_t, flags_storage(StorageClass::Extern), None);
    let v_vp = h.var("vvp", ptr_void, DeclFlags::default(), None);
    let v_ip = h.var("vip", ptr_i32, DeclFlags::default(), None);
    let v_ep = h.var("vep", ptr_err, DeclFlags::default(), None);
    let v_err = h.var("verr", err_t, DeclFlags::default(), None);
    let v_arr = h.var("varr", arr2_i32, DeclFlags::default(), None);
    let v_reg_arr = h.var(
        "vrarr",
        arr2_i32,
        flags_storage(StorageClass::Register),
        None,
    );
    let v_sm = h.var("vsm", s_sm_t, DeclFlags::default(), None);
    let v_c2 = h.var("vc2", s_c2_t, DeclFlags::default(), None);
    let v_ca = h.var("vca", s_ca_t, DeclFlags::default(), None);
    stmts.extend([
        v_i, v_e, v_ie, v_is, v_vp, v_ip, v_ep, v_err, v_arr, v_reg_arr, v_sm, v_c2, v_ca,
    ]);

    let vi_r = h.name("vi");
    let ve_r = h.name("ve");
    let vie_r = h.name("vie");
    let vis_r = h.name("vis");
    let vvp_r = h.name("vvp");
    let vip_r = h.name("vip");
    let vep_r = h.name("vep");
    let verr_r = h.name("verr");
    let varr_r = h.name("varr");
    let vrarr_r = h.name("vrarr");
    let vsm_r = h.name("vsm");
    let vc2_r = h.name("vc2");
    let vca_r = h.name("vca");
    let fnv_r = h.name("fn_v6");

    // Designators on Error type (index & field), array of char-arrays / structs, SBig6 FAM & brace-elide,
    // union excess elements, unnamed non-record init
    let x_sym = h.sym("x");
    let sub_sym = h.sym("sub");
    let str_sym = h.sym("str");
    let ef_sym = h.sym("ef");
    let fam_sym = h.sym("fam");
    let hi = h.str_lit("hi", StringEncoding::Narrow);
    let wide_hi = h.str_lit("hi", StringEncoding::Wide);

    let init_err_des = h.var(
        "i_ed",
        err_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Field(x_sym)],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let arr2_str = h.arr(arr3_i8, Some(2));
    let init_arr_str = h.var(
        "i_as",
        arr2_str,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(hi),
            },
            InitEntry {
                designators: vec![Designator::Index(one)],
                value: HirInit::Expr(wide_hi),
            },
        ])),
    );
    let arr2_sm = h.arr(s_sm_t, Some(2));
    let init_arr_sm = h.var(
        "i_asm",
        arr2_sm,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(vsm_r),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(vsm_r),
            },
        ])),
    );
    let arr2_err = h.arr(err_t, Some(2));
    let init_arr_err = h.var(
        "i_aerr",
        arr2_err,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(zero), Designator::Field(x_sym)],
            value: HirInit::Expr(one),
        }])),
    );
    let init_sbig1 = h.var(
        "i_sb1",
        s_big_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Field(sub_sym)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Field(str_sym)],
                value: HirInit::Expr(hi),
            },
            InitEntry {
                designators: vec![Designator::Field(ef_sym), Designator::Field(x_sym)],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![Designator::Field(fam_sym)],
                value: HirInit::List(vec![InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                }]),
            },
            InitEntry {
                designators: vec![Designator::Field(fam_sym), Designator::Index(zero)],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let init_sbig2 = h.var(
        "i_sb2",
        s_big_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![Designator::Field(sub_sym)],
                value: HirInit::List(vec![InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                }]),
            },
            InitEntry {
                designators: vec![Designator::Field(fam_sym)],
                value: HirInit::List(vec![]),
            },
        ])),
    );
    let init_sbig_pos_fam = h.var(
        "i_sb3",
        s_big_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(vsm_r),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(hi),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::List(vec![]),
            },
        ])),
    );
    let init_u_exc = h.var(
        "i_uexc",
        u6_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ])),
    );
    let init_sun = h.var(
        "i_sun",
        s_un_t,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }])),
    );
    let init_char_list = h.var(
        "i_cl",
        arr3_i8,
        DeclFlags::default(),
        Some(HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(hi),
        }])),
    );
    stmts.extend([
        init_err_des,
        init_arr_str,
        init_arr_sm,
        init_arr_err,
        init_sbig1,
        init_sbig2,
        init_sbig_pos_fam,
        init_u_exc,
        init_sun,
        init_char_list,
    ]);

    // is_nullptr_expr_guarded: Comma, _Generic, Ternary (nullptr : nullptr)
    let np_comma = h.comma(zero, np);
    let np_gen = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: np,
        }],
    );
    let np_tern = h.ternary(one, np, np);
    for e in [np_comma, np_gen, np_tern] {
        let a = h.assign(None, vvp_r, e);
        stmts.push(h.expr_stmt(a));
    }

    // IntLiteral too large for its type, CharLiteral out-of-range (Utf8, Utf16, Wide)
    let big_i8 = h.int_typed(999, true, IntWidth::W8, IntRank::Char);
    let ch_u8 = h.ch_lit(0x100, CharEncoding::Utf8);
    let ch_u16 = h.ch_lit(0x1_0000, CharEncoding::Utf16);
    for e in [big_i8, ch_u8, ch_u16] {
        stmts.push(h.expr_stmt(e));
    }

    // VLA CompoundLiteral (valid VLA & invalid bound VLA)
    let vla_cl_t = h.arr_expr(i32_t, vi_r);
    let neg1 = h.int(-1);
    let bad_cl_t = h.arr_expr(i32_t, neg1);
    stmts.push(h.expr_stmt(h.clit(vla_cl_t, HirInit::List(vec![]))));
    stmts.push(h.expr_stmt(h.clit(bad_cl_t, HirInit::List(vec![]))));

    // is_lvalue with unmatched _Generic, modifiable lvalue errors (array, fn, void deref,
    // incomplete struct, struct with const nested/array member, incomplete enum)
    let unm_gen = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(f64_t),
            expr: vi_r,
        }],
    );
    let void_deref = h.un(UnaryOp::Deref, vvp_r);
    for tgt in [
        unm_gen, varr_r, fnv_r, void_deref, vis_r, vc2_r, vca_r, vie_r,
    ] {
        stmts.push(h.expr_stmt(h.assign(None, tgt, one)));
    }
    // is_void_deref via _Generic (matched & unmatched)
    let gen_vd = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: void_deref,
        }],
    );
    let gen_vd_unm = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(f64_t),
            expr: void_deref,
        }],
    );
    stmts.push(h.expr_stmt(h.un(UnaryOp::AddressOf, gen_vd)));
    stmts.push(h.expr_stmt(h.un(UnaryOp::AddressOf, gen_vd_unm)));

    // check_inc_dec_operand: complete enum, void ptr, struct
    for opnd in [ve_r, vvp_r, vsm_r] {
        stmts.push(h.expr_stmt(h.un(UnaryOp::PreInc, opnd)));
    }

    // check_compound_assign: error, add/sub invalid (int+=ptr, void_ptr+=1, ptr+=1.5),
    // mul/div valid & invalid, rem/bit valid & invalid, invalid op (Eq)
    for (op, t, v) in [
        (BinaryOp::Add, verr_r, one),
        (BinaryOp::Add, vi_r, vip_r),
        (BinaryOp::Add, vvp_r, one),
        (BinaryOp::Sub, vip_r, f15),
        (BinaryOp::Mul, vi_r, one),
        (BinaryOp::Div, vi_r, vip_r),
        (BinaryOp::Rem, vi_r, one),
        (BinaryOp::BitAnd, vi_r, f15),
        (BinaryOp::Eq, vi_r, one),
    ] {
        stmts.push(h.expr_stmt(h.assign(Some(op), t, v)));
    }

    // sizeof(fn_type), scalar conditions (register array, fn, struct), assign incomplete enum/struct,
    // evaluate incomplete enum, cast from incomplete enum & cast to struct, pointer arith on ptr_err
    stmts.push(h.expr_stmt(h.n(HirNode::SizeofType(fn_t))));
    let emp_b = h.block(vec![]);
    for cond in [vrarr_r, fnv_r, vsm_r] {
        stmts.push(h.n(HirNode::Conditional {
            cond,
            then_block: emp_b,
            else_block: None,
        }));
    }
    // Trigger check_register_array_decay a second time on same node `vrarr_r`
    stmts.push(h.n(HirNode::Conditional {
        cond: vrarr_r,
        then_block: emp_b,
        else_block: None,
    }));
    stmts.push(h.expr_stmt(h.assign(None, vi_r, vie_r)));
    stmts.push(h.expr_stmt(h.assign(None, vis_r, vis_r)));
    stmts.push(h.expr_stmt(h.cast(i32_t, vie_r)));
    stmts.push(h.expr_stmt(h.cast(s_sm_t, one)));
    stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, vep_r, one)));

    // float_literal_rank variants (+inf, -inf, df/DF, dd/DD, DL, l)
    for lit in [
        "+inf", "-inf", "1.0df", "1.0DF", "1.0dd", "1.0DD", "1.0DL", "1.0l",
    ] {
        stmts.push(h.expr_stmt(h.flt(lit)));
    }
    let _ = u32_t;

    let body = h.block(stmts);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(body),
    );
    let _res = h.resolve_items(vec![
        e_def, s_c1, s_c2, s_ca, s_sm, s_big, u6, s_un, fn_void, gx, st_nc_cl, st_cl_err, main_f,
    ]);

    // 16-bit wchar_t: wide char out-of-range + wide string literal units (valid, escape OOR, non-escape invalid scalar, valid surrogate)
    let h16 = H::new();
    h16.cx()
        .set_wchar_type(false, IntWidth::W16, IntRank::Short);
    let w_oor = h16.ch_lit(0x1_0000, CharEncoding::Wide);
    let ws_ok = h16.str_lit("A", StringEncoding::Wide);
    h16.cx()
        .set_string_literal_units(ws_ok, vec![0x41, 0x1F600]);
    h16.cx()
        .set_string_literal_unit_escapes(ws_ok, vec![false, false]);
    let ws_esc_oor = h16.str_lit("B", StringEncoding::Wide);
    h16.cx()
        .set_string_literal_units(ws_esc_oor, vec![0x2_0000]);
    h16.cx()
        .set_string_literal_unit_escapes(ws_esc_oor, vec![true]);
    let ws_bad_sc = h16.str_lit("C", StringEncoding::Wide);
    h16.cx()
        .set_string_literal_units(ws_bad_sc, vec![0x11_0000]);
    let b16 = h16.block(vec![
        h16.expr_stmt(w_oor),
        h16.expr_stmt(ws_ok),
        h16.expr_stmt(ws_esc_oor),
        h16.expr_stmt(ws_bad_sc),
    ]);
    let f16 = h16.func(
        "f16",
        vec![],
        h16.void(),
        false,
        DeclFlags::default(),
        Some(b16),
    );
    let res16 = h16.resolve_items_layout(vec![f16], AVR16);
    assert!(has_err(&res16, "wide character constant is out of range"));
    assert!(has_err(&res16, "escape sequence in wide string literal"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers binary/unary/ternary/call/index/generic/type-resolution edge cases"
)]
fn region7_ops_ternary_calls_generic_and_types() {
    let h = H::new();
    let i32_t = h.i32();
    let i64_l = h.int_ranked(true, IntWidth::W64, IntRank::Long);
    let i64_ll = h.int_ranked(true, IntWidth::W64, IntRank::LongLong);
    let f64_t = h.f64();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let const_void = h.const_ty(void_t);
    let ptr_cvoid = h.ptr(const_void);
    let ptr_i32 = h.ptr(i32_t);
    let ptr_l = h.ptr(i64_l);
    let ptr_ll = h.ptr(i64_ll);
    let err_t = h.named("MissingT7");
    let ptr_err = h.ptr(err_t);

    let f_x = h.field(Some("x"), i32_t, None);
    let s1 = h.record(RecordKind::Struct, Some("S7A"), vec![f_x]);
    let s1_t = h.tag(TagKind::Struct, Some("S7A"));
    let f_y = h.field(Some("y"), i32_t, None);
    let s2 = h.record(RecordKind::Struct, Some("S7B"), vec![f_y]);
    let s2_t = h.tag(TagKind::Struct, Some("S7B"));
    let inc_s_t = h.tag(TagKind::Struct, Some("IncS7"));
    let inc_e_t = h.tag(TagKind::Enum, Some("IncE7"));

    // Pinned decl specifier type (mark_decl_specifier_type) + pointer-to-typedef (record_node_type_alias)
    let td_i = h.typedef("MyI7", i32_t);
    let my_i = h.named("MyI7");
    h.cx().mark_decl_specifier_type(my_i);
    let pv1 = h.var("pv1", my_i, DeclFlags::default(), None);
    let pv2 = h.var("pv2", my_i, DeclFlags::default(), None);
    let ptr_myi = h.ptr(my_i);
    let pv_ptr = h.var("pv_ptr", ptr_myi, DeclFlags::default(), None);

    // Function type errors: returning array, invalid void params (2 params, variadic, named, qualified),
    // duplicate param names in HirType::Function
    let arr2 = h.arr(i32_t, Some(2));
    let ft_ret_arr = h.fn_ty(vec![], arr2, false);
    let ft_v2 = h.fn_ty(vec![void_t, i32_t], void_t, false);
    let ft_vv = h.fn_ty(vec![void_t], void_t, true);
    let ft_vn = h.fn_ty(vec![void_t], void_t, false);
    let vn_sym = h.sym("vp");
    h.cx().set_func_type_param_name(ft_vn, 0, vn_sym);
    let ft_vq = h.fn_ty(vec![const_void], void_t, false);
    let ft_dup = h.fn_ty(vec![i32_t, i32_t], void_t, false);
    let dp_sym = h.sym("dp");
    h.cx().set_func_type_param_name(ft_dup, 0, dp_sym);
    h.cx().set_func_type_param_name(ft_dup, 1, dp_sym);
    let td_ft1 = h.typedef("Ft1", h.ptr(ft_ret_arr));
    let td_ft2 = h.typedef("Ft2", h.ptr(ft_v2));
    let td_ft3 = h.typedef("Ft3", h.ptr(ft_vv));
    let td_ft4 = h.typedef("Ft4", h.ptr(ft_vn));
    let td_ft5 = h.typedef("Ft5", h.ptr(ft_vq));
    let td_ft6 = h.typedef("Ft6", h.ptr(ft_dup));

    // _Atomic specifier edge cases (Error, nested _Atomic, unqualified) & restrict on Error
    let at_err = h.atomic_ty(err_t);
    let at_i = h.atomic_ty(i32_t);
    let at_at_i = h.atomic_ty(at_i);
    h.cx().mark_atomic_specifier_type(at_at_i);
    let at_plain = h.atomic_ty(i32_t);
    h.cx().mark_atomic_specifier_type(at_plain);
    let rest_err = h.restrict_ty(err_t);
    // apply_qualifiers on array: restrict on array (elem_quals empty) + const on const int[2]
    let rest_arr = h.restrict_ty(arr2);
    let const_i32 = h.const_ty(i32_t);
    let arr_const = h.arr(const_i32, Some(2));
    let const_arr_const = h.const_ty(arr_const);
    // has_atomic_mismatch & types_compatible_ignoring_effective_qualifiers on array pointers
    let arr3 = h.arr(i32_t, Some(3));
    let arr2_at = h.arr(at_i, Some(2));
    let ptr_a2 = h.ptr(arr2);
    let ptr_a3 = h.ptr(arr3);
    let ptr_a2_at = h.ptr(arr2_at);

    let fn_unp = h.func("fn_unp7", vec![], void_t, false, DeclFlags::default(), None);
    h.cx().mark_unprototyped_function(fn_unp);
    let fn_v = h.func("fn_v7", vec![], void_t, false, DeclFlags::default(), None);

    let mut stmts = Vec::new();
    let v_i = h.var("vi", i32_t, DeclFlags::default(), None);
    let v_p = h.var("vp", ptr_i32, DeclFlags::default(), None);
    let v_vp = h.var("vvp", ptr_void, DeclFlags::default(), None);
    let v_pl = h.var("vpl", ptr_l, DeclFlags::default(), None);
    let v_pll = h.var("vpll", ptr_ll, DeclFlags::default(), None);
    let v_pe = h.var("vpe", ptr_err, DeclFlags::default(), None);
    let v_err = h.var("verr", err_t, DeclFlags::default(), None);
    let v_s1 = h.var("vs1", s1_t, DeclFlags::default(), None);
    let v_s2 = h.var("vs2", s2_t, DeclFlags::default(), None);
    let v_is = h.var("vis", inc_s_t, flags_storage(StorageClass::Extern), None);
    let v_ie = h.var("vie", inc_e_t, flags_storage(StorageClass::Extern), None);
    let v_pa2 = h.var("vpa2", ptr_a2, DeclFlags::default(), None);
    let v_pa3 = h.var("vpa3", ptr_a3, DeclFlags::default(), None);
    let v_pa2at = h.var("vpa2at", ptr_a2_at, DeclFlags::default(), None);
    let v_misc1 = h.var("vm1", at_err, DeclFlags::default(), None);
    let v_misc2 = h.var("vm2", at_at_i, DeclFlags::default(), None);
    let v_misc3 = h.var("vm3", at_plain, DeclFlags::default(), None);
    let v_misc4 = h.var("vm4", rest_err, DeclFlags::default(), None);
    let v_misc5 = h.var("vm5", rest_arr, DeclFlags::default(), None);
    let v_misc6 = h.var("vm6", const_arr_const, DeclFlags::default(), None);
    stmts.extend([
        v_i, v_p, v_vp, v_pl, v_pll, v_pe, v_err, v_s1, v_s2, v_is, v_ie, v_pa2, v_pa3, v_pa2at,
        v_misc1, v_misc2, v_misc3, v_misc4, v_misc5, v_misc6,
    ]);

    let vi_r = h.name("vi");
    let vp_r = h.name("vp");
    let vvp_r = h.name("vvp");
    let vpl_r = h.name("vpl");
    let vpll_r = h.name("vpll");
    let vpe_r = h.name("vpe");
    let verr_r = h.name("verr");
    let vs1_r = h.name("vs1");
    let vs2_r = h.name("vs2");
    let vis_r = h.name("vis");
    let vie_r = h.name("vie");
    let vpa2_r = h.name("vpa2");
    let vpa3_r = h.name("vpa3");
    let vpa2at_r = h.name("vpa2at");
    let fnunp_r = h.name("fn_unp7");
    let fnv_r = h.name("fn_v7");
    let zero = h.int(0);
    let one = h.int(1);
    let f15 = h.flt("1.5");
    let df1 = h.flt("1.0df");

    // Binary ops edge cases: Eq/Ne, Lt, Logical, Add, Sub, Shl/Shr, Mul/Div, Rem/Bit
    let gen_zero = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: zero,
        }],
    );
    let gen_unm = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(f64_t),
            expr: zero,
        }],
    );
    let c_cvoid0 = h.cast(ptr_cvoid, zero);
    let c_int0 = h.cast(i32_t, zero);
    let bin_cases = [
        (BinaryOp::Eq, verr_r, one),
        (BinaryOp::Eq, vp_r, gen_zero),
        (BinaryOp::Eq, gen_zero, vp_r),
        (BinaryOp::Eq, vp_r, gen_unm),
        (BinaryOp::Eq, vp_r, c_cvoid0),
        (BinaryOp::Eq, vp_r, c_int0),
        (BinaryOp::Eq, vp_r, one),
        (BinaryOp::Eq, one, vs1_r),
        (BinaryOp::Lt, verr_r, one),
        (BinaryOp::LogicalAnd, verr_r, one),
        (BinaryOp::LogicalAnd, vs1_r, one),
        (BinaryOp::LogicalOr, one, vs1_r),
        (BinaryOp::Add, one, vs1_r),
        (BinaryOp::Sub, vpe_r, vp_r),
        (BinaryOp::Sub, vp_r, vpe_r),
        (BinaryOp::Sub, vpl_r, vpll_r),
        (BinaryOp::Sub, verr_r, one),
        (BinaryOp::Sub, df1, f15),
        (BinaryOp::Sub, one, vs1_r),
        (BinaryOp::Shl, verr_r, one),
        (BinaryOp::Shl, f15, one),
        (BinaryOp::Shr, one, f15),
        (BinaryOp::Mul, verr_r, one),
        (BinaryOp::Mul, df1, f15),
        (BinaryOp::Div, vp_r, one),
        (BinaryOp::Mul, one, vp_r),
        (BinaryOp::Rem, verr_r, one),
        (BinaryOp::BitAnd, one, f15),
    ];
    for (op, l, r) in bin_cases {
        stmts.push(h.expr_stmt(h.bin(op, l, r)));
    }

    // Unary ops: !err, !struct, +ptr, ~err, ~float
    for (op, e) in [
        (UnaryOp::Not, verr_r),
        (UnaryOp::Not, vs1_r),
        (UnaryOp::Plus, vp_r),
        (UnaryOp::BitNot, verr_r),
        (UnaryOp::BitNot, f15),
    ] {
        stmts.push(h.expr_stmt(h.un(op, e)));
    }

    // Ternary edge cases: void/non-void, mixed float, incompatible records, null/ptr combos,
    // incompatible ptr rank shapes, ptr vs struct, struct vs int, fn vs fn, array-ptr atomic/len mismatch
    let call_void = h.call(fnv_r, vec![]);
    let np = h.n(HirNode::Nullptr);
    let tern_cases = [
        (call_void, one),
        (df1, f15),
        (vs1_r, vs2_r),
        (np, gen_zero),
        (np, gen_unm),
        (np, np),
        (zero, vvp_r),
        (vvp_r, zero),
        (vp_r, vvp_r),
        (vpl_r, vpll_r),
        (vp_r, vs1_r),
        (vs1_r, one),
        (fnv_r, fnunp_r),
        (vpa2_r, vpa3_r),
        (vpa2_r, vpa2at_r),
    ];
    for (t, e) in tern_cases {
        stmts.push(h.expr_stmt(h.ternary(one, t, e)));
    }

    // Call edge cases: passing void, complete struct, incomplete struct, incomplete enum; calling int*
    stmts.push(h.expr_stmt(h.call(fnunp_r, vec![call_void, vs1_r, vis_r, vie_r])));
    stmts.push(h.expr_stmt(h.call(vp_r, vec![])));

    // Index edge cases: ptr[float], ptr[err], void_ptr[0], float[ptr], err[ptr], 0[void_ptr]
    for (b, i) in [
        (vp_r, f15),
        (vp_r, verr_r),
        (vvp_r, zero),
        (f15, vp_r),
        (verr_r, vp_r),
        (zero, vvp_r),
    ] {
        stmts.push(h.expr_stmt(h.idx(b, i)));
    }

    // _Generic edge cases: incomplete type, Error type, VM type, default before typed assoc, nested _Generic
    let vla_t = h.arr_expr(i32_t, vi_r);
    let g_bad = h.generic(
        zero,
        vec![
            GenericAssociation {
                ty: None,
                expr: zero,
            },
            GenericAssociation {
                ty: Some(inc_s_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(err_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(vla_t),
                expr: one,
            },
        ],
    );
    let g_inner = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: one,
        }],
    );
    let g_outer = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: g_inner,
        }],
    );
    stmts.push(h.expr_stmt(g_bad));
    stmts.push(h.expr_stmt(g_outer));

    let body = h.block(stmts);
    let main_f = h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(body),
    );
    let _res = h.resolve_items(vec![
        s1, s2, td_i, pv1, pv2, pv_ptr, td_ft1, td_ft2, td_ft3, td_ft4, td_ft5, td_ft6, fn_unp,
        fn_v, main_f,
    ]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers rank shapes, typedef identity, inline tag defs, enum promotions, and char/float eval"
)]
fn region8_rank_shapes_inline_tags_and_promotions() {
    let h = H::new();
    let i8_t = h.i8();
    let i16_t = h.i16();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let i64_t = h.i64();
    let i32_l = h.int_ranked(true, IntWidth::W32, IntRank::Long);
    let i64_l = h.int_ranked(true, IntWidth::W64, IntRank::Long);
    let i64_ll = h.int_ranked(true, IntWidth::W64, IntRank::LongLong);
    let f32_t = h.f32();
    let f64_t = h.f64();
    let f64_ld = h.float_ranked(64, FloatRank::LongDouble);
    let f128_t = h.f128();
    let void_t = h.void();
    let arr2 = h.arr(i32_t, Some(2));
    let arr3 = h.arr(i32_t, Some(3));
    let arr_u = h.arr(i32_t, None);

    let e_def = h.enum_def(Some("E8"), vec![("E8A", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E8"));
    let e_u_def = h.enum_def(
        Some("EU8"),
        vec![(
            "EU8A",
            Some(h.int_typed(3_000_000_000, false, IntWidth::W32, IntRank::Int)),
        )],
    );
    let e_u_t = h.tag(TagKind::Enum, Some("EU8"));
    let e_64_def = h.enum_def(
        Some("E64_8"),
        vec![(
            "E64A",
            Some(h.int_typed(5_000_000_000, true, IntWidth::W64, IntRank::LongLong)),
        )],
    );
    let e_64_t = h.tag(TagKind::Enum, Some("E64_8"));
    let inc_e_t = h.tag(TagKind::Enum, Some("IncE8"));

    let s1 = h.record(
        RecordKind::Struct,
        Some("S8A"),
        vec![h.field(Some("a"), i32_t, None)],
    );
    let s1_t = h.tag(TagKind::Struct, Some("S8A"));
    let s2 = h.record(
        RecordKind::Struct,
        Some("S8B"),
        vec![h.field(Some("b"), i32_t, None)],
    );
    let s2_t = h.tag(TagKind::Struct, Some("S8B"));
    let u1 = h.record(
        RecordKind::Union,
        Some("U8A"),
        vec![h.field(Some("a"), i32_t, None)],
    );

    // resolve_inline_tag_def: Union ok, Struct->Union mismatch, Struct->Enum mismatch, Enum->Struct mismatch, Struct->non-tag
    let t_u_ok = h.tag(TagKind::Union, None);
    h.cx().set_inline_type_def(t_u_ok, u1);
    let t_su_mis = h.tag(TagKind::Struct, None);
    h.cx().set_inline_type_def(t_su_mis, u1);
    let t_se_mis = h.tag(TagKind::Struct, None);
    h.cx().set_inline_type_def(t_se_mis, e_def);
    let t_es_mis = h.tag(TagKind::Enum, None);
    h.cx().set_inline_type_def(t_es_mis, s1);
    let dummy_node = h.int(0);
    let t_sn_none = h.tag(TagKind::Struct, Some("S8A"));
    h.cx().set_inline_type_def(t_sn_none, dummy_node);
    let v_it1 = h.var("vit1", t_u_ok, DeclFlags::default(), None);
    let v_it2 = h.var("vit2", t_su_mis, DeclFlags::default(), None);
    let v_it3 = h.var("vit3", t_se_mis, DeclFlags::default(), None);
    let v_it4 = h.var("vit4", t_es_mis, DeclFlags::default(), None);
    let v_it5 = h.var("vit5", t_sn_none, DeclFlags::default(), None);

    // rank_shapes_identical via typedef redeclarations (distinct RankShapeIds!)
    let mut items = vec![
        e_def, e_u_def, e_64_def, s1, s2, u1, v_it1, v_it2, v_it3, v_it4, v_it5,
    ];
    let fn_p1 = h.fn_ty(vec![i32_t, i32_t], i32_t, false);
    let fn_p1_r = h.fn_ty(
        vec![
            h.int_ranked(true, IntWidth::W32, IntRank::Int),
            h.int_ranked(true, IntWidth::W32, IntRank::Int),
        ],
        i32_t,
        false,
    );
    let fn_p_var = h.fn_ty(vec![i32_t], i32_t, true);
    let fn_unp = h.fn_ty(vec![], i32_t, false);
    h.cx().mark_unprototyped_func_type(fn_unp);
    let fn_unp2 = h.fn_ty(vec![], i32_t, false);
    h.cx().mark_unprototyped_func_type(fn_unp2);
    let fn_chr = h.fn_ty(vec![i8_t], i32_t, false);
    let fn_int = h.fn_ty(vec![i32_t], i32_t, false);

    let i32_r = h.int_ranked(true, IntWidth::W32, IntRank::Int);
    let td_pairs = [
        ("TdI1", i32_t, i32_r),
        ("TdI2", i64_l, i64_ll),
        ("TdF1", f64_t, f64_ld),
        ("TdP1", h.ptr(i32_t), h.ptr(i32_r)),
        ("TdP2", h.ptr(i64_l), h.ptr(i64_ll)),
        ("TdA1", arr2, h.arr(i32_r, Some(2))),
        ("TdA2", arr2, arr3),
        ("TdFn1", fn_p1, fn_p1_r),
        ("TdFn2", fn_p1, fn_p_var),
        ("TdFn3", fn_p1, fn_unp),
        ("TdS1", s1_t, s2_t),
        ("TdS2", s1_t, i32_t),
    ];
    for (nm, t1, t2) in td_pairs {
        items.push(h.typedef(nm, t1));
        items.push(h.typedef(nm, t2));
    }

    // rank_shapes_compatible via function redeclarations (float rank, array len, fn ptr protos, enum vs int/incomplete)
    let fn_compat_pairs = [
        ("fc_f", f64_t, f64_ld),
        ("fc_a", h.ptr(arr2), h.ptr(arr3)),
        ("fc_fp_var", h.ptr(fn_p1), h.ptr(fn_p_var)),
        ("fc_fp_unp1", h.ptr(fn_p_var), h.ptr(fn_unp)),
        ("fc_fp_unp2", h.ptr(fn_chr), h.ptr(fn_unp)),
        ("fc_fp_unp3", h.ptr(fn_unp), h.ptr(fn_p_var)),
        ("fc_fp_unp4", h.ptr(fn_unp), h.ptr(fn_chr)),
        ("fc_fp_unp5", h.ptr(fn_unp), h.ptr(fn_int)),
        ("fc_en_ok", e_t, i32_t),
        ("fc_en_bad", e_t, i32_l),
        ("fc_en_inc", inc_e_t, i32_t),
        ("fc_en_s", s1_t, s2_t),
    ];
    for (nm, t1, t2) in fn_compat_pairs {
        items.push(h.func(
            nm,
            vec![(None, t1)],
            void_t,
            false,
            DeclFlags::default(),
            None,
        ));
        items.push(h.func(
            nm,
            vec![(None, t2)],
            void_t,
            false,
            DeclFlags::default(),
            None,
        ));
    }

    // Self-ref constexpr float & negated constexpr f32/f64/f128 cast to int (eval_immediate_float_const)
    let cf_self = h.var(
        "cf_self",
        f64_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.name("cf_self"))),
    );
    let cf32 = h.var(
        "cf32",
        f32_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.flt("1.5f"))),
    );
    let cf64 = h.var(
        "cf64",
        f64_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.flt("1.5"))),
    );
    let cf128 = h.var(
        "cf128",
        f128_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.flt("1.5L"))),
    );
    let ci_n32 = h.var(
        "ci_n32",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(
            h.cast(i32_t, h.un(UnaryOp::Neg, h.name("cf32"))),
        )),
    );
    let ci_n64 = h.var(
        "ci_n64",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(
            h.cast(i32_t, h.un(UnaryOp::Neg, h.name("cf64"))),
        )),
    );
    let ci_n128 = h.var(
        "ci_n128",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(
            h.cast(i32_t, h.un(UnaryOp::Neg, h.name("cf128"))),
        )),
    );
    let ci_nl = h.var(
        "ci_nl",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(
            h.cast(i32_t, h.un(UnaryOp::Neg, h.flt("2.5L"))),
        )),
    );
    // Narrow char > 0xff in ICE
    let ch_big = h.ch_lit(0x1234, CharEncoding::Narrow);
    let ci_chb = h.var(
        "ci_chb",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(ch_big)),
    );
    items.extend([
        cf_self, cf32, cf64, cf128, ci_n32, ci_n64, ci_n128, ci_nl, ci_chb,
    ]);

    // Enum bit-fields (signed 32-bit, unsigned 32-bit, 64-bit) + usual arith (signed i64 + u32, signed i32 long + u32 int)
    let w32 = h.int(32);
    let w64 = h.int(64);
    let s_ebf = h.record(
        RecordKind::Struct,
        Some("SEbf"),
        vec![
            h.field(Some("es"), e_t, Some(w32)),
            h.field(Some("eu"), e_u_t, Some(w32)),
            h.field(Some("e64"), e_64_t, Some(w64)),
        ],
    );
    let s_ebf_t = h.tag(TagKind::Struct, Some("SEbf"));
    items.push(s_ebf);

    let mut stmts = Vec::new();
    let v_sebf = h.var("vsebf", s_ebf_t, DeclFlags::default(), None);
    let v_e = h.var("ve", e_t, DeclFlags::default(), None);
    let v_e64 = h.var("ve64", e_64_t, DeclFlags::default(), None);
    let v_i64 = h.var("vi64", i64_t, DeclFlags::default(), None);
    let v_u32 = h.var("vu32", u32_t, DeclFlags::default(), None);
    let v_i32l = h.var("vi32l", i32_l, DeclFlags::default(), None);
    let v_i16 = h.var("vi16", i16_t, DeclFlags::default(), None);
    let v_i8 = h.var("vi8", i8_t, DeclFlags::default(), None);
    stmts.extend([v_sebf, v_e, v_e64, v_i64, v_u32, v_i32l, v_i16, v_i8]);

    let vsebf_r = h.name("vsebf");
    for fld in ["es", "eu", "e64"] {
        let m = h.member(vsebf_r, fld, false);
        stmts.push(h.expr_stmt(h.un(UnaryOp::Plus, m)));
    }
    // Enum promotion in _Generic & usual arith rank shapes
    let ve_r = h.name("ve");
    let ve64_r = h.name("ve64");
    let vi64_r = h.name("vi64");
    let vu32_r = h.name("vu32");
    let vi32l_r = h.name("vi32l");
    let vi16_r = h.name("vi16");
    let vi8_r = h.name("vi8");
    stmts.push(h.expr_stmt(h.un(UnaryOp::Plus, ve_r)));
    stmts.push(h.expr_stmt(h.un(UnaryOp::Plus, ve64_r)));
    stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, vi64_r, vu32_r)));
    stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, vi32l_r, vu32_r)));
    stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, vi16_r, vi8_r)));

    // _Generic compatibility matrix (rank_shapes_generic_compat):
    // int/uint/long/float/double/long double, arrays, fn ptrs (tt/tf/ft/ff, memo), enum vs int, structs
    let one = h.int(1);
    let g_mat1 = h.generic(
        one,
        vec![
            GenericAssociation {
                ty: Some(i32_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(u32_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(i64_l),
                expr: one,
            },
            GenericAssociation {
                ty: Some(f32_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(f64_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(f64_ld),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(arr2)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(arr3)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(arr_u)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_p1)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_p1_r)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_p_var)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_chr)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_unp)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_unp2)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(e_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(s1_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(s2_t),
                expr: one,
            },
        ],
    );
    // Reverse order for (false, true) and (true, false) in _Generic
    let g_mat2 = h.generic(
        one,
        vec![
            GenericAssociation {
                ty: Some(h.ptr(fn_unp)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_p_var)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_chr)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(h.ptr(fn_int)),
                expr: one,
            },
            GenericAssociation {
                ty: Some(e_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(i32_l),
                expr: one,
            },
            GenericAssociation {
                ty: Some(i32_t),
                expr: one,
            },
            GenericAssociation {
                ty: Some(inc_e_t),
                expr: one,
            },
        ],
    );
    stmts.push(h.expr_stmt(g_mat1));
    stmts.push(h.expr_stmt(g_mat2));

    let body = h.block(stmts);
    items.push(h.func(
        "main",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(body),
    ));
    let _res = h.resolve_items(items);

    // 16-bit target short/int promotion and default_int_rank (W32 -> Long on W16 int)
    let h16 = H::new();
    let s16 = h16.int_ranked(true, IntWidth::W16, IntRank::Short);
    let i32_16 = h16.i32();
    let vs = h16.var("vs", s16, DeclFlags::default(), None);
    let vi32 = h16.var("vi32", i32_16, DeclFlags::default(), None);
    let add16 = h16.bin(BinaryOp::Add, h16.name("vs"), h16.name("vi32"));
    let b16 = h16.block(vec![vs, vi32, h16.expr_stmt(add16)]);
    let f16 = h16.func(
        "f16",
        vec![],
        h16.void(),
        false,
        DeclFlags::default(),
        Some(b16),
    );
    let _res16 = h16.resolve_items_layout(vec![f16], AVR16);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers eval_layout_free_ice, is_structural_const_int, const binary, and layout/offsets"
)]
fn region9_layout_free_ice_const_bin_and_layout() {
    // 1) Layout-free ICE comprehensive matrix (without layout)
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let f64_t = h.f64();
    let bool_t = h.bool_t();
    let void_t = h.void();
    let e_def = h.enum_def(Some("E9"), vec![("E9A", None), ("E9B", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E9"));
    let inc_s_t = h.tag(TagKind::Struct, Some("IncS9"));
    let w3 = h.int(3);
    let s_bf = h.record(
        RecordKind::Struct,
        Some("SBf9"),
        vec![h.field(Some("bf"), i32_t, Some(w3))],
    );
    let s_bf_t = h.tag(TagKind::Struct, Some("SBf9"));

    let mut items = vec![e_def, s_bf];
    let g_rt = h.var("grt", i32_t, DeclFlags::default(), None);
    let g_sbf = h.var("gsbf", s_bf_t, DeclFlags::default(), None);
    let ce_ok = h.var(
        "ce_ok",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.int(2))),
    );
    items.extend([g_rt, g_sbf, ce_ok]);

    let sz = h.n(HirNode::SizeofType(i32_t));
    let sz_inc = h.n(HirNode::SizeofType(inc_s_t));
    let ao_t = h.n(HirNode::AlignofType(i32_t));
    let ao_inc = h.n(HirNode::AlignofType(inc_s_t));
    let grt_r = h.name("grt");
    let m_bf = h.member(h.name("gsbf"), "bf", false);
    let ao_e = h.n(HirNode::AlignofExpr(grt_r));
    let ao_bf = h.n(HirNode::AlignofExpr(m_bf));
    let so_bf = h.n(HirNode::SizeofExpr(m_bf));
    let e9a = h.name("E9A");
    let ce_r = h.name("ce_ok");
    let z = h.int(0);
    let one = h.int(1);
    let neg1 = h.int(-1);
    let sh64 = h.int(64);
    let ch_a = h.ch_lit(u32::from(b'a'), CharEncoding::Narrow);
    let bt = h.n(HirNode::BoolLiteral(true));
    let np = h.n(HirNode::Nullptr);
    let typed_ok = h.int_typed(5, true, IntWidth::W32, IntRank::Int);
    let typed_oor = h.int_typed(999, true, IntWidth::W8, IntRank::Char);
    let raw_oor = h.int(i128::from(u64::MAX) + 5);
    let f15 = h.flt("1.5");
    let str9 = h.str_lit("x", StringEncoding::Narrow);

    // Every expr below is wrapped in StaticAssert (layout-free), forcing eval_layout_free_ice!
    // Use `sz` in combos so eval_const_int returns None and eval_layout_free_ice walks everything.
    let gen_sz = h.generic(
        z,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: sz,
        }],
    );
    let gen_unm = h.generic(
        z,
        vec![GenericAssociation {
            ty: Some(f64_t),
            expr: one,
        }],
    );
    let exprs = [
        // Basic leaves wrapped with `+ sz` or `0 && ...` so eval_const_int returns None
        h.bin(BinaryOp::Add, typed_ok, sz),
        h.bin(BinaryOp::Add, typed_oor, sz),
        h.bin(BinaryOp::Add, raw_oor, sz),
        h.bin(BinaryOp::Add, ch_a, sz),
        h.bin(BinaryOp::Add, bt, sz),
        h.bin(BinaryOp::Add, e9a, sz),
        h.bin(BinaryOp::Add, ce_r, sz),
        h.bin(BinaryOp::Add, sz_inc, sz),
        h.bin(BinaryOp::Add, ao_t, sz),
        h.bin(BinaryOp::Add, ao_inc, sz),
        h.bin(BinaryOp::Add, ao_e, sz),
        h.bin(BinaryOp::Add, ao_bf, sz),
        h.bin(BinaryOp::Add, so_bf, sz),
        h.bin(BinaryOp::Add, gen_sz, one),
        h.bin(BinaryOp::Add, gen_unm, sz),
        h.bin(BinaryOp::Add, str9, sz),
        // Unary on Invalid / NeedsLayout / Value (+, -, !, ~, &)
        h.un(UnaryOp::Plus, sz),
        h.un(UnaryOp::Neg, sz),
        h.un(UnaryOp::Not, sz),
        h.un(UnaryOp::BitNot, sz),
        h.un(UnaryOp::AddressOf, grt_r),
        h.bin(BinaryOp::Add, h.un(UnaryOp::Plus, one), sz),
        h.bin(BinaryOp::Add, h.un(UnaryOp::Neg, one), sz),
        h.bin(BinaryOp::Add, h.un(UnaryOp::Not, one), sz),
        h.bin(BinaryOp::Add, h.un(UnaryOp::BitNot, one), sz),
        h.un(UnaryOp::Plus, grt_r),
        // Cast in eval_layout_free_ice: non-int, immediate float, (bool)nullptr, NeedsLayout, Value, Invalid
        h.bin(BinaryOp::Add, h.cast(i32_t, f15), sz),
        h.bin(BinaryOp::Add, h.cast(bool_t, np), sz),
        h.cast(i32_t, sz),
        h.bin(BinaryOp::Add, h.cast(i32_t, one), sz),
        h.cast(i32_t, grt_r),
        h.bin(BinaryOp::Add, h.cast(i32_t, h.cast(f64_t, one)), sz),
        // LogicalAnd: Invalid, Value(0)+ok/bad, Value(1)+Invalid/NeedsLayout/Value, NeedsLayout+ok/bad
        h.bin(BinaryOp::LogicalAnd, grt_r, sz),
        h.bin(BinaryOp::LogicalAnd, z, sz),
        h.bin(BinaryOp::LogicalAnd, z, grt_r),
        h.bin(BinaryOp::LogicalAnd, one, grt_r),
        h.bin(BinaryOp::LogicalAnd, one, sz),
        h.bin(
            BinaryOp::LogicalAnd,
            one,
            h.bin(BinaryOp::LogicalAnd, z, sz),
        ),
        h.bin(BinaryOp::LogicalAnd, sz, one),
        h.bin(BinaryOp::LogicalAnd, sz, grt_r),
        // LogicalOr: Invalid, Value(1)+ok/bad, Value(0)+Invalid/NeedsLayout/Value, NeedsLayout+ok/bad
        h.bin(BinaryOp::LogicalOr, grt_r, sz),
        h.bin(BinaryOp::LogicalOr, one, sz),
        h.bin(BinaryOp::LogicalOr, one, grt_r),
        h.bin(BinaryOp::LogicalOr, z, grt_r),
        h.bin(BinaryOp::LogicalOr, z, sz),
        h.bin(BinaryOp::LogicalOr, z, h.bin(BinaryOp::LogicalOr, one, sz)),
        h.bin(BinaryOp::LogicalOr, sz, one),
        h.bin(BinaryOp::LogicalOr, sz, grt_r),
        // Binary div/rem by 0, shifts (bad shift, neg lhs, enum/bool/unsigned, valid)
        h.bin(BinaryOp::Div, sz, z),
        h.bin(BinaryOp::Rem, sz, z),
        h.bin(BinaryOp::Shl, sz, sh64),
        h.bin(BinaryOp::Shl, neg1, sz),
        h.bin(BinaryOp::Shl, e9a, sz),
        h.bin(BinaryOp::Shl, bt, sz),
        h.bin(BinaryOp::Shr, h.cast(u32_t, sz), one),
        h.bin(BinaryOp::Shl, sz, one),
        h.bin(BinaryOp::Add, h.bin(BinaryOp::Add, one, one), sz),
        // Ternary in eval_layout_free_ice: Invalid, Value(1/0) x ok/bad untaken x Invalid/NeedsLayout/Value, NeedsLayout x ok/bad
        h.ternary(grt_r, sz, one),
        h.ternary(one, sz, one),
        h.ternary(one, one, sz),
        h.ternary(one, grt_r, sz),
        h.ternary(one, sz, grt_r),
        h.ternary(z, sz, one),
        h.ternary(z, sz, h.cast(bool_t, np)),
        h.ternary(sz, one, one),
        h.ternary(sz, one, grt_r),
        h.ternary(sz, grt_r, one),
        // Structural const int with untaken gen/alignof/ternary/unary
        h.bin(BinaryOp::LogicalAnd, z, gen_sz),
        h.bin(BinaryOp::LogicalAnd, z, ao_t),
        h.bin(BinaryOp::LogicalAnd, z, ao_e),
        h.bin(BinaryOp::LogicalAnd, z, ao_bf),
        h.bin(BinaryOp::LogicalAnd, z, h.ternary(one, one, one)),
        h.bin(BinaryOp::LogicalAnd, z, h.un(UnaryOp::Plus, one)),
        h.bin(BinaryOp::LogicalAnd, z, h.cast(bool_t, np)),
        h.bin(BinaryOp::LogicalAnd, z, e9a),
        h.bin(BinaryOp::LogicalAnd, z, h.bin(BinaryOp::Add, one, sz)),
    ];
    for cond in exprs {
        items.push(h.n(HirNode::StaticAssert {
            cond,
            message: None,
        }));
    }

    // Unsigned sub/mul, signed div/rem with -1 (non-MIN & MIN), signed shl overflow, -E9A
    let u1 = h.int_typed(1, false, IntWidth::W32, IntRank::Int);
    let u2 = h.int_typed(2, false, IntWidth::W32, IntRank::Int);
    let neg5 = h.int(-5);
    let imin = h.int_typed(i128::from(i32::MIN), true, IntWidth::W32, IntRank::Int);
    let sh31 = h.int(31);
    for (idx, e) in [
        h.bin(BinaryOp::Sub, u1, u2),
        h.bin(BinaryOp::Mul, u1, u2),
        h.bin(BinaryOp::Div, neg5, neg1),
        h.bin(BinaryOp::Rem, neg5, neg1),
        h.bin(BinaryOp::Div, imin, neg1),
        h.bin(BinaryOp::Rem, imin, neg1),
        h.bin(BinaryOp::Shl, one, sh31),
        h.un(UnaryOp::Neg, e9a),
    ]
    .into_iter()
    .enumerate()
    {
        items.push(h.var(
            &format!("cb_{idx}"),
            i32_t,
            flags_constexpr(),
            Some(HirInit::Expr(e)),
        ));
    }
    let _ = (e_t, void_t);
    let _res = h.resolve_items(items);

    // 2) Layout & field offset edge cases (with LP64 and AVR16):
    // alignof(int[4]), sizeof(VLA), alignof(incomplete), union with incomplete field,
    // size > max_size_t on AVR16, record_field_offset (union, zero-width bitfield, overflowing bitfield unit, target bitfield)
    let hl = H::new();
    let i32_l = hl.i32();
    let void_l = hl.void();
    let ptr_i32_l = hl.ptr(i32_l);
    let arr4 = hl.arr(i32_l, Some(4));
    let inc_s = hl.tag(TagKind::Struct, Some("IncLay"));
    let u_inc = hl.record(
        RecordKind::Union,
        Some("UInc"),
        vec![hl.field(Some("a"), inc_s, None)],
    );
    let u_inc_t = hl.tag(TagKind::Union, Some("UInc"));
    let u_ok = hl.record(
        RecordKind::Union,
        Some("UOk"),
        vec![
            hl.field(Some("a"), i32_l, None),
            hl.field(Some("b"), i32_l, None),
        ],
    );
    let u_ok_t = hl.tag(TagKind::Union, Some("UOk"));
    let w0 = hl.int(0);
    let w20 = hl.int(20);
    let s_off = hl.record(
        RecordKind::Struct,
        Some("SOff"),
        vec![
            hl.field(Some("b1"), i32_l, Some(w20)),
            hl.field(Some("b2"), i32_l, Some(w20)),
            hl.field(None, i32_l, Some(w0)),
            hl.field(Some("after"), i32_l, None),
        ],
    );
    let s_off_t = hl.tag(TagKind::Struct, Some("SOff"));
    let g_uok = hl.var("g_uok", u_ok_t, DeclFlags::default(), None);
    let g_soff = hl.var("g_soff", s_off_t, DeclFlags::default(), None);
    let g_incs = hl.var("g_incs", inc_s, flags_storage(StorageClass::Extern), None);

    // Static pointer comparisons trigger record_field_offset on SOff and UOk!
    let p_after = hl.un(
        UnaryOp::AddressOf,
        hl.member(hl.name("g_soff"), "after", false),
    );
    let p_ub = hl.un(UnaryOp::AddressOf, hl.member(hl.name("g_uok"), "b", false));
    let ce_p1 = hl.var(
        "ce_p1",
        ptr_i32_l,
        flags_constexpr(),
        Some(HirInit::Expr(p_after)),
    );
    let ce_p2 = hl.var(
        "ce_p2",
        ptr_i32_l,
        flags_constexpr(),
        Some(HirInit::Expr(p_ub)),
    );
    let sa_ao_arr = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::AlignofType(arr4)),
        message: None,
    });
    let sa_so_uinc = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::SizeofType(u_inc_t)),
        message: None,
    });
    let sa_ao_inc = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::AlignofType(inc_s)),
        message: None,
    });
    let sa_ao_inc_e = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::AlignofExpr(hl.name("g_incs"))),
        message: None,
    });
    let sa_so_inc_e = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::SizeofExpr(hl.name("g_incs"))),
        message: None,
    });
    // VLA sizeof in function with layout
    let n_v = hl.var("n", i32_l, DeclFlags::default(), None);
    let vla_t = hl.arr_expr(i32_l, hl.name("n"));
    let sa_vla = hl.n(HirNode::StaticAssert {
        cond: hl.n(HirNode::SizeofType(vla_t)),
        message: None,
    });
    let fb = hl.block(vec![n_v, sa_vla]);
    let fl = hl.func("fl", vec![], void_l, false, DeclFlags::default(), Some(fb));
    let _res_l = hl.resolve_items_layout(
        vec![
            u_inc,
            u_ok,
            s_off,
            g_uok,
            g_soff,
            g_incs,
            ce_p1,
            ce_p2,
            sa_ao_arr,
            sa_so_uinc,
            sa_ao_inc,
            sa_ao_inc_e,
            sa_so_inc_e,
            fl,
        ],
        LP64,
    );

    // Oversized array/struct > max_size_t on 16-bit pointer target (AVR16: max_size_t = 65535)
    let h16 = H::new();
    let i32_16 = h16.i32();
    let arr_huge = h16.arr(i32_16, Some(20_000)); // 80,000 bytes > 65,535
    let s_huge = h16.record(
        RecordKind::Struct,
        Some("SHuge"),
        vec![
            h16.field(Some("a"), h16.arr(i32_16, Some(10_000)), None),
            h16.field(Some("b"), h16.arr(i32_16, Some(10_000)), None),
        ],
    );
    let s_huge_t = h16.tag(TagKind::Struct, Some("SHuge"));
    let g_sh = h16.var("g_sh", s_huge_t, DeclFlags::default(), None);
    let sa_ah = h16.n(HirNode::StaticAssert {
        cond: h16.n(HirNode::SizeofType(arr_huge)),
        message: None,
    });
    let sa_sh = h16.n(HirNode::StaticAssert {
        cond: h16.n(HirNode::SizeofType(s_huge_t)),
        message: None,
    });
    let p_shb = h16.un(UnaryOp::AddressOf, h16.member(h16.name("g_sh"), "b", false));
    let ce_shb = h16.var(
        "ce_shb",
        h16.ptr(h16.void()),
        flags_constexpr(),
        Some(HirInit::Expr(p_shb)),
    );
    let _res16 = h16.resolve_items_layout(vec![s_huge, g_sh, sa_ah, sa_sh, ce_shb], AVR16);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers f128 (Decimal128) eval/cmp/casts and non-immediate float arithmetic paths"
)]
fn region10_f128_and_non_immediate_floats() {
    let h = H::new();
    let i32_t = h.i32();
    let u32_t = h.u32();
    let bool_t = h.bool_t();
    let f32_t = h.f32();
    let f64_t = h.f64();
    let f128_t = h.f128();
    let e_def = h.enum_def(Some("E10"), vec![("E10A", None), ("E10B", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E10"));

    let mut items = vec![e_def];
    let g_rt = h.var("grt10", i32_t, DeclFlags::default(), None);
    items.push(g_rt);

    let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(name, ty, flags_constexpr(), Some(HirInit::Expr(e))));
    };
    let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(
            name,
            ty,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(e)),
        ));
    };

    // 1) True 128-bit float (`dl` / Decimal128 => bits=128!)
    let d15 = h.flt("1.5dl");
    let d25 = h.flt("2.5dl");
    let d0 = h.flt("0.0dl");
    let d_huge = h.flt("1e4932dl");
    let d_small = h.flt("0.5dl");
    let d_neg_small = h.flt("-0.5dl");
    let d_neg2 = h.flt("-2.5dl");
    let d_neg_big = h.flt("-1e20dl");
    let d_pos_big = h.flt("1e20dl");
    let d_e115 = h.flt("1e35dl");
    let d_e200 = h.flt("1e60dl");
    let d_inf = h.bin(BinaryOp::Div, d15, d0);
    let d_nan = h.bin(BinaryOp::Div, d0, d0);
    let d_ovf = h.bin(BinaryOp::Mul, d_huge, d_huge);
    let d_add_inf = h.bin(BinaryOp::Add, d_inf, d15);
    let d_add_inf2 = h.bin(BinaryOp::Add, d15, d_inf);
    let one = h.int(1);
    let zero = h.int(0);

    // Unary + and - on f128 (non-immediate and immediate) & f32
    let d_sum = h.bin(BinaryOp::Add, d15, d25);
    let f32_sum = h.bin(BinaryOp::Add, h.flt("1.5f"), h.flt("2.5f"));
    add_ce(&mut items, "u_p128", f128_t, h.un(UnaryOp::Plus, d_sum));
    add_ce(&mut items, "u_n128", f128_t, h.un(UnaryOp::Neg, d_sum));
    add_ce(&mut items, "u_p32", f32_t, h.un(UnaryOp::Plus, f32_sum));
    add_ce(&mut items, "u_n32", f32_t, h.un(UnaryOp::Neg, f32_sum));
    // eval_immediate_float_const with negate = true on F128 (L12832!)
    add_ce(
        &mut items,
        "imm_n128",
        i32_t,
        h.cast(i32_t, h.un(UnaryOp::Neg, d15)),
    );

    // f128 binary ops +, -, *, / (strict & non-strict, div0, NaN, overflow, non-finite operand, Rem)
    for (idx, op) in [BinaryOp::Add, BinaryOp::Sub, BinaryOp::Mul, BinaryOp::Div]
        .into_iter()
        .enumerate()
    {
        add_ce(
            &mut items,
            &format!("d128_b_{idx}"),
            f128_t,
            h.bin(op, d15, d25),
        );
    }
    add_ce(&mut items, "d128_d0", f128_t, d_inf);
    add_ce(&mut items, "d128_nan", f128_t, d_nan);
    add_ce(&mut items, "d128_ovf", f128_t, d_ovf);
    add_ce(
        &mut items,
        "d128_rem",
        f128_t,
        h.bin(BinaryOp::Rem, d15, d25),
    );
    add_st(&mut items, "st_d128_d0", i32_t, h.cast(i32_t, d_inf));
    add_st(&mut items, "st_d128_nan", i32_t, h.cast(i32_t, d_nan));
    add_st(&mut items, "st_d128_ovf", i32_t, h.cast(i32_t, d_ovf));
    add_st(&mut items, "st_d128_inf1", i32_t, h.cast(i32_t, d_add_inf));
    add_st(&mut items, "st_d128_inf2", i32_t, h.cast(i32_t, d_add_inf2));

    // f32 and f64 NaN & non-finite operand branches in strict mode
    let f32_0 = h.flt("0.0f");
    let f32_1 = h.flt("1.0f");
    let f32_inf = h.bin(BinaryOp::Div, f32_1, f32_0);
    let f32_nan_add = h.bin(BinaryOp::Sub, f32_inf, f32_inf);
    let f32_inf_ok = h.bin(BinaryOp::Add, f32_inf, f32_1);
    let f32_inf_ok2 = h.bin(BinaryOp::Add, f32_1, f32_inf);
    let f64_inf = h.bin(BinaryOp::Div, h.flt("1.0"), h.flt("0.0"));
    let f64_inf_ok2 = h.bin(BinaryOp::Add, h.flt("1.0"), f64_inf);
    add_st(&mut items, "st_f32_nan", f32_t, f32_nan_add);
    add_st(&mut items, "st_f32_inf1", f32_t, f32_inf_ok);
    add_st(&mut items, "st_f32_inf2", f32_t, f32_inf_ok2);
    add_st(&mut items, "st_f64_inf2", f64_t, f64_inf_ok2);

    // Narrowing f128 -> f32 and f128 -> f64 (finite, inf, overflow in strict & non-strict)
    add_ce(&mut items, "n32_ok", f32_t, h.cast(f32_t, d15));
    add_ce(&mut items, "n32_ov", f32_t, h.cast(f32_t, d_huge));
    add_st(
        &mut items,
        "st_n32_ov",
        i32_t,
        h.cast(i32_t, h.cast(f32_t, d_huge)),
    );
    add_st(
        &mut items,
        "st_n32_inf",
        i32_t,
        h.cast(i32_t, h.cast(f32_t, d_inf)),
    );
    add_ce(&mut items, "n64_ok", f64_t, h.cast(f64_t, d15));
    add_ce(&mut items, "n64_ov", f64_t, h.cast(f64_t, d_huge));
    add_st(
        &mut items,
        "st_n64_ov",
        i32_t,
        h.cast(i32_t, h.cast(f64_t, d_huge)),
    );
    add_st(
        &mut items,
        "st_n64_inf",
        i32_t,
        h.cast(i32_t, h.cast(f64_t, d_inf)),
    );
    // Non-strict int -> f32
    add_st(
        &mut items,
        "st_i_f32",
        i32_t,
        h.cast(i32_t, h.cast(f32_t, one)),
    );

    // f128 ternary (L4843-4845) & f128 CL (Empty, Expr, NonScalar)
    add_ce(&mut items, "t_d128", f128_t, h.ternary(one, d15, d25));
    add_ce(
        &mut items,
        "cl_d128_e",
        f128_t,
        h.clit(f128_t, HirInit::List(vec![])),
    );
    add_ce(
        &mut items,
        "cl_d128_x",
        f128_t,
        h.clit(f128_t, HirInit::Expr(d15)),
    );
    let cl_d128_ns = h.clit(
        f128_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(d15),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(d25),
            },
        ]),
    );
    add_ce(&mut items, "cl_d128_ns", f128_t, cl_d128_ns);

    // f128 comparisons (all 6 ops -> L4916-4935!)
    for (idx, op) in [
        BinaryOp::Eq,
        BinaryOp::Ne,
        BinaryOp::Lt,
        BinaryOp::Le,
        BinaryOp::Gt,
        BinaryOp::Ge,
    ]
    .into_iter()
    .enumerate()
    {
        add_ce(
            &mut items,
            &format!("dcmp_{idx}"),
            i32_t,
            h.bin(op, d15, d25),
        );
    }

    // cast_const_f128_to_int full matrix (L14413-14476!)
    add_ce(&mut items, "f128_e", e_t, h.cast(e_t, d15));
    add_ce(&mut items, "f128_s_ok", i32_t, h.cast(i32_t, d15));
    add_ce(&mut items, "f128_s_sm", i32_t, h.cast(i32_t, d_small));
    add_ce(&mut items, "f128_s_neg", i32_t, h.cast(i32_t, d_neg2));
    add_st(&mut items, "f128_s_nbig", i32_t, h.cast(i32_t, d_neg_big));
    add_st(&mut items, "f128_s_pbig", i32_t, h.cast(i32_t, d_pos_big));
    add_st(&mut items, "f128_s_e115", i32_t, h.cast(i32_t, d_e115));
    add_st(&mut items, "f128_s_e200", i32_t, h.cast(i32_t, d_e200));
    add_st(&mut items, "f128_s_inf", i32_t, h.cast(i32_t, d_inf));
    add_ce(&mut items, "f128_u_ok", u32_t, h.cast(u32_t, d15));
    add_ce(&mut items, "f128_u_nsm", u32_t, h.cast(u32_t, d_neg_small));
    add_st(&mut items, "f128_u_neg", u32_t, h.cast(u32_t, d_neg2));
    add_st(&mut items, "f128_u_big", u32_t, h.cast(u32_t, d_pos_big));
    add_ce(&mut items, "f128_b", bool_t, h.cast(bool_t, d15));

    // 2) Non-immediate float expression `(1.0 + 0.5)` so eval_const_int_guarded returns None!
    // Unlocks eval_const_arith_int_guarded (L4420-4484), eval_const_bool_guarded (L6165, L6242, L6247),
    // and is_const_expr_mode_inner (L7329, L7545-7567)!
    let f1 = h.flt("1.0");
    let f05 = h.flt("0.5");
    let f0 = h.flt("0.0");
    let f_ni = h.bin(BinaryOp::Add, f1, f05); // 1.5 non-immediate!
    let f_ni0 = h.bin(BinaryOp::Add, f0, f0); // 0.0 non-immediate!
    let f_ni_neg = h.bin(BinaryOp::Sub, f0, f1); // -1.0 non-immediate!
    let f_ni_40 = h.bin(BinaryOp::Add, h.flt("20.0"), h.flt("20.0")); // 40.0 non-immediate!
    let f_ni_imin = h.bin(BinaryOp::Add, h.flt("-2147483648.0"), f0);

    let ni_i = h.cast(i32_t, f_ni);
    let ni_i0 = h.cast(i32_t, f_ni0);
    let ni_neg = h.cast(i32_t, f_ni_neg);
    let ni_40 = h.cast(i32_t, f_ni_40);
    let ni_imin = h.cast(i32_t, f_ni_imin);
    let ni_u = h.cast(u32_t, f_ni);
    let ni_e = h.cast(e_t, f_ni);
    let ni_b = h.cast(bool_t, f_ni);

    add_ce(&mut items, "ni_plus", i32_t, h.un(UnaryOp::Plus, ni_i));
    add_ce(&mut items, "ni_neg", i32_t, h.un(UnaryOp::Neg, ni_i));
    add_ce(&mut items, "ni_bnot", i32_t, h.un(UnaryOp::BitNot, ni_i));
    add_ce(&mut items, "ni_cbool", i32_t, h.cast(bool_t, f_ni));
    add_ce(
        &mut items,
        "ni_cint",
        i32_t,
        h.cast(i32_t, h.un(UnaryOp::Plus, ni_i)),
    );
    add_ce(&mut items, "ni_lt", i32_t, h.bin(BinaryOp::Lt, ni_i, one));
    add_ce(&mut items, "ni_add", i32_t, h.bin(BinaryOp::Add, ni_i, one));
    // eval_const_bool_guarded L6165, L6242, L6247!
    add_ce(&mut items, "nib_cast", bool_t, ni_i);
    add_ce(&mut items, "nib_eq", bool_t, h.bin(BinaryOp::Eq, ni_i, one));
    add_ce(
        &mut items,
        "nib_add",
        bool_t,
        h.bin(BinaryOp::Add, ni_i, one),
    );
    // CompoundLiteral of struct in eval_const_arith_int_guarded & eval_const_bool_guarded
    let s10 = h.record(
        RecordKind::Struct,
        Some("S10"),
        vec![h.field(Some("a"), i32_t, None)],
    );
    let s10_t = h.tag(TagKind::Struct, Some("S10"));
    items.push(s10);
    let cl_s10 = h.clit(
        s10_t,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    add_ce(&mut items, "nib_cls", bool_t, cl_s10);
    // is_const_expr_mode_inner: neg overflow (L7329), div0 (L7545), bad shifts (L7549-7567)!
    add_st(
        &mut items,
        "st_ni_neg_ov",
        i32_t,
        h.un(UnaryOp::Neg, ni_imin),
    );
    add_st(
        &mut items,
        "st_ni_div0",
        i32_t,
        h.bin(BinaryOp::Div, ni_i, ni_i0),
    );
    add_st(
        &mut items,
        "st_ni_shl40",
        i32_t,
        h.bin(BinaryOp::Shl, ni_i, ni_40),
    );
    add_st(
        &mut items,
        "st_ni_shlneg",
        i32_t,
        h.bin(BinaryOp::Shl, ni_neg, ni_i),
    );
    add_st(
        &mut items,
        "st_ni_shlu",
        u32_t,
        h.bin(BinaryOp::Shr, ni_u, ni_40),
    );
    add_st(
        &mut items,
        "st_ni_shle",
        i32_t,
        h.bin(BinaryOp::Shl, ni_e, ni_40),
    );
    add_st(
        &mut items,
        "st_ni_shlb",
        i32_t,
        h.bin(BinaryOp::Shl, ni_b, ni_40),
    );
    add_st(
        &mut items,
        "st_ni_shlok",
        i32_t,
        h.bin(BinaryOp::Shl, ni_i, ni_i),
    );
    // Also exercise compound literal in eval_const_arith_int_guarded inside function (`self.func.is_some()` false branch)
    let cl_i_loc = h.clit(i32_t, HirInit::Expr(ni_i));
    let ce_loc_cl = h.var(
        "ce_lcl",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(cl_i_loc)),
    );
    let f_loc = h.func(
        "f10",
        vec![],
        h.void(),
        false,
        DeclFlags::default(),
        Some(h.block(vec![ce_loc_cl])),
    );
    items.push(f_loc);

    let _ = zero;
    let _res = h.resolve_items(items);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers static addr, layout-free const_expr_mode, is_void_deref, and pointer/member offset edges"
)]
fn region11_static_addr_and_const_expr_deep() {
    let h = H::new();
    let i32_t = h.i32();
    let i8_t = h.i8();
    let bool_t = h.bool_t();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let ptr_i32 = h.ptr(i32_t);
    let ptr_i8 = h.ptr(i8_t);
    let arr4 = h.arr(i32_t, Some(4));
    let ptr_arr4 = h.ptr(arr4);
    let fn_t = h.fn_ty(vec![], void_t, false);
    let fn_ptr_t = h.ptr(fn_t);

    let e_def = h.enum_def(Some("E11"), vec![("E11A", None)]);
    let e_t = h.tag(TagKind::Enum, Some("E11"));
    let inc_s_t = h.tag(TagKind::Struct, Some("IncS11"));
    let s11 = h.record(
        RecordKind::Struct,
        Some("S11"),
        vec![
            h.field(Some("a"), i32_t, None),
            h.field(Some("bf"), i32_t, Some(h.int(3))),
        ],
    );
    let s11_t = h.tag(TagKind::Struct, Some("S11"));

    let mut items = vec![e_def, s11];
    let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
    let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
    let garr = h.var("garr", arr4, DeclFlags::default(), None);
    let gp = h.var("gp", ptr_i32, DeclFlags::default(), None);
    let g_s11 = h.var("gs11", s11_t, DeclFlags::default(), None);
    let g_incs = h.var("gincs", inc_s_t, flags_storage(StorageClass::Extern), None);
    let g_ce_arr = h.var(
        "g_ce_arr",
        arr4,
        flags_constexpr(),
        Some(HirInit::List(vec![])),
    );
    let fn11 = h.func("fn11", vec![], void_t, false, DeclFlags::default(), None);
    items.extend([g1, g2, garr, gp, g_s11, g_incs, g_ce_arr, fn11]);

    let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(name, ty, flags_constexpr(), Some(HirInit::Expr(e))));
    };
    let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
        items.push(h.var(
            name,
            ty,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(e)),
        ));
    };

    let g1_r = h.name("g1");
    let g2_r = h.name("g2");
    let garr_r = h.name("garr");
    let gp_r = h.name("gp");
    let gs11_r = h.name("gs11");
    let gincs_r = h.name("gincs");
    let fn11_r = h.name("fn11");
    let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
    let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
    let addr_garr = h.un(UnaryOp::AddressOf, garr_r);
    let addr_fn11 = h.un(UnaryOp::AddressOf, fn11_r);
    let addr_gs11 = h.un(UnaryOp::AddressOf, gs11_r);
    let addr_gincs = h.un(UnaryOp::AddressOf, gincs_r);
    let np = h.n(HirNode::Nullptr);
    let zero = h.int(0);
    let one = h.int(1);
    let sz_i = h.n(HirNode::SizeofType(i32_t));
    let f_ni = h.bin(BinaryOp::Add, h.flt("1.0"), h.flt("0.5"));
    let ni_i = h.cast(i32_t, f_ni);

    // 1) eval_const_static_addr_guarded missed closures:
    // L6682 (StringLiteral), L6723/L6731 (Deref yielding Array/Function & null deref),
    // L6761 (ptr + arith_int), L6911 (arr[arith_int]), L7143/L7859 (&gp[0])
    let str11 = h.str_lit("abc", StringEncoding::Narrow);
    add_ce(&mut items, "cp_str", ptr_i8, str11);
    add_ce(
        &mut items,
        "cp_darr",
        ptr_i32,
        h.un(UnaryOp::Deref, addr_garr),
    );
    add_ce(
        &mut items,
        "cp_dfn",
        fn_ptr_t,
        h.un(UnaryOp::Deref, addr_fn11),
    );
    let deref_null_arr = h.un(UnaryOp::Deref, h.cast(ptr_arr4, zero));
    add_ce(&mut items, "cp_dnull", ptr_i32, deref_null_arr);
    add_ce(
        &mut items,
        "cp_padd_ni",
        ptr_i32,
        h.bin(BinaryOp::Add, garr_r, ni_i),
    );
    add_ce(
        &mut items,
        "cp_idx_ni",
        ptr_i32,
        h.un(UnaryOp::AddressOf, h.idx(garr_r, ni_i)),
    );
    let addr_gp0 = h.un(UnaryOp::AddressOf, h.idx(gp_r, zero));
    add_st(&mut items, "st_gp0", ptr_i32, addr_gp0);
    add_ce(
        &mut items,
        "b_gp0",
        bool_t,
        h.bin(BinaryOp::Eq, addr_gp0, addr_gp0),
    );
    // CompoundLiteral array/ptr/int in eval_const_static_addr_guarded & static_base_of
    let cl_a = h.clit(
        arr4,
        HirInit::List(vec![InitEntry {
            designators: vec![],
            value: HirInit::Expr(one),
        }]),
    );
    let cl_pe = h.clit(ptr_void, HirInit::List(vec![]));
    let cl_pns = h.clit(
        ptr_void,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(np),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(np),
            },
        ]),
    );
    let cl_int = h.clit(i32_t, HirInit::Expr(one));
    add_ce(&mut items, "cp_cla", ptr_i32, cl_a);
    add_ce(&mut items, "cp_clpe", ptr_void, cl_pe);
    add_ce(&mut items, "cp_clpns", ptr_void, cl_pns);
    add_ce(&mut items, "cp_clint", ptr_void, cl_int);
    add_ce(&mut items, "cp_cast1", ptr_void, h.cast(ptr_void, one));
    add_ce(
        &mut items,
        "cp_t_badun",
        ptr_i32,
        h.ternary(one, addr_g1, g1_r),
    );
    // One-past-end constexpr pointer without layout -> eval_const_bool_guarded L6028 `_ => None`
    add_ce(
        &mut items,
        "cp_op",
        ptr_i32,
        h.bin(BinaryOp::Add, addr_g1, one),
    );
    add_ce(&mut items, "b_cp_op", bool_t, h.name("cp_op"));
    // eval_const_ptr_cmp with unknown nonnull, one-past-end, non-ptr, same base ternary
    add_ce(
        &mut items,
        "b_cmp_op",
        bool_t,
        h.bin(BinaryOp::Eq, h.name("cp_op"), addr_g1),
    );
    add_ce(
        &mut items,
        "b_cmp_np_unk",
        bool_t,
        h.bin(BinaryOp::Eq, np, h.name("cp_op")),
    );
    add_ce(
        &mut items,
        "b_cmp_unk_np",
        bool_t,
        h.bin(BinaryOp::Eq, h.name("cp_op"), np),
    );
    add_ce(
        &mut items,
        "b_cmp_np0",
        bool_t,
        h.bin(BinaryOp::Eq, np, zero),
    );
    add_ce(
        &mut items,
        "b_sb_tern",
        bool_t,
        h.bin(BinaryOp::Eq, h.ternary(g1_r, addr_g1, addr_g1), addr_g1),
    );
    // apply_static_ptr_index_offset on func ptr, incomplete struct ptr (+0 and +1)
    add_ce(
        &mut items,
        "cp_fn0",
        fn_ptr_t,
        h.bin(BinaryOp::Add, fn11_r, zero),
    );
    add_ce(
        &mut items,
        "cp_inc0",
        ptr_void,
        h.bin(BinaryOp::Add, addr_gincs, zero),
    );
    add_ce(
        &mut items,
        "cp_inc1",
        ptr_void,
        h.bin(BinaryOp::Add, addr_gincs, one),
    );
    // apply_static_member_offset on bitfield and on function ptr
    let m_bf = h.member(gs11_r, "bf", false);
    add_ce(
        &mut items,
        "cp_mbf",
        ptr_void,
        h.un(UnaryOp::AddressOf, m_bf),
    );

    // 2) Layout-free is_const_expr_mode_inner:
    // AlignofExpr (L7265), AlignofType (L7270), SizeofExpr (L7278), EnumConst (L7299),
    // LogicalAnd/Or short-circuit (L7361), Cast to Ptr via StaticBase::Null (L7639),
    // Cast to Enum unevaluated (L7702-7716), !allow_addr checks (L7335, L7351, L7730),
    // invalid binary addr combos (+, -, *, float+ptr)
    add_st(&mut items, "lf_aoe", i32_t, h.n(HirNode::AlignofExpr(g1_r)));
    add_st(
        &mut items,
        "lf_aot",
        i32_t,
        h.n(HirNode::AlignofType(i32_t)),
    );
    add_st(&mut items, "lf_soe", i32_t, h.n(HirNode::SizeofExpr(g1_r)));
    add_st(
        &mut items,
        "lf_en",
        i32_t,
        h.bin(BinaryOp::Add, h.name("E11A"), sz_i),
    );
    add_st(
        &mut items,
        "lf_and1",
        i32_t,
        h.bin(BinaryOp::LogicalAnd, one, sz_i),
    );
    add_st(
        &mut items,
        "lf_and0",
        i32_t,
        h.bin(BinaryOp::LogicalAnd, zero, sz_i),
    );
    add_st(
        &mut items,
        "lf_or1",
        i32_t,
        h.bin(BinaryOp::LogicalOr, one, sz_i),
    );
    add_st(
        &mut items,
        "lf_or0",
        i32_t,
        h.bin(BinaryOp::LogicalOr, zero, sz_i),
    );
    add_st(
        &mut items,
        "lf_pcast_sb",
        ptr_void,
        h.cast(ptr_void, h.clit(ptr_void, HirInit::List(vec![]))),
    );
    add_st(
        &mut items,
        "lf_en_un",
        i32_t,
        h.ternary(zero, h.cast(e_t, one), one),
    );
    add_st(
        &mut items,
        "lf_cl_noa",
        i32_t,
        h.bin(BinaryOp::Add, h.clit(ptr_void, HirInit::List(vec![])), one),
    );
    add_st(&mut items, "lf_pplus", i32_t, h.un(UnaryOp::Plus, addr_g1));
    add_st(
        &mut items,
        "lf_deref_noa",
        i32_t,
        h.bin(BinaryOp::Add, h.un(UnaryOp::Deref, addr_garr), one),
    );
    add_st(
        &mut items,
        "lf_pp_add",
        i32_t,
        h.bin(BinaryOp::Add, addr_g1, addr_g2),
    );
    add_st(
        &mut items,
        "lf_pp_sub",
        i32_t,
        h.bin(BinaryOp::Sub, addr_g1, addr_g2),
    );
    add_st(
        &mut items,
        "lf_ip_sub",
        i32_t,
        h.bin(BinaryOp::Sub, one, addr_g1),
    );
    add_st(
        &mut items,
        "lf_fn_sub",
        ptr_void,
        h.bin(BinaryOp::Sub, fn11_r, one),
    );
    add_st(
        &mut items,
        "lf_flt_p",
        i32_t,
        h.bin(BinaryOp::Add, h.flt("1.5"), addr_g1),
    );
    add_st(
        &mut items,
        "lf_flt_rt",
        i32_t,
        h.bin(BinaryOp::Add, h.flt("1.5"), g1_r),
    );
    add_st(
        &mut items,
        "lf_ce_arr",
        i32_t,
        h.bin(BinaryOp::Add, h.name("g_ce_arr"), one),
    );
    // Unevaluated member/arrow/index in is_static_address_expr_mode
    let un_mem = h.ternary(
        zero,
        h.un(UnaryOp::AddressOf, h.member(gs11_r, "a", false)),
        addr_g1,
    );
    let un_arr_m = h.ternary(
        zero,
        h.un(UnaryOp::AddressOf, h.member(addr_gs11, "a", true)),
        addr_g1,
    );
    let un_idx = h.ternary(zero, h.un(UnaryOp::AddressOf, h.idx(garr_r, zero)), addr_g1);
    add_st(&mut items, "lf_un_mem", ptr_i32, un_mem);
    add_st(&mut items, "lf_un_arrm", ptr_i32, un_arr_m);
    add_st(&mut items, "lf_un_idx", ptr_i32, un_idx);

    // 3) Function with:
    // - local static var & array in constexpr pointers (L6704-6712, L6869-6874!)
    // - local constexpr int + sizeof(int) (L7310-7313!)
    // - is_void_deref via _Generic (L9496-9497!)
    // - (*fn_ptr) = 1 (check_modifiable_lvalue Function L9218!)
    // - ++incomplete_enum (L9263!), ptr *= 1 & float %= 1 (L9330, L9342!)
    // - complete enum passed to unprototyped fn (L10187!)
    let ls_i = h.var("ls_i", i32_t, flags_storage(StorageClass::Static), None);
    let ls_a = h.var("ls_a", arr4, flags_storage(StorageClass::Static), None);
    let lce = h.var("lce", i32_t, flags_constexpr(), Some(HirInit::Expr(one)));
    let v_vp = h.var("vvp", ptr_void, DeclFlags::default(), None);
    let v_fp = h.var("vfp", fn_ptr_t, DeclFlags::default(), None);
    let v_ie = h.var(
        "vie",
        h.tag(TagKind::Enum, Some("IncE11")),
        flags_storage(StorageClass::Extern),
        None,
    );
    let v_e = h.var("ve", e_t, DeclFlags::default(), None);
    let v_f = h.var("vf", h.f64(), DeclFlags::default(), None);
    let v_p = h.var("vp", ptr_i32, DeclFlags::default(), None);

    let cp_lsi = h.var(
        "cp_lsi",
        ptr_i32,
        flags_constexpr(),
        Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("ls_i")))),
    );
    let cp_lsa = h.var(
        "cp_lsa",
        ptr_i32,
        flags_constexpr(),
        Some(HirInit::Expr(h.name("ls_a"))),
    );
    let st_lce_sz = h.var(
        "st_lce_sz",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(BinaryOp::Add, h.name("lce"), sz_i))),
    );
    // is_void_deref in ExprStmt / Comma (calls check_evaluated_expr -> is_void_deref!)
    let vd = h.un(UnaryOp::Deref, h.name("vvp"));
    let gen_vd = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(i32_t),
            expr: vd,
        }],
    );
    let gen_vd_unm = h.generic(
        zero,
        vec![GenericAssociation {
            ty: Some(h.f64()),
            expr: vd,
        }],
    );
    let st_vd1 = h.expr_stmt(h.comma(gen_vd, zero));
    let st_vd2 = h.expr_stmt(h.comma(gen_vd_unm, zero));
    // (*fn_ptr) = 1
    let deref_fp = h.un(UnaryOp::Deref, h.name("vfp"));
    let st_fn_assign = h.expr_stmt(h.assign(None, deref_fp, one));
    // ++vie, vp *= 1, vf %= 1
    let st_inc_ie = h.expr_stmt(h.un(UnaryOp::PreInc, h.name("vie")));
    let st_mul_p = h.expr_stmt(h.assign(Some(BinaryOp::Mul), h.name("vp"), one));
    let st_rem_f = h.expr_stmt(h.assign(Some(BinaryOp::Rem), h.name("vf"), one));
    // Call unprototyped fn with complete enum
    let fn_unp = h.func(
        "fn_unp11",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().mark_unprototyped_function(fn_unp);
    let st_call_e = h.expr_stmt(h.call(h.name("fn_unp11"), vec![h.name("ve")]));
    // Assign incomplete struct via Var init (hits check_assignable L9471!)
    let v_is_copy = h.var(
        "vis_cp",
        inc_s_t,
        DeclFlags::default(),
        Some(HirInit::Expr(gincs_r)),
    );

    let fbody = h.block(vec![
        ls_i,
        ls_a,
        lce,
        v_vp,
        v_fp,
        v_ie,
        v_e,
        v_f,
        v_p,
        cp_lsi,
        cp_lsa,
        st_lce_sz,
        st_vd1,
        st_vd2,
        st_fn_assign,
        st_inc_ie,
        st_mul_p,
        st_rem_f,
        st_call_e,
        v_is_copy,
    ]);
    items.push(fn_unp);
    items.push(h.func(
        "f11",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(fbody),
    ));

    // 4) Miscellaneous Region 1-3 & 8 remaining testable branches:
    // - file-scope `extern constexpr int` (L1904)
    // - block-scope `constexpr int a[-1] = {}` (L1910), `_Thread_local int a[n] = {}` (L1952),
    //   `_Thread_local int v = x;` (L2026), `int a[-1];` (L2100), `typedef int B[-1];` (L3146),
    //   `typedef int A[n]; typedef int A[2];` (L3163)
    // - composite_type `(false, false)` with differing compatible return types (`enum E f(); int f();`) (L2353-2363!)
    // - self-ref constexpr float cast to int `(int)cf_self` (L12843-12844!)
    // - self-ref constexpr int in layout-free ICE (L13029-13030, L13222-13223!)
    // - enum on LLP64 (`size_rank == LongLong`, L3754!)
    items.push(h.var(
        "ext_ce",
        i32_t,
        DeclFlags {
            storage: Some(StorageClass::Extern),
            constexpr: true,
            ..DeclFlags::default()
        },
        Some(HirInit::Expr(one)),
    ));
    let fu1 = h.func("f_unp_ret", vec![], e_t, false, DeclFlags::default(), None);
    h.cx().mark_unprototyped_function(fu1);
    let fu2 = h.func(
        "f_unp_ret",
        vec![],
        i32_t,
        false,
        DeclFlags::default(),
        None,
    );
    h.cx().mark_unprototyped_function(fu2);
    items.extend([fu1, fu2]);
    let cf_self = h.var(
        "cf_self11",
        h.f64(),
        flags_constexpr(),
        Some(HirInit::Expr(
            h.cast(h.f64(), h.cast(i32_t, h.name("cf_self11"))),
        )),
    );
    let ci_self_lf = h.var(
        "ci_self11",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.bin(
            BinaryOp::LogicalAnd,
            zero,
            h.name("ci_self11"),
        ))),
    );
    let ci_self_lf2 = h.var(
        "ci_self11b",
        i32_t,
        flags_constexpr(),
        Some(HirInit::Expr(h.bin(
            BinaryOp::Add,
            h.name("ci_self11b"),
            sz_i,
        ))),
    );
    items.extend([cf_self, ci_self_lf, ci_self_lf2]);

    let b_misc = h.block(vec![
        h.var("n11", i32_t, DeclFlags::default(), None),
        h.var(
            "ce_bad_a",
            h.arr_expr(i32_t, h.int(-1)),
            flags_constexpr(),
            Some(HirInit::List(vec![])),
        ),
        h.var(
            "tls_vla_i",
            h.arr_expr(i32_t, h.name("n11")),
            flags_tls(None),
            Some(HirInit::List(vec![])),
        ),
        h.var(
            "tls_nc_i",
            i32_t,
            flags_tls(None),
            Some(HirInit::Expr(h.name("n11"))),
        ),
        h.var(
            "bad_arr_v",
            h.arr_expr(i32_t, h.int(-1)),
            DeclFlags::default(),
            None,
        ),
        h.typedef("BadTd", h.arr_expr(i32_t, h.int(-1))),
        h.typedef("VlaTd2", h.arr_expr(i32_t, h.name("n11"))),
        h.typedef("VlaTd2", h.arr(i32_t, Some(2))),
    ]);
    items.push(h.func(
        "f_misc11",
        vec![],
        void_t,
        false,
        DeclFlags::default(),
        Some(b_misc),
    ));

    let _res = h.resolve_items(items);

    // LLP64 enum_int_rank (size_width == W64, size_rank == LongLong -> L3754!)
    // + LP64 apply_static_member_offset out-of-bounds (`(&gs11 + 1)->a` -> L6634!)
    let h_llp = H::new();
    h_llp.cx().set_size_type_rank(IntRank::LongLong);
    let i32_l = h_llp.i32();
    let e64 = h_llp.enum_def(
        Some("ELlp"),
        vec![(
            "EL0",
            Some(h_llp.int_typed(5_000_000_000, true, IntWidth::W64, IntRank::LongLong)),
        )],
    );
    let s_oob = h_llp.record(
        RecordKind::Struct,
        Some("SOob"),
        vec![
            h_llp.field(Some("a"), i32_l, None),
            h_llp.field(Some("b"), i32_l, None),
        ],
    );
    let s_oob_t = h_llp.tag(TagKind::Struct, Some("SOob"));
    let g_oob = h_llp.var("goob", s_oob_t, DeclFlags::default(), None);
    let ptr_past = h_llp.bin(
        BinaryOp::Add,
        h_llp.un(UnaryOp::AddressOf, h_llp.name("goob")),
        h_llp.int(1),
    );
    let m_past = h_llp.un(UnaryOp::AddressOf, h_llp.member(ptr_past, "b", true));
    let ce_past = h_llp.var(
        "ce_past",
        h_llp.ptr(i32_l),
        flags_constexpr(),
        Some(HirInit::Expr(m_past)),
    );
    let _res_llp = h_llp.resolve_items_layout(vec![e64, s_oob, g_oob, ce_past], LP64);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises MAX_SEMA_DEPTH, max_sema_visits, and ConstEvalCtx depth/step limits"
)]
fn region12_depth_and_visit_limits() {
    // 1) Deeply nested Blocks (depth >= 256 -> resolve_block_items L3766)
    {
        let h = H::new();
        let mut blk = h.block(vec![]);
        for _ in 0..265 {
            blk = h.block(vec![blk]);
        }
        let f = h.func(
            "f_deep_blk",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(blk),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "nesting depth limit exceeded"));
    }

    // 2) Deeply nested HirInit::List (depth >= 256 -> resolve_init L4169 & is_const_init_list_for_type_into L5498)
    {
        let h = H::new();
        let mut ty = h.i32();
        let mut init = HirInit::Expr(h.int(1));
        for _ in 0..262 {
            ty = h.arr(ty, Some(1));
            init = HirInit::List(vec![InitEntry {
                designators: vec![],
                value: init,
            }]);
        }
        let v = h.var("deep_init", ty, DeclFlags::default(), Some(init));
        let _res = h.resolve_items(vec![v]);
    }

    // 3) Deeply nested Array type with layout & brace-elided init (hits type_size_and_align_inner L13607,
    //    is_zero_init_brace_elided_inner L2754, advance_* L2850/2943/3060, layout_free_bounds L6347)
    {
        let h = H::new();
        let mut ty = h.i32();
        for _ in 0..262 {
            ty = h.arr(ty, Some(2));
        }
        let outer_arr = h.arr(ty, None);
        let v1 = h.var(
            "deep_arr1",
            outer_arr,
            DeclFlags::default(),
            Some(HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.int(0)),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.int(1)),
                },
            ])),
        );
        let mut desigs = Vec::new();
        for _ in 0..262 {
            desigs.push(Designator::Index(h.int(0)));
        }
        let v2 = h.var(
            "deep_arr2",
            outer_arr,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: desigs,
                value: HirInit::Expr(h.int(1)),
            }])),
        );
        let sa = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(ty)),
            message: None,
        });
        let g_da = h.var("g_da", ty, DeclFlags::default(), None);
        let cp_da = h.var(
            "cp_da",
            h.ptr(h.void()),
            flags_constexpr(),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("g_da")))),
        );
        let _res = h.resolve_items_layout(vec![v1, v2, sa, g_da, cp_da], LP64);
    }

    // 4) Deeply nested Structs (hits record_size_and_align_inner L13679, find_record_field_path_depth L7904, advance_struct_tail L3096)
    {
        let h = H::new();
        let i32_t = h.i32();
        let mut items = Vec::new();
        let s0 = h.record(
            RecordKind::Struct,
            Some("DS0"),
            vec![h.field(Some("leaf"), i32_t, None)],
        );
        items.push(s0);
        let mut cur_t = h.tag(TagKind::Struct, Some("DS0"));
        for i in 1..262 {
            let nm = format!("DS{i}");
            let s = h.record(
                RecordKind::Struct,
                Some(&nm),
                vec![
                    h.field(None, cur_t, None),
                    h.field(Some("pad"), i32_t, None),
                ],
            );
            items.push(s);
            cur_t = h.tag(TagKind::Struct, Some(&nm));
        }
        let g_ds = h.var("g_ds", cur_t, DeclFlags::default(), None);
        let sa_ds = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(cur_t)),
            message: None,
        });
        let v_ds_init = h.var(
            "v_ds",
            h.arr(cur_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.int(1)),
            }])),
        );
        let f_mem = h.func(
            "f_ds",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![h.expr_stmt(h.member(h.name("g_ds"), "leaf", false))])),
        );
        items.extend([g_ds, sa_ds, v_ds_init, f_mem]);
        let _res = h.resolve_items_layout(items, LP64);
    }

    // 5) Deeply nested const expr (hits ConstEvalCtx::enter active.len() >= MAX_SEMA_DEPTH L14219)
    {
        let h = H::new();
        let mut e = h.int(1);
        for _ in 0..265 {
            e = h.un(UnaryOp::Plus, e);
        }
        let sa = h.n(HirNode::StaticAssert {
            cond: e,
            message: None,
        });
        let _res = h.resolve_items(vec![sa]);
    }

    // 6) Visit budget exhaustion via compact 15-level Block DAG (hits consume_sema_visit in
    //    resolve_block_items L3763, resolve_item L785, resolve_expr L8839, resolve_type L10710, resolve_init L4166)
    {
        let h = H::new();
        let i32_t = h.i32();
        let leaf_v = h.var(
            "lv",
            i32_t,
            DeclFlags::default(),
            Some(HirInit::Expr(h.int(1))),
        );
        let leaf_init = h.var(
            "li",
            h.arr(i32_t, Some(1)),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.int(2)),
            }])),
        );
        let mut blk = h.block(vec![leaf_v, leaf_init]);
        for _ in 0..16 {
            blk = h.block(vec![blk, blk]);
        }
        let f = h.func(
            "f_dag",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(blk),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "visit budget exceeded"));
    }

    // 7) Visit budget exhaustion at module item level (resolve_item L785!)
    {
        let h = H::new();
        let i32_t = h.i32();
        let leaf = h.var("m_lv", i32_t, DeclFlags::default(), None);
        let mut blk = h.block(vec![leaf]);
        for _ in 0..16 {
            blk = h.block(vec![blk, blk]);
        }
        let f = h.func(
            "f_m",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(blk),
        );
        let after = h.var("after_budget", i32_t, DeclFlags::default(), None);
        let res = h.resolve_items(vec![f, after]);
        assert!(has_err(&res, "visit budget exceeded"));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "targets all remaining reachable branches, edge layouts, float inf/nan, and parity depth limits"
)]
fn region13_final_reachable_edges() {
    // 1) Layout-free const_expr_mode shifts/div0 (L7545-7567), allow_addr=false in eval_const_bool_guarded,
    //    float inf/nan in strict mode, ptr/addr corner cases, record_has_const_member memo, etc.
    {
        let h = H::new();
        let i32_t = h.i32();
        let u32_t = h.u32();
        let i8_t = h.i8();
        let u8_t = h.u8();
        let bool_t = h.bool_t();
        let f32_t = h.f32();
        let f64_t = h.f64();
        let f128_t = h.f128();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let ptr_i32 = h.ptr(i32_t);
        let arr4 = h.arr(i32_t, Some(4));
        let const_i32 = h.const_ty(i32_t);

        let e_def = h.enum_def(Some("E13"), vec![("E13A", None)]);
        let e_t = h.tag(TagKind::Enum, Some("E13"));
        let s13 = h.record(
            RecordKind::Struct,
            Some("S13"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("b"), i32_t, None),
                h.field(Some("arr"), arr4, None),
            ],
        );
        let s13_t = h.tag(TagKind::Struct, Some("S13"));

        let mut items = vec![e_def, s13];
        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
        let garr = h.var("garr", arr4, DeclFlags::default(), None);
        let gs13 = h.var("gs13", s13_t, DeclFlags::default(), None);
        let fn13 = h.func("fn13", vec![], void_t, false, DeclFlags::default(), None);
        items.extend([g1, g2, garr, gs13, fn13]);

        let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
            items.push(h.var(name, ty, flags_constexpr(), Some(HirInit::Expr(e))));
        };
        let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, e: HirNodeId| {
            items.push(h.var(
                name,
                ty,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(e)),
            ));
        };

        let g1_r = h.name("g1");
        let g2_r = h.name("g2");
        let garr_r = h.name("garr");
        let gs13_r = h.name("gs13");
        let fn13_r = h.name("fn13");
        let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
        let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
        let addr_garr = h.un(UnaryOp::AddressOf, garr_r);
        let addr_fn13 = h.un(UnaryOp::AddressOf, fn13_r);
        let sz = h.n(HirNode::SizeofType(i32_t));
        let np = h.n(HirNode::Nullptr);
        let zero = h.int(0);
        let one = h.int(1);

        // L7545-7567: one side `sz` (None without layout), other side non-immediate float-cast int!
        let f0_ni = h.bin(BinaryOp::Add, h.flt("0.0"), h.flt("0.0"));
        let f1_ni = h.bin(BinaryOp::Add, h.flt("1.0"), h.flt("0.0"));
        let fneg_ni = h.bin(BinaryOp::Sub, h.flt("0.0"), h.flt("1.0"));
        let f40_ni = h.bin(BinaryOp::Add, h.flt("20.0"), h.flt("20.0"));
        let i0_ni = h.cast(i32_t, f0_ni);
        let i1_ni = h.cast(i32_t, f1_ni);
        let ineg_ni = h.cast(i32_t, fneg_ni);
        let i40_ni = h.cast(i32_t, f40_ni);

        add_st(
            &mut items,
            "sh_div0",
            i32_t,
            h.bin(BinaryOp::Div, sz, i0_ni),
        );
        add_st(
            &mut items,
            "sh_b40",
            i32_t,
            h.bin(BinaryOp::Shl, sz, i40_ni),
        );
        add_st(&mut items, "sh_bok", i32_t, h.bin(BinaryOp::Shl, sz, i1_ni));
        add_st(
            &mut items,
            "sh_neg",
            i32_t,
            h.bin(BinaryOp::Shl, ineg_ni, sz),
        );
        add_st(&mut items, "sh_pos", i32_t, h.bin(BinaryOp::Shl, i1_ni, sz));
        add_st(
            &mut items,
            "sh_shr",
            i32_t,
            h.bin(BinaryOp::Shr, ineg_ni, sz),
        );
        add_st(
            &mut items,
            "sh_u",
            u32_t,
            h.bin(BinaryOp::Shl, h.cast(u32_t, sz), i40_ni),
        );
        add_st(
            &mut items,
            "sh_e",
            i32_t,
            h.bin(BinaryOp::Shl, h.cast(e_t, sz), i40_ni),
        );
        add_st(
            &mut items,
            "sh_b",
            i32_t,
            h.bin(BinaryOp::Shl, h.cast(bool_t, sz), i40_ni),
        );

        // eval_const_bool_guarded with allow_addr = false (via UnaryOp::Not inside eval_const_arith_int_guarded)
        let str13 = h.str_lit("hi", StringEncoding::Narrow);
        let cl_a13 = h.clit(
            arr4,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        let cl_p13 = h.clit(ptr_void, HirInit::List(vec![]));
        let m_arr13 = h.member(gs13_r, "arr", false);
        for (idx, e) in [
            np,
            str13,
            garr_r,
            addr_g1,
            h.un(UnaryOp::Deref, addr_garr),
            m_arr13,
            cl_a13,
            cl_p13,
            h.cast(ptr_void, zero),
            h.bin(BinaryOp::Add, garr_r, one),
            h.bin(BinaryOp::Eq, addr_g1, addr_g1),
            h.cast(s13_t, one),
        ]
        .into_iter()
        .enumerate()
        {
            add_ce(
                &mut items,
                &format!("noa_{idx}"),
                i32_t,
                h.un(UnaryOp::Not, e),
            );
        }

        // Strict float NaN & Inf (L4575, L4613, L4717-4718, L4739, L4759-4762)
        let inff = h.flt("inff");
        let nanf = h.flt("nanf");
        let infd = h.flt("inf");
        let nand = h.flt("nan");
        let infdl = h.flt("infdl");
        let nandl = h.flt("nandl");
        let f1f = h.flt("1.0f");
        let f1d = h.flt("1.0");
        let f1dl = h.flt("1.0dl");
        add_ce(
            &mut items,
            "s_f32_nan",
            f32_t,
            h.bin(BinaryOp::Add, f1f, nanf),
        );
        add_ce(
            &mut items,
            "s_f32_inf1",
            f32_t,
            h.bin(BinaryOp::Add, inff, f1f),
        );
        add_ce(
            &mut items,
            "s_f32_inf2",
            f32_t,
            h.bin(BinaryOp::Add, f1f, inff),
        );
        add_ce(
            &mut items,
            "s_f64_nan",
            f64_t,
            h.bin(BinaryOp::Add, f1d, nand),
        );
        add_ce(
            &mut items,
            "s_f64_inf1",
            f64_t,
            h.bin(BinaryOp::Add, infd, f1d),
        );
        add_ce(
            &mut items,
            "s_f64_inf2",
            f64_t,
            h.bin(BinaryOp::Add, f1d, infd),
        );
        add_ce(
            &mut items,
            "s_f128_nan",
            f128_t,
            h.bin(BinaryOp::Add, f1dl, nandl),
        );
        add_ce(
            &mut items,
            "s_f128_inf1",
            f128_t,
            h.bin(BinaryOp::Add, infdl, f1dl),
        );
        add_ce(
            &mut items,
            "s_f128_inf2",
            f128_t,
            h.bin(BinaryOp::Add, f1dl, infdl),
        );
        add_ce(&mut items, "s_n32_inf", f32_t, h.cast(f32_t, infdl));
        add_ce(&mut items, "s_n64_inf", f64_t, h.cast(f64_t, infdl));
        add_ce(&mut items, "s_f64_ov", f32_t, h.cast(f32_t, h.flt("1e40")));
        add_ce(&mut items, "s_f_addr", f64_t, h.cast(f64_t, addr_g1));

        // Pointer/addr corner cases in is_const_expr_mode_inner & AddrCarry::join
        add_st(
            &mut items,
            "p_np_add",
            ptr_void,
            h.bin(BinaryOp::Add, one, np),
        );
        add_st(
            &mut items,
            "p_np_sub",
            ptr_void,
            h.bin(BinaryOp::Sub, np, one),
        );
        add_st(
            &mut items,
            "p_sub_np",
            ptr_void,
            h.bin(BinaryOp::Sub, addr_g1, np),
        );
        add_st(
            &mut items,
            "p_lt_np1",
            i32_t,
            h.bin(BinaryOp::Lt, np, addr_g1),
        );
        add_st(
            &mut items,
            "p_lt_np2",
            i32_t,
            h.bin(BinaryOp::Lt, addr_g1, np),
        );
        add_st(
            &mut items,
            "p_lt_bad",
            i32_t,
            h.bin(BinaryOp::Lt, h.ternary(g1_r, addr_g1, addr_g2), addr_g1),
        );
        // AddrCarry::join with self.may_func == true
        add_st(
            &mut items,
            "ac_fn_o",
            ptr_void,
            h.ternary(g1_r, addr_fn13, addr_g1),
        );
        // StaticAddr::Null.is_known_nonnull & negative offset (`&garr[0] - 1`)
        let neg_off = h.bin(BinaryOp::Sub, garr_r, one);
        add_ce(&mut items, "b_negoff", bool_t, neg_off);
        add_ce(
            &mut items,
            "b_null_lv",
            bool_t,
            h.un(
                UnaryOp::AddressOf,
                h.un(UnaryOp::Deref, h.cast(ptr_i32, zero)),
            ),
        );
        // int_spec_fits signed < lo, unsigned < 0; fits_signed_bits underflow; int_fits_bit_width < -half
        let lit_lo = h.int_typed(-200, true, IntWidth::W8, IntRank::Char);
        let lit_neg_u = h.int_typed(-1, false, IntWidth::W8, IntRank::Char);
        let imin = h.int_typed(i128::from(i32::MIN), true, IntWidth::W32, IntRank::Int);
        let underflow = h.bin(BinaryOp::Sub, imin, one);
        add_st(&mut items, "s_lo", i32_t, lit_lo);
        add_st(&mut items, "s_negu", i32_t, lit_neg_u);
        add_st(&mut items, "s_udf", i32_t, underflow);
        // Signed bitfield raw < -half (-5 in 3-bit signed bitfield)
        let s_bf13 = h.record(
            RecordKind::Struct,
            Some("SBf13"),
            vec![h.field(Some("sb"), i32_t, Some(h.int(3)))],
        );
        let s_bf13_t = h.tag(TagKind::Struct, Some("SBf13"));
        items.push(s_bf13);
        items.push(h.var(
            "ce_bf_lo",
            s_bf13_t,
            flags_constexpr(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.int(-5)),
            }])),
        ));
        // Enum values covering select_enum_int_type negative branches
        let neg_big = h.int_typed(-3_000_000_000, true, IntWidth::W64, IntRank::LongLong);
        items.push(h.enum_def(
            Some("ENeg64"),
            vec![("EN0", Some(neg_big)), ("EN1", Some(one))],
        ));
        // Function flag merging with thread_local & constexpr + unprototyped redecl combos
        let f_tl1 = h.func("f_tl_m", vec![], void_t, false, flags_tls(None), None);
        let f_tl2 = h.func("f_tl_m", vec![], void_t, false, flags_constexpr(), None);
        let f_uu_d1 = h.func("f_uud", vec![], void_t, false, DeclFlags::default(), None);
        h.cx().mark_unprototyped_function(f_uu_d1);
        let emp_b = h.block(vec![]);
        let f_uu_d2 = h.func(
            "f_uud",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(emp_b),
        );
        h.cx().mark_unprototyped_function(f_uu_d2);
        let f_uu_d3 = h.func("f_uud", vec![], void_t, false, DeclFlags::default(), None);
        h.cx().mark_unprototyped_function(f_uu_d3);
        items.extend([f_tl1, f_tl2, f_uu_d1, f_uu_d2, f_uu_d3]);

        // Hidden external function redeclared with conflicting type at file scope (`!is_visible` at L1295)
        let hid_fn = h.func(
            "hid_fn13",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            None,
        );
        let hid_q_var = h.var(
            "hid_q13",
            const_i32,
            flags_storage(StorageClass::Extern),
            None,
        );
        let hid_r_var = h.var(
            "hid_r13",
            h.int_ranked(true, IntWidth::W64, IntRank::Long),
            flags_storage(StorageClass::Extern),
            None,
        );
        let blk_ext_bad = h.var(
            "bx_bad13",
            h.arr_expr(i32_t, h.int(-1)),
            flags_storage(StorageClass::Extern),
            None,
        );
        // Struct with two fields of same sub-struct initialized with `{ 0 }` (hits memo at L2782)
        // + incomplete struct with `{ 0 }` (hits !rec.complete at L2796)
        let sub0 = h.record(
            RecordKind::Struct,
            Some("SubZ13"),
            vec![h.field(Some("a"), i32_t, None)],
        );
        let sub0_t = h.tag(TagKind::Struct, Some("SubZ13"));
        let pair0 = h.record(
            RecordKind::Struct,
            Some("PairZ13"),
            vec![
                h.field(Some("a"), sub0_t, None),
                h.field(Some("b"), sub0_t, None),
            ],
        );
        let pair0_t = h.tag(TagKind::Struct, Some("PairZ13"));
        items.extend([sub0, pair0]);
        let v_pz = h.var(
            "vpz",
            h.arr(pair0_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            }])),
        );
        let v_incz = h.var(
            "vincz",
            h.arr(h.tag(TagKind::Struct, Some("IncZ13")), None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            }])),
        );
        // Assign to S13 (two non-const int fields -> record_has_const_member L9180 visited_types!)
        let v_s13_a = h.var("vs13a", s13_t, DeclFlags::default(), None);
        let st_asgn_s13 = h.expr_stmt(h.assign(None, h.name("vs13a"), gs13_r));
        // Array with Error length expr (L10788)
        let v_err_len = h.var(
            "verrlen",
            h.arr_expr(i32_t, h.name("no_such_len")),
            DeclFlags::default(),
            None,
        );
        let f_blk = h.func(
            "f_blk13",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                hid_fn,
                hid_q_var,
                hid_r_var,
                blk_ext_bad,
                v_pz,
                v_incz,
                v_s13_a,
                st_asgn_s13,
                v_err_len,
            ])),
        );
        let top_hid_fn_bad = h.func("hid_fn13", vec![], i32_t, false, DeclFlags::default(), None);
        let top_hid_q_bad = h.var("hid_q13", i32_t, DeclFlags::default(), None);
        let top_hid_r_bad = h.var(
            "hid_r13",
            h.int_ranked(true, IntWidth::W64, IntRank::LongLong),
            DeclFlags::default(),
            None,
        );
        // Block-scope hidden compat conflict on qualifier & rank (L1550, L1551)
        let f_blk2 = h.func(
            "f_blk13b",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                h.var("hid_q13", i32_t, flags_storage(StorageClass::Extern), None),
                h.var(
                    "hid_r13",
                    h.int_ranked(true, IntWidth::W64, IntRank::LongLong),
                    flags_storage(StorageClass::Extern),
                    None,
                ),
            ])),
        );
        items.extend([f_blk, top_hid_fn_bad, top_hid_q_bad, top_hid_r_bad, f_blk2]);

        let _ = (i8_t, u8_t);
        let _res = h.resolve_items(items);
    }

    // 2) Layout edge cases: pointer_bytes=0, pointer_bytes=16, int_width=W8 (default_int_rank W8/W16!),
    //    AVR16 negative enum values, LP64 static int = (int)(void*)0 (L5287)
    {
        let h_lp = H::new();
        let i32_t = h_lp.i32();
        let ptr_v = h_lp.ptr(h_lp.void());
        let p0 = h_lp.cast(ptr_v, h_lp.int(0));
        let st_p0 = h_lp.var(
            "st_p0",
            i32_t,
            DeclFlags::default(),
            Some(HirInit::Expr(p0)),
        );
        let _ = h_lp.resolve_items_layout(vec![st_p0], LP64);
    }
    for (pb, iw) in [
        (0_u8, IntWidth::W32),
        (16_u8, IntWidth::W32),
        (4_u8, IntWidth::W8),
    ] {
        let h = H::new();
        let lay = ResolveLayout {
            pointer_bytes: pb,
            pointer_align: 1,
            max_int_align: 8,
            f128_align: 16,
            int_width: iw,
        };
        let sa = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(h.i32())),
            message: None,
        });
        let v8 = h.var("v8", h.i8(), DeclFlags::default(), None);
        let v16 = h.var("v16", h.i16(), DeclFlags::default(), None);
        let f = h.func(
            "f_lay",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                v8,
                v16,
                h.expr_stmt(h.bin(BinaryOp::Add, h.name("v8"), h.name("v16"))),
            ])),
        );
        let _ = h.resolve_items_layout(vec![sa, f], lay);
    }
    {
        // AVR16 enum values hitting negative branches in select_enum_int_type (L13951, L13953)
        let h = H::new();
        let e1 = h.enum_def(
            Some("EA1"),
            vec![
                ("EA1A", Some(h.int(-100_000))),
                ("EA1B", Some(h.int(3_000_000_000))),
            ],
        );
        let e2 = h.enum_def(Some("EA2"), vec![("EA2A", Some(h.int(-3_000_000_000)))]);
        let _ = h.resolve_items_layout(vec![e1, e2], AVR16);
    }

    // 3) Parity-flipped depth limits (resolve_block_items L3766, resolve_init L4169, resolve_item L788)
    //    AND ConstEvalCtx depth/steps limits (L14218, L14219)!
    {
        // Flip parity by wrapping in an `If` (increments recursion_depth by 1 without resolve_block_items)
        let h = H::new();
        let mut blk = h.block(vec![]);
        for _ in 0..265 {
            blk = h.block(vec![blk]);
        }
        let cond_if = h.n(HirNode::Conditional {
            cond: h.int(1),
            then_block: blk,
            else_block: None,
        });
        let f = h.func(
            "f_par_blk",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![cond_if])),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "nesting depth limit exceeded"));
    }
    {
        // resolve_item depth limit via 265-deep decl_hoisted chain!
        let h = H::new();
        let i32_t = h.i32();
        let mut cur = h.var("h0", i32_t, DeclFlags::default(), None);
        for i in 1..265 {
            let next = h.var(&format!("h{i}"), i32_t, DeclFlags::default(), None);
            h.cx().set_decl_hoisted(next, vec![cur]);
            cur = next;
        }
        let res = h.resolve_items(vec![cur]);
        assert!(has_err(&res, "nesting depth limit exceeded"));
    }
    {
        // ConstEvalCtx::enter MAX_CONST_EVAL_STEPS (balanced binary tree of depth 16 = 65536 leaves -> >65536 steps!)
        let h = H::new();
        let tree = build_add_tree(&h, 16);
        let sa = h.n(HirNode::StaticAssert {
            cond: tree,
            message: None,
        });
        let _ = h.resolve_items(vec![sa]);
    }
    {
        // ConstEvalCtx::enter active.len() >= MAX_SEMA_DEPTH:
        // Nest 140 `Ternary` expressions with `(1.0 + 0.5) ? ... : 0` where eval_const_arith_int
        // pushes BOTH ArithInt AND Bool on each level (280 active entries while resolve_expr depth is 142!)
        let h = H::new();
        let i32_t = h.i32();
        let mut e = h.cast(i32_t, h.bin(BinaryOp::Add, h.flt("1.0"), h.flt("0.5")));
        for _ in 0..140 {
            let z = h.int(0);
            e = h.ternary(e, h.int(1), z);
        }
        let v = h.var("ce_deep", i32_t, flags_constexpr(), Some(HirInit::Expr(e)));
        let _ = h.resolve_items(vec![v]);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "targets all remaining genuinely reachable lines and branches across sema_analyzer.rs"
)]
fn region14_remaining_reachable_sweep() {
    // 1) resolve_block_items depth limit (L3766) & visit budget (L3763) via nested For::init
    {
        let h = H::new();
        let mut cur = h.block(vec![]);
        for _ in 0..265 {
            cur = h.n(HirNode::For {
                init: Some(cur),
                cond: None,
                step: None,
                body: h.block(vec![]),
            });
        }
        let f = h.func(
            "f_for_depth",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![cur])),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "nesting depth limit exceeded"));
    }
    {
        let h = H::new();
        let leaf = h.var("lv14", h.i32(), DeclFlags::default(), None);
        let mut blk = h.block(vec![leaf]);
        for _ in 0..16 {
            blk = h.block(vec![blk, blk]);
        }
        let after_for = h.n(HirNode::For {
            init: Some(h.block(vec![])),
            cond: None,
            step: None,
            body: h.block(vec![]),
        });
        let f = h.func(
            "f_for_budget",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![blk, after_for])),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "visit budget exceeded"));
    }

    // 2) resolve_init depth limit (L4169) via parity-aligned nested CompoundLiterals
    for wrap_if in [false, true] {
        let h = H::new();
        let i32_t = h.i32();
        let mut cur = h.int(1);
        for _ in 0..135 {
            cur = h.clit(i32_t, HirInit::Expr(cur));
        }
        let body_stmt = h.expr_stmt(cur);
        let body = if wrap_if {
            h.block(vec![h.n(HirNode::Conditional {
                cond: h.int(1),
                then_block: h.block(vec![body_stmt]),
                else_block: None,
            })])
        } else {
            h.block(vec![body_stmt])
        };
        let f = h.func(
            "f_init_depth",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(body),
        );
        let _ = h.resolve_items(vec![f]);
    }

    // 3) Deep structs (262 top-level structs, each depth 2 in resolve_type) to hit:
    //    record_size_and_align_inner (L13679), layout_free_bounds_for_object_type (L6347),
    //    advance_designated_subobject (L2943), advance_struct_tail (L3096)
    {
        let h = H::new();
        let i32_t = h.i32();
        let mut items = Vec::new();
        items.push(h.record(
            RecordKind::Struct,
            Some("N0"),
            vec![h.field(Some("f"), i32_t, None)],
        ));
        let mut cur_t = h.tag(TagKind::Struct, Some("N0"));
        for i in 1..262 {
            let nm = format!("N{i}");
            items.push(h.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h.field(Some("f"), cur_t, None)],
            ));
            cur_t = h.tag(TagKind::Struct, Some(&nm));
        }
        // Sizeof top-level deep struct hits record_size_and_align_inner depth >= MAX_SEMA_DEPTH
        items.push(h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(cur_t)),
            message: None,
        }));
        // Global deep struct + &g hits layout_free_bounds_for_object_type depth >= MAX_SEMA_DEPTH
        items.push(h.var("g_deep_n", cur_t, DeclFlags::default(), None));
        items.push(h.var(
            "cp_deep_n",
            h.ptr(h.void()),
            flags_constexpr(),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("g_deep_n")))),
        ));
        // Unsized array of deep struct initialized with 262-deep .f designators & brace-elision
        let mut desigs = vec![Designator::Index(h.int(0))];
        for _ in 0..261 {
            desigs.push(Designator::Field(h.sym("f")));
        }
        items.push(h.var(
            "arr_deep_desig",
            h.arr(cur_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: desigs,
                value: HirInit::Expr(h.int(1)),
            }])),
        ));
        items.push(h.var(
            "arr_deep_tail",
            h.arr(cur_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.int(1)),
            }])),
        ));
        let _ = h.resolve_items_layout(items, LP64);
    }

    // 4) 140-deep nested array (succeeds resolve_type, hits advance_array_tail L3060 because +2/level!)
    {
        let h = H::new();
        let mut ty = h.i32();
        for _ in 0..140 {
            ty = h.arr(ty, Some(1));
        }
        let v = h.var(
            "arr_tail_deep",
            h.arr(ty, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.int(1)),
            }])),
        );
        let _ = h.resolve_items(vec![v]);
    }

    // 5) Comprehensive semantic edge sweep (without layout)
    {
        let h = H::new();
        let i32_t = h.i32();
        let i8_t = h.i8();
        let u64_t = h.u64();
        let bool_t = h.bool_t();
        let f32_t = h.f32();
        let f64_t = h.f64();
        let f128_t = h.f128();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let ptr_i32 = h.ptr(i32_t);
        let arr4 = h.arr(i32_t, Some(4));
        let arr0 = h.arr(i32_t, Some(0));
        let char4 = h.arr(i8_t, Some(4));
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let np = h.n(HirNode::Nullptr);

        let mut items = Vec::new();

        // Structs / Unions / Enums
        let s_empty = h.record(RecordKind::Struct, Some("Empty14"), vec![]);
        let s_empty_t = h.tag(TagKind::Struct, Some("Empty14"));
        let s_pair_empty = h.record(
            RecordKind::Struct,
            Some("PairEmpty14"),
            vec![
                h.field(Some("a"), s_empty_t, None),
                h.field(Some("b"), s_empty_t, None),
            ],
        );
        let s_pair_empty_t = h.tag(TagKind::Struct, Some("PairEmpty14"));
        let s_pair = h.record(
            RecordKind::Struct,
            Some("Pair14"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("b"), i32_t, None),
            ],
        );
        let s_pair_t = h.tag(TagKind::Struct, Some("Pair14"));
        let s_other = h.record(
            RecordKind::Struct,
            Some("Other14"),
            vec![h.field(Some("x"), i32_t, None)],
        );
        let s_other_t = h.tag(TagKind::Struct, Some("Other14"));
        let s_zero_arr = h.record(
            RecordKind::Struct,
            Some("SZeroArr14"),
            vec![
                h.field(Some("z"), arr0, None),
                h.field(Some("v"), i32_t, None),
            ],
        );
        let s_zero_arr_t = h.tag(TagKind::Struct, Some("SZeroArr14"));
        let s_has_str = h.record(
            RecordKind::Struct,
            Some("SHasStr14"),
            vec![
                h.field(Some("s"), char4, None),
                h.field(Some("p"), s_pair_t, None),
                h.field(Some("e"), s_empty_t, None),
                h.field(Some("a"), i32_t, None),
            ],
        );
        let s_has_str_t = h.tag(TagKind::Struct, Some("SHasStr14"));
        let s_bf_bad = h.record(
            RecordKind::Struct,
            Some("SBfBad14"),
            vec![h.field(Some("d"), f64_t, Some(h.int(3)))],
        );
        let s_bf_bad_t = h.tag(TagKind::Struct, Some("SBfBad14"));
        let u_empty = h.record(RecordKind::Union, Some("UEmpty14"), vec![]);
        let u_empty_t = h.tag(TagKind::Union, Some("UEmpty14"));
        let e14 = h.enum_def(Some("E14"), vec![("E14A", None)]);
        let e_u64 = h.enum_def(
            Some("EU64_14"),
            vec![(
                "EU64_A",
                Some(h.int_typed(5_000_000_000, false, IntWidth::W64, IntRank::LongLong)),
            )],
        );
        let e_u64_t = h.tag(TagKind::Enum, Some("EU64_14"));
        let s_bf_u64 = h.record(
            RecordKind::Struct,
            Some("SBfU64_14"),
            vec![h.field(Some("f"), e_u64_t, Some(h.int(40)))],
        );
        let s_bf_u64_t = h.tag(TagKind::Struct, Some("SBfU64_14"));
        let inc_s_t = h.tag(TagKind::Struct, Some("Inc14"));

        items.extend([
            s_empty,
            s_pair_empty,
            s_pair,
            s_other,
            s_zero_arr,
            s_has_str,
            s_bf_bad,
            u_empty,
            e14,
            e_u64,
            s_bf_u64,
        ]);

        // Globals & Functions
        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
        let garr = h.var("garr", arr4, DeclFlags::default(), None);
        let g_empty_arr = h.var(
            "g_ea",
            h.arr(s_empty_t, Some(2)),
            DeclFlags::default(),
            None,
        );
        let g_pair = h.var("g_pair", s_pair_t, DeclFlags::default(), None);
        let g_tls = h.var("g_tls", i32_t, flags_tls(None), None);
        let g_tls_arr = h.var("g_tls_arr", arr4, flags_tls(None), None);
        let g_bf_u64 = h.var("g_bf_u64", s_bf_u64_t, DeclFlags::default(), None);
        let g_bf_bad = h.var("g_bf_bad", s_bf_bad_t, DeclFlags::default(), None);
        let fn14 = h.func("fn14", vec![], void_t, false, DeclFlags::default(), None);
        items.extend([
            g1,
            g2,
            garr,
            g_empty_arr,
            g_pair,
            g_tls,
            g_tls_arr,
            g_bf_u64,
            g_bf_bad,
            fn14,
        ]);

        let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_constexpr(), Some(init)));
        };
        let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_storage(StorageClass::Static), Some(init)));
        };

        let g1_r = h.name("g1");
        let g2_r = h.name("g2");
        let garr_r = h.name("garr");
        let g_ea_r = h.name("g_ea");
        let g_pair_r = h.name("g_pair");
        let g_tls_r = h.name("g_tls");
        let g_tls_arr_r = h.name("g_tls_arr");
        let fn14_r = h.name("fn14");
        let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
        let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
        let addr_fn14 = h.un(UnaryOp::AddressOf, fn14_r);
        let sz = h.n(HirNode::SizeofType(i32_t));

        // --- L1051: function definition with single unnamed unqualified `void` parameter ---
        items.push(h.func(
            "f_void_param",
            vec![(None, void_t)],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![])),
        ));

        // --- L1306: prev_flags.constexpr == true on function redeclaration ---
        items.push(h.func(
            "f_ce_redecl",
            vec![],
            void_t,
            false,
            flags_constexpr(),
            None,
        ));
        items.push(h.func(
            "f_ce_redecl",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            None,
        ));

        // --- L1814-1815: redeclare global var with unresolved bound -> unsized / invalid bound ---
        items.push(h.var(
            "g_unres_r",
            h.arr_expr(i32_t, sz),
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var(
            "g_unres_r",
            h.arr(i32_t, None),
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var(
            "g_inv_r",
            h.arr_expr(i32_t, h.int(-1)),
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var(
            "g_inv_r",
            h.arr_expr(i32_t, h.int(-1)),
            flags_storage(StorageClass::Extern),
            None,
        ));

        // --- L2100: incomplete array with invalid inner bound (`int a[][-1];`) ---
        items.push(h.var(
            "g_arr_inv_inner",
            h.arr(h.arr_expr(i32_t, h.int(-1)), None),
            flags_storage(StorageClass::Static),
            None,
        ));

        // --- L2782, L2796, L2871, L2967, L3023, L3076, L3118: empty struct & zero-len array initializers ---
        // PairEmpty14 memo hit (L2782) + incomplete record (L2796)
        items.push(h.var(
            "v_pe_memo",
            h.arr(s_pair_empty_t, Some(2)),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            }])),
        ));
        items.push(h.var(
            "v_inc_zero",
            h.arr(inc_s_t, Some(2)),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            }])),
        ));
        // L2871, L2967, L3023, L3076, L3118: infer_array_length with zero-len array / empty struct / empty union
        items.push(h.var(
            "v_arr_z0",
            h.arr(arr0, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        ));
        items.push(h.var(
            "v_arr_z0_des",
            h.arr(h.arr(arr0, Some(2)), None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero), Designator::Index(zero)],
                value: HirInit::Expr(one),
            }])),
        ));
        items.push(h.var(
            "v_arr_emp_des",
            h.arr(s_has_str_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero), Designator::Field(h.sym("e"))],
                value: HirInit::Expr(one),
            }])),
        ));
        items.push(h.var(
            "v_arr_emp_tail",
            h.arr(h.arr(u_empty_t, Some(2)), None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        ));
        items.push(h.var(
            "v_arr_s_emp_tail",
            h.arr(s_zero_arr_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        ));

        // --- Float strict NaN/Inf via `(float)nan`, `(float)inf`, `(f128)nan`, `(f128)inf` ---
        let inf_d = h.flt("inf");
        let nan_d = h.flt("nan");
        let inf_f = h.cast(f32_t, inf_d);
        let nan_f = h.cast(f32_t, nan_d);
        let inf_128 = h.cast(f128_t, inf_d);
        let nan_128 = h.cast(f128_t, nan_d);
        let f1f = h.flt("1.0f");
        let f1dl = h.flt("1.0dl");
        let big_128 = h.flt("1e4000dl");

        add_ce(
            &mut items,
            "sf_f32_nan",
            f32_t,
            HirInit::Expr(h.bin(BinaryOp::Add, nan_f, f1f)),
        );
        add_ce(
            &mut items,
            "sf_f32_infa",
            f32_t,
            HirInit::Expr(h.bin(BinaryOp::Add, inf_f, f1f)),
        );
        add_ce(
            &mut items,
            "sf_f32_infb",
            f32_t,
            HirInit::Expr(h.bin(BinaryOp::Add, f1f, inf_f)),
        );
        add_ce(
            &mut items,
            "sf_f128_nan",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, nan_128, f1dl)),
        );
        add_ce(
            &mut items,
            "sf_f128_infa",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, inf_128, f1dl)),
        );
        add_ce(
            &mut items,
            "sf_f128_infb",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, f1dl, inf_128)),
        );
        add_ce(
            &mut items,
            "sf_f128_ov",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Mul, big_128, big_128)),
        );
        add_ce(
            &mut items,
            "sf_n32_inf128",
            f32_t,
            HirInit::Expr(h.cast(f32_t, inf_128)),
        );
        add_ce(
            &mut items,
            "sf_n64_inf128",
            f64_t,
            HirInit::Expr(h.cast(f64_t, inf_128)),
        );
        // L4812: ScalarInit::NonScalar in eval_const_float_mode CompoundLiteral
        let cl_flt_ns = h.clit(
            f64_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.flt("1.0")),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.flt("2.0")),
                },
            ]),
        );
        add_ce(&mut items, "sf_cl_ns", f64_t, HirInit::Expr(cl_flt_ns));
        // L4534: CompoundLiteral of non-int/non-bool type in eval_const_arith_int_guarded
        let cl_ptr0 = h.clit(ptr_void, HirInit::List(vec![]));
        add_ce(
            &mut items,
            "sai_cl_ptr",
            i32_t,
            HirInit::Expr(h.bin(BinaryOp::Add, one, cl_ptr0)),
        );

        // --- L5151, L5167-5172: is_const_int_via_ptr_cast_guarded ---
        add_st(
            &mut items,
            "ipc_tern_nn",
            i32_t,
            HirInit::Expr(h.cast(
                i32_t,
                h.ternary(one, h.cast(ptr_void, addr_g1), h.cast(ptr_void, zero)),
            )),
        );
        add_st(
            &mut items,
            "ipc_int_cast",
            i32_t,
            HirInit::Expr(h.cast(
                i32_t,
                h.cast(ptr_void, h.cast(i32_t, h.cast(ptr_void, zero))),
            )),
        );
        add_st(
            &mut items,
            "ipc_flt_cast",
            i32_t,
            HirInit::Expr(h.cast(i32_t, h.cast(ptr_void, h.cast(f64_t, h.flt("0.0"))))),
        );

        // --- L5325-5362: constexpr Record initializers ---
        let cl_pair = h.clit(
            s_pair_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        let cl_other = h.clit(
            s_other_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        add_ce(
            &mut items,
            "ce_rec_wrong",
            s_pair_t,
            HirInit::Expr(cl_other),
        );
        add_ce(
            &mut items,
            "ce_rec_noncl",
            s_pair_t,
            HirInit::Expr(g_pair_r),
        );
        // Shared CompoundLiteral in array hits const_record_init_memo (L5336, L5355-5358)!
        add_ce(
            &mut items,
            "ce_rec_memo",
            h.arr(s_pair_t, Some(2)),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(cl_pair),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(cl_pair),
                },
            ]),
        );

        // --- L5395-5436: is_const_ptr_init_expr memo & unevaluated ternary/non-addr ---
        add_st(
            &mut items,
            "ptr_memo",
            h.arr(ptr_void, Some(2)),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(addr_g1),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(addr_g1),
                },
            ]),
        );
        let cl_ptr_tern = h.clit(ptr_void, HirInit::Expr(h.ternary(one, addr_g1, zero)));
        let cl_ptr_z = h.clit(ptr_void, HirInit::Expr(zero));
        add_st(
            &mut items,
            "ptr_unev_t",
            ptr_void,
            HirInit::Expr(h.ternary(one, addr_g1, cl_ptr_tern)),
        );
        add_st(
            &mut items,
            "ptr_unev_z",
            ptr_void,
            HirInit::Expr(h.ternary(one, addr_g1, cl_ptr_z)),
        );
        add_st(
            &mut items,
            "ptr_nonc_t",
            ptr_void,
            HirInit::Expr(h.ternary(g1_r, addr_g1, zero)),
        );

        // --- L5461-5474, L5571-5966, L8393-8793: static/constexpr init-list designators & edge cases ---
        add_st(
            &mut items,
            "des_oob",
            h.arr(i32_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(h.int(5))],
                value: HirInit::Expr(one),
            }]),
        );
        add_st(
            &mut items,
            "des_u64max",
            h.arr(i32_t, None),
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(h.int_typed(
                    i128::from(u64::MAX),
                    false,
                    IntWidth::W64,
                    IntRank::LongLong,
                ))],
                value: HirInit::Expr(one),
            }]),
        );
        add_st(
            &mut items,
            "des_inc_rec",
            inc_s_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("x"))],
                value: HirInit::Expr(one),
            }]),
        );
        // L5571: had_empty_lead in array with zero-init brace elided (`[0] = 1` into `int[2][0]`)
        add_st(
            &mut items,
            "des_arr_z0_lead",
            h.arr(arr0, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(one),
            }]),
        );
        // L5609: same_record_expr in static array of structs
        add_st(
            &mut items,
            "st_arr_same_rec",
            h.arr(s_pair_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(cl_pair),
            }]),
        );
        // L5622-5633, L5731, L5838-5852, L5954-5966, L8393, L8580, L8624, L8657: *pos == before via empty struct / zero-len array
        add_st(
            &mut items,
            "st_arr_emp",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        add_ce(
            &mut items,
            "ce_arr_emp",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        add_st(
            &mut items,
            "st_arr_emp_bad",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(g1_r),
            }]),
        );
        add_st(
            &mut items,
            "st_rec_emp",
            s_pair_empty_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        add_st(
            &mut items,
            "st_rec_emp_bad",
            s_pair_empty_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(g1_r),
            }]),
        );
        add_st(
            &mut items,
            "st_rec_des_emp",
            s_has_str_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![Designator::Field(h.sym("e"))],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Field(h.sym("s"))],
                    value: HirInit::Expr(h.str_lit("ab", StringEncoding::Narrow)),
                },
                InitEntry {
                    designators: vec![Designator::Field(h.sym("p"))],
                    value: HirInit::Expr(cl_pair),
                },
            ]),
        );
        add_st(
            &mut items,
            "st_rec_zero_f",
            s_zero_arr_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        // L5681: brace-elided struct inside array followed by designator `[1].a = 2`
        add_st(
            &mut items,
            "st_arr_elide_des",
            h.arr(s_pair_t, Some(2)),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Index(one), Designator::Field(h.sym("a"))],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        // L5777: excess field in constexpr struct
        add_ce(
            &mut items,
            "ce_rec_excess",
            s_pair_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(zero),
                },
            ]),
        );
        // L5887 & L8791: scalar arm with !is_root && !entry.designators.is_empty()
        add_st(
            &mut items,
            "st_scalar_subdes",
            s_pair_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![Designator::Field(h.sym("a")), Designator::Index(zero)],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Field(h.sym("b"))],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        // L5907: excess scalar in constexpr
        add_ce(
            &mut items,
            "ce_scalar_excess",
            i32_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ]),
        );

        // --- L6027-7880: eval_const_bool_guarded, eval_const_ptr_cmp, eval_const_static_addr_guarded,
        //                 static_base_of, is_const_expr_mode_inner, is_static_address_expr_mode ---
        // Constexpr ptr with out-of-bounds static addr -> L6027/6028
        add_ce(
            &mut items,
            "cp_oob",
            ptr_i32,
            HirInit::Expr(h.bin(BinaryOp::Sub, garr_r, one)),
        );
        add_ce(
            &mut items,
            "b_cp_oob",
            bool_t,
            HirInit::Expr(h.name("cp_oob")),
        );
        // TLS globals -> L6042, L6696, L6860, L6965, L7101
        add_ce(&mut items, "b_tls_arr", bool_t, HirInit::Expr(g_tls_arr_r));
        add_ce(
            &mut items,
            "b_tls_addr",
            bool_t,
            HirInit::Expr(h.un(UnaryOp::AddressOf, g_tls_r)),
        );
        add_ce(
            &mut items,
            "b_tls_cmp1",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, g_tls_arr_r, garr_r)),
        );
        add_ce(
            &mut items,
            "b_tls_cmp2",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.un(UnaryOp::AddressOf, g_tls_r), addr_g1)),
        );
        // L6115, L6131, L6134, L6160, L6183: bool & ptr CompoundLiteral / Cast / Ternary
        let cl_bool_ns = h.clit(
            bool_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        let cl_ptr_one = h.clit(ptr_void, HirInit::Expr(one));
        let cl_ptr_ns = h.clit(
            ptr_void,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(zero),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
            ]),
        );
        add_ce(&mut items, "b_cl_bns", bool_t, HirInit::Expr(cl_bool_ns));
        add_ce(&mut items, "b_cl_p1", bool_t, HirInit::Expr(cl_ptr_one));
        add_ce(&mut items, "b_cl_pns", bool_t, HirInit::Expr(cl_ptr_ns));
        add_ce(
            &mut items,
            "b_cast_p1",
            bool_t,
            HirInit::Expr(h.cast(ptr_void, one)),
        );
        add_ce(
            &mut items,
            "b_tern_badu",
            bool_t,
            HirInit::Expr(h.ternary(one, addr_g1, h.cast(ptr_void, g1_r))),
        );
        // L6267-6288: eval_const_ptr_cmp
        let p_one = h.cast(ptr_void, one);
        let p_two = h.cast(ptr_void, two);
        let oob_p = h.bin(BinaryOp::Sub, garr_r, one);
        add_ce(
            &mut items,
            "pc_null_u",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, np, p_one)),
        );
        add_ce(
            &mut items,
            "pc_u_null",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, p_one, np)),
        );
        add_ce(
            &mut items,
            "pc_p_int",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Lt, p_one, one)),
        );
        add_ce(
            &mut items,
            "pc_int_p",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Lt, one, p_one)),
        );
        add_ce(
            &mut items,
            "pc_np_lt",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Lt, np, np)),
        );
        add_ce(
            &mut items,
            "pc_diff_lt",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Lt, addr_g1, addr_g2)),
        );
        add_ce(
            &mut items,
            "pc_oob_l",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, oob_p, garr_r)),
        );
        add_ce(
            &mut items,
            "pc_oob_r",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, garr_r, oob_p)),
        );
        // L6474, L6492-6495, L6549-6551, L6571: apply_static_ptr_index_offset & apply_static_member_offset
        add_ce(
            &mut items,
            "ap_fn_add",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Add, addr_fn14, one)),
        );
        add_ce(
            &mut items,
            "ap_ea_0",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Add, g_ea_r, zero)),
        );
        add_ce(
            &mut items,
            "ap_ea_1",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Add, g_ea_r, one)),
        );
        add_ce(
            &mut items,
            "ap_null_mem",
            bool_t,
            HirInit::Expr(h.un(
                UnaryOp::AddressOf,
                h.member(h.cast(h.ptr(s_pair_t), zero), "a", true),
            )),
        );
        // L6757, L6784, L6787, L6813, L6829, L6831, L6929, L7026, L7048, L7059-7061, L7146:
        // Direct hits on eval_const_static_addr_guarded & static_base_of via `E == &g1`
        add_ce(
            &mut items,
            "sa_sub_rev",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.bin(BinaryOp::Sub, one, addr_g1), addr_g1)),
        );
        add_ce(
            &mut items,
            "sa_cast_p1",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, p_one, addr_g1)),
        );
        add_ce(
            &mut items,
            "sa_cast_i",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.cast(i32_t, addr_g1), addr_g1)),
        );
        add_ce(
            &mut items,
            "sa_tern_badu",
            bool_t,
            HirInit::Expr(h.bin(
                BinaryOp::Eq,
                h.ternary(one, addr_g1, h.cast(ptr_void, g1_r)),
                addr_g1,
            )),
        );
        add_ce(
            &mut items,
            "sa_cl_pns",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, cl_ptr_ns, addr_g1)),
        );
        add_ce(
            &mut items,
            "sa_cl_rec",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, cl_pair, addr_g1)),
        );
        add_ce(
            &mut items,
            "sa_addr_lit",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.un(UnaryOp::AddressOf, one), addr_g1)),
        );
        add_ce(
            &mut items,
            "sb_tern_same",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.ternary(g1_r, addr_g1, addr_g1), addr_g1)),
        );
        add_ce(
            &mut items,
            "sb_tern_diff",
            bool_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, h.ternary(g1_r, addr_g1, addr_g2), addr_g1)),
        );

        // L7299, L7354, L7427, L7440-7449, L7500, L7730, L7776, L7793, L7821, L7861, L7880
        add_st(
            &mut items,
            "ce_untaken_enum",
            i32_t,
            HirInit::Expr(h.ternary(one, zero, h.name("E14A"))),
        );
        add_st(
            &mut items,
            "ce_preinc",
            i32_t,
            HirInit::Expr(h.un(UnaryOp::PreInc, g1_r)),
        );
        add_st(
            &mut items,
            "ce_add_2ptr",
            ptr_void,
            HirInit::Expr(h.bin(BinaryOp::Add, addr_g1, addr_g2)),
        );
        add_st(
            &mut items,
            "ce_sub_unev1",
            i32_t,
            HirInit::Expr(h.ternary(one, zero, h.cast(i32_t, h.bin(BinaryOp::Sub, one, addr_g1)))),
        );
        add_st(
            &mut items,
            "ce_sub_unev2",
            i32_t,
            HirInit::Expr(h.ternary(
                one,
                zero,
                h.cast(i32_t, h.bin(BinaryOp::Sub, h.cast(ptr_void, zero), one)),
            )),
        );
        add_st(
            &mut items,
            "ce_sub_2ptr",
            i32_t,
            HirInit::Expr(h.cast(i32_t, h.bin(BinaryOp::Sub, addr_g1, addr_g2))),
        );
        add_st(
            &mut items,
            "ce_sub_nonc",
            ptr_void,
            HirInit::Expr(h.bin(BinaryOp::Sub, addr_g1, g1_r)),
        );
        add_st(
            &mut items,
            "ce_eq_2bad",
            i32_t,
            HirInit::Expr(h.bin(BinaryOp::Eq, p_one, p_two)),
        );
        add_st(
            &mut items,
            "ce_plus_clptr",
            i32_t,
            HirInit::Expr(h.un(UnaryOp::Plus, cl_ptr0)),
        );
        add_st(
            &mut items,
            "ce_deref_null_fn",
            h.ptr(h.fn_ty(vec![], void_t, false)),
            HirInit::Expr(h.un(
                UnaryOp::Deref,
                h.cast(h.ptr(h.fn_ty(vec![], void_t, false)), zero),
            )),
        );
        add_st(
            &mut items,
            "ce_addr_memo",
            i32_t,
            HirInit::Expr(h.bin(
                BinaryOp::Eq,
                h.un(UnaryOp::AddressOf, g1_r),
                h.un(UnaryOp::AddressOf, g1_r),
            )),
        );
        add_st(
            &mut items,
            "ce_addr_enum",
            ptr_void,
            HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("E14A"))),
        );
        add_st(
            &mut items,
            "ce_idx_null",
            ptr_void,
            HirInit::Expr(h.un(UnaryOp::AddressOf, h.idx(h.cast(ptr_i32, zero), zero))),
        );
        add_st(
            &mut items,
            "ce_addr_lit2",
            ptr_void,
            HirInit::Expr(h.un(UnaryOp::AddressOf, one)),
        );

        // --- L13206, L13261, L13275, L13309-13341, L13362, L13404-13412, L13428: eval_layout_free_ice ---
        for sub in [
            h.int(i128::MAX),
            h.un(UnaryOp::AddressOf, sz),
            h.un(UnaryOp::AddressOf, one),
            h.bin(BinaryOp::LogicalAnd, zero, sz),
            h.bin(BinaryOp::LogicalAnd, one, one),
            h.bin(BinaryOp::LogicalOr, one, sz),
            h.bin(BinaryOp::LogicalOr, zero, one),
            h.bin(BinaryOp::Div, sz, one),
            h.bin(BinaryOp::Div, sz, zero),
            h.ternary(zero, one, two),
            h.str_lit("x", StringEncoding::Narrow),
        ] {
            items.push(h.n(HirNode::StaticAssert {
                cond: h.bin(BinaryOp::Add, sz, sub),
                message: None,
            }));
        }

        // --- L10384: _Atomic on array type ---
        items.push(h.var(
            "g_atomic_arr",
            h.atomic_ty(arr4),
            DeclFlags::default(),
            None,
        ));

        // --- L10476, L10676: _Generic with Error type & failed inner _Generic ---
        let inner_bad_gen = h.n(HirNode::GenericSelection {
            controlling: one,
            associations: vec![GenericAssociation {
                ty: Some(f64_t),
                expr: two,
            }],
            selected: None,
        });
        let outer_gen = h.n(HirNode::GenericSelection {
            controlling: one,
            associations: vec![
                GenericAssociation {
                    ty: Some(h.named("NoSuchType14")),
                    expr: zero,
                },
                GenericAssociation {
                    ty: Some(i32_t),
                    expr: inner_bad_gen,
                },
                GenericAssociation {
                    ty: None,
                    expr: one,
                },
            ],
            selected: None,
        });
        items.push(h.var(
            "g_gen14",
            i32_t,
            DeclFlags::default(),
            Some(HirInit::Expr(outer_gen)),
        ));

        // --- L12387: TagKind::Enum with inline def_node that is neither record nor enum ---
        let bad_enum_tag = h.tag(TagKind::Enum, None);
        h.cx().set_inline_type_def(bad_enum_tag, one);
        items.push(h.var("g_bad_etag", bad_enum_tag, DeclFlags::default(), None));

        // --- Block-scope function exercising L1921, L4786, L5333, L6054-6055, L6708-6713,
        //     L6870-6875, L6976-6977, L7110-7112, L7310-7313, L7827, L7836, L7872,
        //     L10067-10070, L10353, L12549, L12564, L12622, L12627-12629 ---
        let loc_stat_ce_unres = h.var(
            "ls_ce_u",
            h.arr_expr(i32_t, sz),
            DeclFlags {
                storage: Some(StorageClass::Static),
                constexpr: true,
                ..DeclFlags::default()
            },
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            }])),
        );
        let loc_ce_cl_flt = h.var(
            "l_ce_clf",
            f64_t,
            flags_constexpr(),
            Some(HirInit::Expr(h.clit(f64_t, HirInit::Expr(h.flt("1.0"))))),
        );
        let loc_ce_cl_rec = h.var(
            "l_ce_clr",
            s_pair_t,
            flags_constexpr(),
            Some(HirInit::Expr(cl_pair)),
        );
        let loc_auto_arr = h.var("l_auto_a", arr4, DeclFlags::default(), None);
        let loc_stat_arr = h.var("l_stat_a", arr4, flags_storage(StorageClass::Static), None);
        let loc_stls_arr = h.var(
            "l_stls_a",
            arr4,
            flags_tls(Some(StorageClass::Static)),
            None,
        );
        let loc_auto_x = h.var("l_auto_x", i32_t, DeclFlags::default(), None);
        let loc_stat_x = h.var("l_stat_x", i32_t, flags_storage(StorageClass::Static), None);
        let loc_stls_x = h.var(
            "l_stls_x",
            i32_t,
            flags_tls(Some(StorageClass::Static)),
            None,
        );
        let loc_auto_s = h.var("l_auto_s", s_pair_t, DeclFlags::default(), None);
        let loc_auto_sp = h.var("l_auto_sp", h.ptr(s_pair_t), DeclFlags::default(), None);
        let loc_ce_i = h.var("l_ce_i", i32_t, flags_constexpr(), Some(HirInit::Expr(one)));
        let loc_ce_p = h.var(
            "l_ce_p",
            ptr_void,
            flags_constexpr(),
            Some(HirInit::Expr(addr_g1)),
        );
        let loc_ce_a = h.var(
            "l_ce_a",
            arr4,
            flags_constexpr(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        );
        let loc_ce_tls = h.var(
            "l_ce_t",
            i32_t,
            DeclFlags {
                thread_local: true,
                constexpr: true,
                ..DeclFlags::default()
            },
            Some(HirInit::Expr(one)),
        );
        let p_arr4 = h.var("pa4", h.ptr(arr4), DeclFlags::default(), None);
        let p_arru = h.var("pau", h.ptr(h.arr(i32_t, None)), DeclFlags::default(), None);

        let mut blk_stmts = vec![
            loc_stat_ce_unres,
            loc_ce_cl_flt,
            loc_ce_cl_rec,
            loc_auto_arr,
            loc_stat_arr,
            loc_stls_arr,
            loc_auto_x,
            loc_stat_x,
            loc_stls_x,
            loc_auto_s,
            loc_auto_sp,
            loc_ce_i,
            loc_ce_p,
            loc_ce_a,
            loc_ce_tls,
            p_arr4,
            p_arru,
        ];
        // Local static/auto/tls array & scalar in eval_const_bool / static_addr / static_base
        for (idx, e) in [
            h.name("l_auto_a"),
            h.name("l_stat_a"),
            h.name("l_stls_a"),
            h.un(UnaryOp::AddressOf, h.name("l_auto_x")),
            h.un(UnaryOp::AddressOf, h.name("l_stat_x")),
            h.un(UnaryOp::AddressOf, h.name("l_stls_x")),
            h.bin(BinaryOp::Eq, h.name("l_auto_a"), garr_r),
            h.bin(BinaryOp::Eq, h.name("l_stls_a"), garr_r),
            h.bin(
                BinaryOp::Eq,
                h.un(UnaryOp::AddressOf, h.name("l_auto_x")),
                addr_g1,
            ),
            h.bin(
                BinaryOp::Eq,
                h.un(UnaryOp::AddressOf, h.name("l_stls_x")),
                addr_g1,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            blk_stmts.push(h.var(
                &format!("lb_{idx}"),
                bool_t,
                flags_constexpr(),
                Some(HirInit::Expr(e)),
            ));
        }
        // LocalVar in is_const_expr_mode_inner (untaken branches) -> L7310-7313
        for (idx, e) in [
            h.ternary(one, zero, h.name("l_ce_i")),
            h.ternary(one, zero, h.name("l_ce_a")),
            h.ternary(one, zero, h.name("l_ce_t")),
            h.ternary(one, zero, h.name("l_stat_x")),
            h.ternary(one, zero, h.bin(BinaryOp::Add, one, h.name("l_ce_p"))),
        ]
        .into_iter()
        .enumerate()
        {
            blk_stmts.push(h.var(
                &format!("lce_{idx}"),
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(e)),
            ));
        }
        // Local static address checks: L7821 (param), L7827 (&auto_s.a), L7836 (&auto_sp->a), L7872 (&(int){1})
        blk_stmts.push(h.var(
            "lp_p",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("p_arg")))),
        ));
        blk_stmts.push(h.var(
            "lp_ms",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(
                UnaryOp::AddressOf,
                h.member(h.name("l_auto_s"), "a", false),
            ))),
        ));
        blk_stmts.push(h.var(
            "lp_mp",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(
                UnaryOp::AddressOf,
                h.member(h.name("l_auto_sp"), "a", true),
            ))),
        ));
        blk_stmts.push(h.var(
            "lp_cl",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(
                h.un(UnaryOp::AddressOf, h.clit(i32_t, HirInit::Expr(one))),
            )),
        ));
        // L10067-10070: ternary_type null-pointer combos
        blk_stmts.push(h.expr_stmt(h.ternary(one, h.cast(ptr_void, zero), h.cast(ptr_i32, zero))));
        blk_stmts.push(h.expr_stmt(h.ternary(one, one, h.cast(ptr_void, zero))));
        // L10353: pointer to sized array vs pointer to unsized array
        blk_stmts.push(h.expr_stmt(h.ternary(one, h.name("pa4"), h.name("pau"))));
        // L12549 & L12564: integer_promote_expr on 40-bit unsigned enum bit-field & float bit-field
        blk_stmts.push(h.expr_stmt(h.un(UnaryOp::Plus, h.member(h.name("g_bf_u64"), "f", false))));
        blk_stmts.push(h.expr_stmt(h.un(UnaryOp::Plus, h.member(h.name("g_bf_bad"), "d", false))));
        // L12622, L12627-12629: usual_arithmetic_exprs with Error & mixed std/decimal float
        blk_stmts.push(h.expr_stmt(h.ternary(one, h.flt("1.0"), h.flt("1.0dl"))));
        blk_stmts.push(h.expr_stmt(h.ternary(one, h.name("no_such_14"), h.flt("1.0"))));
        blk_stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, h.flt("1.0"), h.flt("1.0dl"))));
        blk_stmts.push(h.expr_stmt(h.bin(BinaryOp::Add, h.name("no_such_14"), one)));

        items.push(h.func(
            "f_blk14",
            vec![(Some("p_arg"), i32_t)],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(blk_stmts)),
        ));

        let _ = u64_t;
        let _ = h.resolve_items(items);
    }

    // 6) LP64 layout-specific hits:
    //    - L6608: bit-field address in apply_static_member_offset
    //    - L13683, L13696-13715: union containing incomplete struct field inside sizeof
    {
        let h = H::new();
        let i32_t = h.i32();
        let s_bf = h.record(
            RecordKind::Struct,
            Some("SBf14L"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("bf"), i32_t, Some(h.int(4))),
            ],
        );
        let s_bf_t = h.tag(TagKind::Struct, Some("SBf14L"));
        let g_sbf = h.var("g_sbf", s_bf_t, DeclFlags::default(), None);
        let ce_bf_addr = h.var(
            "ce_bf_a",
            h.bool_t(),
            flags_constexpr(),
            Some(HirInit::Expr(h.un(
                UnaryOp::AddressOf,
                h.member(h.name("g_sbf"), "bf", false),
            ))),
        );
        let u_inc = h.record(
            RecordKind::Union,
            Some("UInc14L"),
            vec![h.field(
                Some("bad"),
                h.tag(TagKind::Struct, Some("Missing14L")),
                None,
            )],
        );
        let sa_uinc = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(h.tag(TagKind::Union, Some("UInc14L")))),
            message: None,
        });
        let _ = h.resolve_items_layout(vec![s_bf, g_sbf, ce_bf_addr, u_inc, sa_uinc], LP64);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "precision test targeting all remaining genuinely reachable lines and branches before Phase 2"
)]
fn region15_precision_hits() {
    // 1) Parity-flipped depth limits:
    //    - record_size_and_align_inner L13679 (array wrapping 130-deep struct -> depth=256 in record_size_and_align_inner!)
    //    - advance_array_tail L3060 (designated [0][0] into 135-deep array -> depth=256 in advance_array_tail!)
    {
        let h = H::new();
        let i32_t = h.i32();
        let mut items = Vec::new();
        items.push(h.record(
            RecordKind::Struct,
            Some("R0"),
            vec![h.field(Some("f"), i32_t, None)],
        ));
        let mut cur_t = h.tag(TagKind::Struct, Some("R0"));
        for i in 1..132 {
            let nm = format!("R{i}");
            items.push(h.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h.field(Some("f"), cur_t, None)],
            ));
            cur_t = h.tag(TagKind::Struct, Some(&nm));
        }
        // Array of 1 R131 -> type_size_and_align(Array, 0) -> (R131, 1) -> record_size_and_align(R131, 2) -> ... -> depth=256!
        let sa_rec_depth = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(h.arr(cur_t, Some(1)))),
            message: None,
        });
        // Union with Error-typed field (complete=true, field size returns None -> L13696-13715!)
        let u_err = h.record(
            RecordKind::Union,
            Some("UErr15"),
            vec![h.field(Some("bad"), h.named("NoSuchFieldTy15"), None)],
        );
        let sa_uerr = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(h.tag(TagKind::Union, Some("UErr15")))),
            message: None,
        });
        // Incomplete struct pointer + 1 -> record_size_and_align_inner !rec.complete (L13683!)
        let inc15_t = h.tag(TagKind::Struct, Some("Inc15"));
        let g15 = h.var("g15", i32_t, DeclFlags::default(), None);
        let st_inc_ptr = h.var(
            "st_inc_p",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(
                h.bin(
                    BinaryOp::Add,
                    h.cast(h.ptr(inc15_t), h.un(UnaryOp::AddressOf, h.name("g15"))),
                    h.int(1),
                ),
                h.int(1),
                h.int(0),
            ))),
        );
        items.extend([sa_rec_depth, u_err, sa_uerr, g15, st_inc_ptr]);
        let _ = h.resolve_items_layout(items, LP64);
    }
    {
        // advance_array_tail depth >= MAX_SEMA_DEPTH (L3060) via designated `[0][0]` flipping parity!
        let h = H::new();
        let mut ty = h.i32();
        for _ in 0..135 {
            ty = h.arr(ty, Some(1));
        }
        let v = h.var(
            "arr_tail_par",
            h.arr(ty, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(h.int(0)), Designator::Index(h.int(0))],
                value: HirInit::Expr(h.int(1)),
            }])),
        );
        let _ = h.resolve_items(vec![v]);
    }

    // 2) Direct Ternary-condition hits for eval_const_bool_guarded, eval_const_ptr_cmp,
    //    eval_const_static_addr_guarded, eval_const_static_lvalue_addr_guarded,
    //    apply_static_ptr_index_offset, apply_static_member_offset, static_base_of!
    //    AND `(void)1` hits for every `*pos == before` in init-list resolvers & advancers!
    //    AND binary f128 NaN/Inf strict hits!
    {
        let h = H::new();
        let i32_t = h.i32();
        let bool_t = h.bool_t();
        let f32_t = h.f32();
        let f64_t = h.f64();
        let f128_t = h.f128();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let ptr_i32 = h.ptr(i32_t);
        let arr4 = h.arr(i32_t, Some(4));
        let arr0 = h.arr(i32_t, Some(0));
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let void_expr = h.cast(void_t, one);
        let np = h.n(HirNode::Nullptr);

        let mut items = Vec::new();
        let s_empty = h.record(RecordKind::Struct, Some("Emp15"), vec![]);
        let s_empty_t = h.tag(TagKind::Struct, Some("Emp15"));
        let s_has_emp = h.record(
            RecordKind::Struct,
            Some("HasEmp15"),
            vec![
                h.field(Some("e"), s_empty_t, None),
                h.field(Some("x"), i32_t, None),
            ],
        );
        let s_has_emp_t = h.tag(TagKind::Struct, Some("HasEmp15"));
        let s_anon_emp = h.record(
            RecordKind::Struct,
            Some("AnonEmp15"),
            vec![
                h.field(None, s_has_emp_t, None),
                h.field(Some("y"), i32_t, None),
            ],
        );
        let s_anon_emp_t = h.tag(TagKind::Struct, Some("AnonEmp15"));
        let s_pair = h.record(
            RecordKind::Struct,
            Some("Pair15"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("b"), i32_t, None),
            ],
        );
        let s_pair_t = h.tag(TagKind::Struct, Some("Pair15"));
        let s_two_emp = h.record(
            RecordKind::Struct,
            Some("TwoEmp15"),
            vec![
                h.field(Some("a"), s_empty_t, None),
                h.field(Some("b"), s_empty_t, None),
            ],
        );
        let s_two_emp_t = h.tag(TagKind::Struct, Some("TwoEmp15"));
        let inc_s_t = h.tag(TagKind::Struct, Some("Inc15B"));
        items.extend([s_empty, s_has_emp, s_anon_emp, s_pair, s_two_emp]);

        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
        let garr = h.var("garr", arr4, DeclFlags::default(), None);
        let g_ea = h.var(
            "g_ea",
            h.arr(s_empty_t, Some(2)),
            DeclFlags::default(),
            None,
        );
        let g_two_emp = h.var("g_te", s_two_emp_t, DeclFlags::default(), None);
        let g_tls = h.var("g_tls", i32_t, flags_tls(None), None);
        let g_tls_arr = h.var("g_tls_arr", arr4, flags_tls(None), None);
        let fn15 = h.func("fn15", vec![], void_t, false, DeclFlags::default(), None);
        items.extend([g1, g2, garr, g_ea, g_two_emp, g_tls, g_tls_arr, fn15]);

        let g1_r = h.name("g1");
        let g2_r = h.name("g2");
        let garr_r = h.name("garr");
        let g_ea_r = h.name("g_ea");
        let fn15_r = h.name("fn15");
        let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
        let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
        let addr_fn15 = h.un(UnaryOp::AddressOf, fn15_r);
        let p_one = h.cast(ptr_void, one);
        let oob_p = h.bin(BinaryOp::Sub, garr_r, one);

        let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_storage(StorageClass::Static), Some(init)));
        };
        let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_constexpr(), Some(init)));
        };
        // Helper: `static int nm = (cond ? 1 : 0);` -> enters eval_const_bool_guarded(cond, true) directly!
        let mut tc_idx = 0_usize;
        let mut add_cond = |items: &mut Vec<HirNodeId>, cond: HirNodeId| {
            tc_idx += 1;
            items.push(h.var(
                &format!("tc_{tc_idx}"),
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(cond, one, zero))),
            ));
        };

        // --- Binary f128 strict NaN / Inf (using binary f128 operands, NOT decimal `1.0dl`!) ---
        let f1_128 = h.cast(f128_t, h.flt("1.0"));
        let inf_128 = h.cast(f128_t, h.flt("inf"));
        let nan_128 = h.cast(f128_t, h.flt("nan"));
        add_ce(
            &mut items,
            "f128_nan",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, nan_128, f1_128)),
        );
        add_ce(
            &mut items,
            "f128_infa",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, inf_128, f1_128)),
        );
        add_ce(
            &mut items,
            "f128_infb",
            f128_t,
            HirInit::Expr(h.bin(BinaryOp::Add, f1_128, inf_128)),
        );

        // --- Direct eval_const_bool_guarded / eval_const_ptr_cmp / eval_const_static_addr_guarded / static_base_of ---
        let cl_bool_ns = h.clit(
            bool_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        let cl_ptr_1 = h.clit(ptr_void, HirInit::Expr(one));
        let cl_ptr_ns = h.clit(
            ptr_void,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(zero),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
            ]),
        );
        let cl_pair = h.clit(
            s_pair_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        for cond in [
            // eval_const_bool_guarded
            h.name("g_tls_arr"),
            h.un(UnaryOp::AddressOf, h.name("g_tls")),
            cl_bool_ns,
            cl_ptr_1,
            cl_ptr_ns,
            p_one,
            h.ternary(one, addr_g1, h.cast(ptr_void, g1_r)),
            h.un(UnaryOp::Deref, h.cast(h.ptr(arr4), zero)),
            h.un(UnaryOp::Deref, h.cast(h.ptr(arr4), oob_p)),
            h.un(UnaryOp::AddressOf, h.name("g_te")), // memo in layout_free_bounds_for_object_type L6374!
            // eval_const_ptr_cmp
            h.bin(BinaryOp::Eq, np, p_one),
            h.bin(BinaryOp::Eq, p_one, np),
            h.bin(BinaryOp::Lt, p_one, one),
            h.bin(BinaryOp::Lt, one, p_one),
            h.bin(BinaryOp::Lt, np, np),
            h.bin(BinaryOp::Lt, addr_g1, addr_g2),
            h.bin(BinaryOp::Eq, oob_p, garr_r),
            h.bin(BinaryOp::Eq, garr_r, oob_p),
            // apply_static_ptr_index_offset & apply_static_member_offset
            h.bin(BinaryOp::Add, addr_fn15, one),
            h.bin(BinaryOp::Add, g_ea_r, zero),
            h.bin(BinaryOp::Add, g_ea_r, one),
            h.un(
                UnaryOp::AddressOf,
                h.member(h.cast(h.ptr(s_pair_t), zero), "a", true),
            ),
            // eval_const_static_addr_guarded & static_base_of via `E < &g1` (skips Eq null shortcut!)
            h.bin(BinaryOp::Lt, h.name("g_tls_arr"), garr_r),
            h.bin(
                BinaryOp::Lt,
                h.un(UnaryOp::AddressOf, h.name("g_tls")),
                addr_g1,
            ),
            h.bin(BinaryOp::Lt, h.bin(BinaryOp::Sub, one, addr_g1), addr_g1),
            h.bin(
                BinaryOp::Lt,
                h.bin(BinaryOp::Add, addr_g1, addr_g2),
                addr_g1,
            ),
            h.bin(BinaryOp::Lt, p_one, addr_g1),
            h.bin(BinaryOp::Lt, h.cast(i32_t, addr_g1), addr_g1),
            h.bin(
                BinaryOp::Lt,
                h.ternary(one, addr_g1, h.cast(ptr_void, g1_r)),
                addr_g1,
            ),
            h.bin(BinaryOp::Lt, cl_ptr_ns, addr_g1),
            h.bin(BinaryOp::Lt, cl_pair, addr_g1),
            h.bin(BinaryOp::Lt, h.un(UnaryOp::AddressOf, one), addr_g1),
            h.bin(BinaryOp::Lt, h.ternary(g1_r, addr_g1, addr_g1), addr_g1),
            h.bin(BinaryOp::Lt, h.ternary(g1_r, addr_g1, addr_g2), addr_g1),
            // eval_const_static_addr_guarded Deref of null ptr to array -> filter != Null
            h.bin(
                BinaryOp::Lt,
                h.un(UnaryOp::Deref, h.cast(h.ptr(arr4), zero)),
                garr_r,
            ),
            // eval_const_static_addr_guarded / static_base_of same-base Eq on non-trivial nodes
            h.bin(
                BinaryOp::Eq,
                h.ternary(one, addr_g1, h.cast(ptr_void, g1_r)),
                addr_g1,
            ),
            h.bin(BinaryOp::Eq, h.ternary(g1_r, addr_g1, addr_g1), addr_g1),
            h.bin(BinaryOp::Eq, h.ternary(g1_r, addr_g1, addr_g2), addr_g1),
            h.bin(
                BinaryOp::Eq,
                h.cast(ptr_void, h.cast(ptr_i32, addr_g1)),
                addr_g1,
            ),
        ] {
            add_cond(&mut items, cond);
        }

        // --- `(void)1` in empty-struct / zero-length-array init lists -> hits EVERY `*pos == before`! ---
        // L3076 (advance_array_tail), L3118 (advance_struct_tail)
        items.push(h.var(
            "adv_arr_emp",
            h.arr(h.arr(s_empty_t, Some(2)), None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(void_expr),
            }])),
        ));
        items.push(h.var(
            "adv_st_emp",
            h.arr(s_has_emp_t, None),
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(void_expr),
            }])),
        ));
        // L5571 (had_empty_lead in array zero-init brace elided)
        add_st(
            &mut items,
            "st_arr_z0_elide",
            h.arr(h.arr(arr0, Some(2)), Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }]),
        );
        // L5622-5633 (*pos == before in static/constexpr array) + L8393 (resolve_init_list)
        add_st(
            &mut items,
            "st_arr_v_ok",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(void_expr),
            }]),
        );
        add_ce(
            &mut items,
            "ce_arr_v_bad",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(void_expr),
            }]),
        );
        add_st(
            &mut items,
            "st_arr_v_nonc",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.cast(void_t, g1_r)),
            }]),
        );
        // L5681 (incomplete record inside array followed by designator `[1] = 2`)
        add_st(
            &mut items,
            "st_inc_arr_des",
            h.arr(inc_s_t, Some(2)),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Index(one)],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        // L5731 & L8580 (anonymous nested field path with *pos == before via `(void)1`)
        add_st(
            &mut items,
            "st_anon_emp_des",
            s_anon_emp_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("e"))],
                value: HirInit::Expr(void_expr),
            }]),
        );
        // L5838-5852 & L8624 (struct field brace-elision *pos == before with `(void)1`)
        add_st(
            &mut items,
            "st_rec_v_ok",
            s_has_emp_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(void_expr),
            }]),
        );
        add_st(
            &mut items,
            "st_rec_v_nonc",
            s_has_emp_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h.cast(void_t, g1_r)),
            }]),
        );
        // L5954-5966 & L8393 (designated empty struct/array *pos == before with `(void)1`)
        add_st(
            &mut items,
            "st_des_v_ok",
            s_has_emp_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("e"))],
                value: HirInit::Expr(void_expr),
            }]),
        );
        add_st(
            &mut items,
            "st_des_v_arr",
            h.arr(s_empty_t, Some(2)),
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(void_expr),
            }]),
        );
        // L5907: constexpr scalar with designator `{ [0] = 1 }`!
        add_ce(
            &mut items,
            "ce_scalar_des",
            i32_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(one),
            }]),
        );

        // --- L7772-7776 (is_static_array_or_func_decay_mode: deref of null ptr to array/fn) ---
        let ptr_arr4 = h.ptr(arr4);
        add_st(
            &mut items,
            "st_deref_null_arr",
            ptr_i32,
            HirInit::Expr(h.un(UnaryOp::Deref, h.cast(ptr_arr4, zero))),
        );
        // --- L14334 (AddrCarry::join with self.may_func == true inside `static` init!) ---
        add_st(
            &mut items,
            "ac_fn_join",
            ptr_void,
            HirInit::Expr(h.ternary(g1_r, addr_fn15, addr_g1)),
        );
        // --- L7210 (is_const_bool_operand_ok: evaluated && !is_ptr && is_addr -> e.g. `(intptr_t)&g1` as bool!) ---
        add_st(
            &mut items,
            "bool_addr_int",
            bool_t,
            HirInit::Expr(h.cast(h.i64(), addr_g1)),
        );
        // --- L7694-7706 (Cast to Enum in is_const_expr_mode_inner: ptr-like & float overflow!) ---
        let e15 = h.enum_def(Some("E15"), vec![("E15A", None)]);
        let e15_t = h.tag(TagKind::Enum, Some("E15"));
        items.push(e15);
        add_st(
            &mut items,
            "cast_e_p0",
            e15_t,
            HirInit::Expr(h.cast(e15_t, h.cast(ptr_void, zero))),
        );
        add_st(
            &mut items,
            "cast_e_p1",
            e15_t,
            HirInit::Expr(h.cast(e15_t, p_one)),
        );
        add_st(
            &mut items,
            "cast_e_noa",
            i32_t,
            HirInit::Expr(h.un(UnaryOp::Plus, h.cast(e15_t, h.cast(ptr_void, zero)))),
        );
        add_st(
            &mut items,
            "cast_e_fov",
            e15_t,
            HirInit::Expr(h.cast(e15_t, h.bin(BinaryOp::Add, h.flt("1e30"), h.flt("1.0")))),
        );
        add_st(
            &mut items,
            "cast_e_fok",
            e15_t,
            HirInit::Expr(h.cast(e15_t, h.bin(BinaryOp::Add, h.flt("1.0"), h.flt("2.0")))),
        );

        // --- Block-scope tests: L6054-6055, L6708-6713, L6870-6875, L6976-6977, L7110-7112 ---
        let loc_auto_a = h.var("la_a", arr4, DeclFlags::default(), None);
        let loc_stls_a = h.var("ls_ta", arr4, flags_tls(Some(StorageClass::Static)), None);
        let loc_auto_x = h.var("la_x", i32_t, DeclFlags::default(), None);
        let loc_stls_x = h.var("ls_tx", i32_t, flags_tls(Some(StorageClass::Static)), None);
        let mut blk = vec![loc_auto_a, loc_stls_a, loc_auto_x, loc_stls_x];
        for (i, c) in [
            h.name("la_a"),
            h.name("ls_ta"),
            h.un(UnaryOp::AddressOf, h.name("la_x")),
            h.un(UnaryOp::AddressOf, h.name("ls_tx")),
            h.bin(BinaryOp::Lt, h.name("la_a"), garr_r),
            h.bin(BinaryOp::Lt, h.name("ls_ta"), garr_r),
            h.bin(
                BinaryOp::Lt,
                h.un(UnaryOp::AddressOf, h.name("la_x")),
                addr_g1,
            ),
            h.bin(
                BinaryOp::Lt,
                h.un(UnaryOp::AddressOf, h.name("ls_tx")),
                addr_g1,
            ),
            // Local CompoundLiteral in eval_const_bool / eval_const_static_addr / static_base / addr_carry / is_const_int_via_ptr_cast
            h.clit(ptr_void, HirInit::Expr(zero)),
            h.bin(
                BinaryOp::Lt,
                h.clit(ptr_void, HirInit::Expr(addr_g1)),
                addr_g1,
            ),
            h.un(UnaryOp::AddressOf, h.clit(i32_t, HirInit::Expr(one))),
        ]
        .into_iter()
        .enumerate()
        {
            blk.push(h.var(
                &format!("ltc_{i}"),
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(c, one, zero))),
            ));
        }
        // L10067: `a_null && b_ptr && (!b_null || !a_ptr)` with `a_null=true, a_ptr=true, b_null=true, b_ptr=true` -> `1 ? (void*)0 : (void*)0`
        blk.push(h.expr_stmt(h.ternary(one, h.cast(ptr_void, zero), h.cast(ptr_void, zero))));
        // L12627: explicit Decimal64 mixed with Double in ternary/binary
        let d64_t = h.float_ranked(64, FloatRank::Decimal64);
        let d64_v = h.cast(d64_t, h.flt("1.0"));
        blk.push(h.expr_stmt(h.ternary(one, h.flt("1.0"), d64_v)));
        blk.push(h.expr_stmt(h.bin(BinaryOp::Add, h.flt("1.0"), d64_v)));

        items.push(h.func(
            "f_blk15",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(blk)),
        ));

        let _ = (f32_t, f64_t);
        let _ = h.resolve_items(items);
    }

    // 3) LP64 layout hits: static int *p = ... with negative offset (L14271), bit-field in apply_static_member_offset (L6608),
    //    and `eval_const_static_addr_guarded` with `Ternary` of non-ptr result type (L6809)
    {
        let h = H::new();
        let i32_t = h.i32();
        let arr4 = h.arr(i32_t, Some(4));
        let s_bf = h.record(
            RecordKind::Struct,
            Some("SBf15"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("bf"), i32_t, Some(h.int(4))),
            ],
        );
        let s_bf_t = h.tag(TagKind::Struct, Some("SBf15"));
        let g_sbf = h.var("g_sbf", s_bf_t, DeclFlags::default(), None);
        let garr = h.var("garr", arr4, DeclFlags::default(), None);
        let tc_bf = h.var(
            "tc_bf",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(
                h.un(UnaryOp::AddressOf, h.member(h.name("g_sbf"), "bf", false)),
                h.int(1),
                h.int(0),
            ))),
        );
        // Negative offset from array with layout: `(garr - 1)` in Ternary cond -> StaticAddr::Object { byte_offset: None }
        let tc_neg = h.var(
            "tc_neg",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(
                h.bin(BinaryOp::Sub, h.name("garr"), h.int(1)),
                h.int(1),
                h.int(0),
            ))),
        );
        let _ = h.resolve_items_layout(vec![s_bf, g_sbf, garr, tc_bf, tc_neg], LP64);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "sweeps the final batch of genuinely reachable branches using arrow-member direct probes and init-list limits"
)]
fn region16_last_reachable_tests() {
    let h = H::new();
    let i32_t = h.i32();
    let f64_t = h.f64();
    let void_t = h.void();
    let ptr_void = h.ptr(void_t);
    let ptr_i32 = h.ptr(i32_t);
    let arr4 = h.arr(i32_t, Some(4));
    let zero = h.int(0);
    let one = h.int(1);
    let two = h.int(2);

    let s_pair = h.record(
        RecordKind::Struct,
        Some("Pair16"),
        vec![
            h.field(Some("a"), i32_t, None),
            h.field(Some("b"), i32_t, None),
        ],
    );
    let s_pair_t = h.tag(TagKind::Struct, Some("Pair16"));
    let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
    let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
    let garr = h.var("garr", arr4, DeclFlags::default(), None);
    let g_tls = h.var("g_tls", i32_t, flags_tls(None), None);
    let g_tls_arr = h.var("g_tls_arr", arr4, flags_tls(None), None);
    let fn16 = h.func("fn16", vec![], void_t, false, DeclFlags::default(), None);
    let mut items = vec![s_pair, g1, g2, garr, g_tls, g_tls_arr, fn16];

    let g1_r = h.name("g1");
    let g2_r = h.name("g2");
    let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
    let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
    let addr_fn16 = h.un(UnaryOp::AddressOf, h.name("fn16"));
    let p_one = h.cast(ptr_void, one);
    let cl_ptr_ns = h.clit(
        ptr_void,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(zero),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
        ]),
    );
    let cl_pair = h.clit(
        s_pair_t,
        HirInit::List(vec![
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            },
            InitEntry {
                designators: vec![],
                value: HirInit::Expr(two),
            },
        ]),
    );

    // Universal probe: `static int x = (&((E)->a) ? 1 : 0);` and `static void *p = &((E)->a);`
    // directly invokes eval_const_static_addr_guarded(E) AND static_base_of(E) for ANY E!
    for (i, e) in [
        h.name("g_tls_arr"),
        h.name("g1"),
        h.un(UnaryOp::Deref, addr_g1),
        h.member(cl_pair, "a", false),
        h.bin(BinaryOp::Sub, one, addr_g1),
        h.bin(BinaryOp::Add, addr_g1, addr_g2),
        p_one,
        h.cast(i32_t, addr_g1),
        h.ternary(one, one, two),
        h.ternary(one, addr_g1, h.cast(ptr_void, g1_r)),
        h.ternary(g1_r, p_one, p_one), // tb=None, eb=None -> L7061!
        cl_ptr_ns,
        cl_pair,
        h.un(UnaryOp::AddressOf, one),
    ]
    .into_iter()
    .enumerate()
    {
        let arrow_m = h.un(UnaryOp::AddressOf, h.member(e, "a", true));
        items.push(h.var(
            &format!("pr_c_{i}"),
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(arrow_m, one, zero))),
        ));
        items.push(h.var(
            &format!("pr_p_{i}"),
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(arrow_m)),
        ));
    }
    // AddrCarry::join with self.may_func == true (L14334) via `static int x = (g1 ? &fn16 : &g1);`
    items.push(h.var(
        "ac_fn_int",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.ternary(g1_r, addr_fn16, addr_g1))),
    ));
    // eval_const_bool_guarded Deref of non-array/non-fn (L6073) & Member/Index of non-array (L6085)
    items.push(h.var(
        "b_deref_i",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.ternary(
            h.un(UnaryOp::Deref, addr_g1),
            one,
            zero,
        ))),
    ));
    items.push(h.var(
        "b_mem_i",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.ternary(
            h.member(cl_pair, "a", false),
            one,
            zero,
        ))),
    ));
    // is_const_expr_mode_inner: Binary float with addr/ptr operand (L7409-7414) + Eq non-ptr (L7455)
    // + Sub with !lhs_cand/!rhs_cand/!rhs_ptr (L7445-7448) + Cast Enum with layout-free non-null (L7695)
    items.push(h.var(
        "flt_addr_l",
        f64_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(BinaryOp::Add, addr_g1, h.flt("1.0")))),
    ));
    items.push(h.var(
        "flt_addr_r",
        f64_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(BinaryOp::Add, h.flt("1.0"), addr_g1))),
    ));
    items.push(h.var(
        "flt_ptr_l",
        f64_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(
            BinaryOp::Add,
            h.cast(ptr_void, zero),
            h.flt("1.0"),
        ))),
    ));
    items.push(h.var(
        "flt_ptr_r",
        f64_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(
            BinaryOp::Add,
            h.flt("1.0"),
            h.cast(ptr_void, zero),
        ))),
    ));
    items.push(h.var(
        "flt_bad_l",
        f64_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(
            BinaryOp::Add,
            h.cast(f64_t, g1_r),
            h.flt("1.0"),
        ))),
    ));
    items.push(h.var(
        "eq_addr_i",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.bin(
            BinaryOp::Eq,
            h.cast(h.i64(), addr_g1),
            one,
        ))),
    ));
    // is_static_address_expr_mode: L7821, L7827, L7836, L7861 inside static init
    items.push(h.var(
        "st_a_nonlval_m",
        ptr_void,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.un(
            UnaryOp::AddressOf,
            h.member(h.un(UnaryOp::AddressOf, g1_r), "a", false),
        ))),
    ));
    items.push(h.var(
        "st_a_bad_arrow",
        ptr_void,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.un(
            UnaryOp::AddressOf,
            h.member(h.cast(h.ptr(s_pair_t), g1_r), "a", true),
        ))),
    ));
    items.push(h.var(
        "st_a_null_idx",
        ptr_void,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(
            h.un(UnaryOp::AddressOf, h.idx(h.cast(ptr_i32, zero), zero)),
        )),
    ));
    // is_const_bool_operand_ok: L7210 evaluated && !is_ptr && is_addr -> `static int x = (((long)&g1) ? 1 : 0);`
    items.push(h.var(
        "bool_addr_cond",
        i32_t,
        flags_storage(StorageClass::Static),
        Some(HirInit::Expr(h.ternary(
            h.cast(h.i64(), addr_g1),
            one,
            zero,
        ))),
    ));
    // Block-scope local array/CompoundLiteral probed via arrow-member!
    let l_auto_a = h.var("la16", arr4, DeclFlags::default(), None);
    let l_stls_a = h.var("lta16", arr4, flags_tls(Some(StorageClass::Static)), None);
    let l_cl = h.clit(ptr_void, HirInit::Expr(addr_g1));
    let f16 = h.func(
        "f_blk16",
        vec![(Some("p16"), i32_t)],
        void_t,
        false,
        DeclFlags::default(),
        Some(h.block(vec![
            l_auto_a,
            l_stls_a,
            h.var(
                "bp1",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(
                    h.un(UnaryOp::AddressOf, h.member(h.name("la16"), "a", true)),
                    one,
                    zero,
                ))),
            ),
            h.var(
                "bp2",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(
                    h.un(UnaryOp::AddressOf, h.member(h.name("lta16"), "a", true)),
                    one,
                    zero,
                ))),
            ),
            h.var(
                "bp3",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(
                    h.un(UnaryOp::AddressOf, h.member(l_cl, "a", true)),
                    one,
                    zero,
                ))),
            ),
            h.var(
                "bp4",
                ptr_void,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("p16")))),
            ),
        ])),
    );
    items.push(f16);
    let _ = h.resolve_items(items);

    // Also hit resolve_init_list_into visit budget (L8311) & depth-256 *pos == before (L8393, L8580, L8624)!
    {
        let h2 = H::new();
        let i32_t = h2.i32();
        let mut items = Vec::new();
        items.push(h2.record(
            RecordKind::Struct,
            Some("D0"),
            vec![h2.field(Some("x"), i32_t, None)],
        ));
        let mut cur_t = h2.tag(TagKind::Struct, Some("D0"));
        for i in 1..260 {
            let nm = format!("D{i}");
            items.push(h2.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h2.field(Some("x"), cur_t, None)],
            ));
            cur_t = h2.tag(TagKind::Struct, Some(&nm));
        }
        // Brace-elided struct at depth 256 -> hits L8624 (*pos == before in struct)
        items.push(h2.var(
            "d_st",
            cur_t,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(h2.int(1)),
            }])),
        ));
        // Designated into deep struct -> hits L8393 (*pos == before in array) and L5954!
        items.push(h2.var(
            "d_arr",
            h2.arr(cur_t, Some(1)),
            flags_storage(StorageClass::Static),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(h2.int(0))],
                value: HirInit::Expr(h2.int(1)),
            }])),
        ));
        // Anonymous nested struct at depth 256 -> hits L8580!
        let mut cur_anon = h2.tag(TagKind::Struct, Some("D0"));
        for i in 1..260 {
            let nm = format!("AD{i}");
            items.push(h2.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h2.field(None, cur_anon, None)],
            ));
            cur_anon = h2.tag(TagKind::Struct, Some(&nm));
        }
        items.push(h2.var(
            "d_anon",
            cur_anon,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h2.sym("x"))],
                value: HirInit::Expr(h2.int(1)),
            }])),
        ));
        let _ = h2.resolve_items(items);
    }
    // Visit budget inside resolve_init_list_into (L8311) & resolve_expr (L8839) & resolve_type (L10710)
    {
        let h3 = H::new();
        let i32_t = h3.i32();
        let leaf = h3.var("l3", i32_t, DeclFlags::default(), None);
        let mut blk = h3.block(vec![leaf]);
        for _ in 0..16 {
            blk = h3.block(vec![blk, blk]);
        }
        // After exhausting budget, resolve_init_list_into, resolve_expr, resolve_type are called!
        let after_fn = h3.func(
            "f_after_b",
            vec![],
            h3.void(),
            false,
            DeclFlags::default(),
            Some(h3.block(vec![
                blk,
                h3.expr_stmt(h3.int(1)),
                h3.var(
                    "v_after_init",
                    h3.arr(i32_t, Some(2)),
                    DeclFlags::default(),
                    Some(HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(h3.int(1)),
                    }])),
                ),
            ])),
        );
        let _ = h3.resolve_items(vec![after_fn]);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 1 reachable edge cases across const-eval and rank-shape paths"
)]
fn region17_batch1_reachable_edges() {
    // 1) is_structural_const_int_guarded (L13023, L13052, L13081, L13088, L13105)
    //    & eval_layout_free_ice (L13206, L13261, L13275, L13428)
    //    & integer_promote_expr (L12549, L12564) & promote_rank_shape (L11434)
    //    & rank_shapes_generic_compat (L12055)
    {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let sz = h.n(HirNode::SizeofType(i32_t));

        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let mut items = vec![g1];

        // 265-deep untaken unary+ in StaticAssert -> hits L13023 & L13105 in is_structural_const_int_guarded
        let mut deep_plus = one;
        for _ in 0..265 {
            deep_plus = h.un(UnaryOp::Plus, deep_plus);
        }
        items.push(h.n(HirNode::StaticAssert {
            cond: h.ternary(one, one, deep_plus),
            message: None,
        }));
        // Untaken ternary with non-structural cond -> hits L13052
        items.push(h.n(HirNode::StaticAssert {
            cond: h.ternary(one, one, h.ternary(h.name("g1"), one, two)),
            message: None,
        }));
        // eval_layout_free_ice: L13206 (i128::MIN), L13261 (&sizeof), L13275 (&(1)), L13428 ("x")
        items.push(h.n(HirNode::StaticAssert {
            cond: h.bin(BinaryOp::Add, sz, h.int(i128::MIN)),
            message: None,
        }));
        for bad in [
            h.un(UnaryOp::AddressOf, sz),
            h.un(UnaryOp::AddressOf, one),
            h.str_lit("x", StringEncoding::Narrow),
        ] {
            items.push(h.n(HirNode::StaticAssert {
                cond: h.bin(BinaryOp::Add, sz, h.cast(i32_t, bad)),
                message: None,
            }));
        }
        // Unsigned 64-bit enum (> i64::MAX!) bitfield of width 40 -> hits L12549
        let e_u64m = h.enum_def(
            Some("EU64Max"),
            vec![(
                "EU64M",
                Some(h.int_typed(
                    i128::from(u64::MAX - 10),
                    false,
                    IntWidth::W64,
                    IntRank::LongLong,
                )),
            )],
        );
        let s_u64m = h.record(
            RecordKind::Struct,
            Some("SU64M"),
            vec![h.field(
                Some("f"),
                h.tag(TagKind::Enum, Some("EU64Max")),
                Some(h.int(40)),
            )],
        );
        let g_u64m = h.var(
            "g_u64m",
            h.tag(TagKind::Struct, Some("SU64M")),
            DeclFlags::default(),
            None,
        );
        // Complete struct with Error-typed bitfield -> hits L12564 & L11434!
        let s_bferr = h.record(
            RecordKind::Struct,
            Some("SBfErr17"),
            vec![h.field(Some("f"), h.named("NoSuchTy17"), Some(h.int(3)))],
        );
        let g_bferr = h.var(
            "g_bferr",
            h.tag(TagKind::Struct, Some("SBfErr17")),
            DeclFlags::default(),
            None,
        );
        // _Generic with two unprototyped function pointer types -> hits L12055!
        let ufn_ty1 = h.fn_ty(vec![], void_t, false);
        h.cx().mark_unprototyped_func_type(ufn_ty1);
        let ufn_ty2 = h.fn_ty(vec![], void_t, false);
        h.cx().mark_unprototyped_func_type(ufn_ty2);
        let gen_ufn = h.n(HirNode::GenericSelection {
            controlling: h.cast(h.ptr(ufn_ty1), zero),
            associations: vec![
                GenericAssociation {
                    ty: Some(h.ptr(ufn_ty2)),
                    expr: one,
                },
                GenericAssociation {
                    ty: None,
                    expr: two,
                },
            ],
            selected: None,
        });
        items.extend([e_u64m, s_u64m, g_u64m, s_bferr, g_bferr]);
        // Function with VLA for L13081 & L13088 + bitfield promotions + gen_ufn
        let vla_n = h.var("n17", i32_t, DeclFlags::default(), Some(HirInit::Expr(one)));
        let vla_t = h.arr_expr(i32_t, h.name("n17"));
        let vla_v = h.var("vla17", vla_t, DeclFlags::default(), None);
        let sa_vla_t = h.n(HirNode::StaticAssert {
            cond: h.ternary(one, one, h.n(HirNode::SizeofType(vla_t))),
            message: None,
        });
        let sa_vla_e = h.n(HirNode::StaticAssert {
            cond: h.ternary(one, one, h.n(HirNode::SizeofExpr(h.name("vla17")))),
            message: None,
        });
        let f17 = h.func(
            "f17",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                vla_n,
                vla_v,
                sa_vla_t,
                sa_vla_e,
                h.expr_stmt(h.un(UnaryOp::Plus, h.member(h.name("g_u64m"), "f", false))),
                h.expr_stmt(h.un(UnaryOp::Plus, h.member(h.name("g_bferr"), "f", false))),
                h.expr_stmt(gen_ufn),
            ])),
        );
        items.push(f17);
        let _ = h.resolve_items(items);
    }

    // 2) LP64 struct with trailing VLA field -> hits L13747, L6620, L13811!
    {
        let h = H::new();
        let i32_t = h.i32();
        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let s_vla = h.record(
            RecordKind::Struct,
            Some("SVlaEnd17"),
            vec![
                h.field(Some("a"), i32_t, None),
                h.field(Some("v"), h.arr_expr(i32_t, h.name("g1")), None),
            ],
        );
        let s_vla_t = h.tag(TagKind::Struct, Some("SVlaEnd17"));
        let g_sv = h.var("g_sv", s_vla_t, DeclFlags::default(), None);
        let sa_sv = h.n(HirNode::StaticAssert {
            cond: h.n(HirNode::SizeofType(s_vla_t)),
            message: None,
        });
        let tc_sv = h.var(
            "tc_sv",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(
                h.un(UnaryOp::AddressOf, h.member(h.name("g_sv"), "v", false)),
                h.int(1),
                h.int(0),
            ))),
        );
        let _ = h.resolve_items_layout(vec![g1, s_vla, g_sv, sa_sv, tc_sv], LP64);
    }

    // 3) AVR16 `short` (width == W16 == int_width, rank == Short) in unprototyped vs prototyped
    //    function compatibility & _Generic -> hits L12046, L12051, L12197, L12202!
    {
        let h = H::new();
        let void_t = h.void();
        let short_t = h.int_ranked(true, IntWidth::W16, IntRank::Short);
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);

        let f1_u = h.func("f_sh1", vec![], void_t, false, DeclFlags::default(), None);
        h.cx().mark_unprototyped_function(f1_u);
        let f1_p = h.func(
            "f_sh1",
            vec![(None, short_t)],
            void_t,
            false,
            DeclFlags::default(),
            None,
        );

        let f2_p = h.func(
            "f_sh2",
            vec![(None, short_t)],
            void_t,
            false,
            DeclFlags::default(),
            None,
        );
        let f2_u = h.func("f_sh2", vec![], void_t, false, DeclFlags::default(), None);
        h.cx().mark_unprototyped_function(f2_u);

        let ufn_t = h.fn_ty(vec![], void_t, false);
        h.cx().mark_unprototyped_func_type(ufn_t);
        let pfn_t = h.fn_ty(vec![short_t], void_t, false);
        let g_p_u = h.n(HirNode::GenericSelection {
            controlling: h.cast(h.ptr(pfn_t), zero),
            associations: vec![
                GenericAssociation {
                    ty: Some(h.ptr(ufn_t)),
                    expr: one,
                },
                GenericAssociation {
                    ty: None,
                    expr: two,
                },
            ],
            selected: None,
        });
        let g_u_p = h.n(HirNode::GenericSelection {
            controlling: h.cast(h.ptr(ufn_t), zero),
            associations: vec![
                GenericAssociation {
                    ty: Some(h.ptr(pfn_t)),
                    expr: one,
                },
                GenericAssociation {
                    ty: None,
                    expr: two,
                },
            ],
            selected: None,
        });
        let f_avr = h.func(
            "f_avr17",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![h.expr_stmt(g_p_u), h.expr_stmt(g_u_p)])),
        );
        let _ = h.resolve_items_layout(vec![f1_u, f1_p, f2_p, f2_u, f_avr], AVR16);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers cyclic HIR guards, failed GenericSelection guards, and deep-block unresolved-node fallbacks"
)]
fn region18_cycles_and_deep_block_guards() {
    // 1) Self-cyclic HIR nodes using HirNodeId::from_raw to hit cycle guards WITHOUT removing them!
    //    - For { init: Some(self_id) } -> resolve_block_items L3770-3773 ("cyclic statement definition")
    {
        let h = H::new();
        let self_id = h.next_node_id();
        let body = h.block(vec![]); // wait: allocate body BEFORE self_id!
        let _ = (self_id, body);
    }
    {
        let h = H::new();
        let body = h.block(vec![]);
        let for_id = h.next_node_id();
        let cyc_for = h.n(HirNode::For {
            init: Some(for_id),
            cond: None,
            step: None,
            body,
        });
        assert_eq!(cyc_for, for_id);
        let f = h.func(
            "f_cyc_for",
            vec![],
            h.void(),
            false,
            DeclFlags::default(),
            Some(h.block(vec![cyc_for])),
        );
        let res = h.resolve_items(vec![f]);
        assert!(has_err(&res, "cyclic statement definition"));
    }
    //    - Self-cyclic Member -> is_lvalue L9125/9164 & is_register_lvalue_object L11141/11188
    //    - Self-cyclic Cast(ptr_void, self) -> is_const_int_via_ptr_cast_guarded L5101/5179
    //    - Failed GenericSelection -> is_lvalue L9157, is_void_deref L9499, is_integer_null_const L9925
    {
        let h = H::new();
        let i32_t = h.i32();
        let f64_t = h.f64();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let ptr_i32 = h.ptr(i32_t);
        let one = h.int(1);
        let zero = h.int(0);
        let field_a = h.sym("a");

        // Self-cyclic Member
        let mem_id = h.next_node_id();
        let cyc_mem = h.n(HirNode::Member {
            base: mem_id,
            field: field_a,
            arrow: false,
        });
        assert_eq!(cyc_mem, mem_id);

        // Self-cyclic Cast to ptr_void
        let cast_id = h.next_node_id();
        let cyc_cast = h.n(HirNode::Cast {
            ty: ptr_void,
            operand: cast_id,
        });
        assert_eq!(cyc_cast, cast_id);

        // Failed GenericSelection (no matching association)
        let bad_gen1 = h.n(HirNode::GenericSelection {
            controlling: one,
            associations: vec![GenericAssociation {
                ty: Some(f64_t),
                expr: zero,
            }],
            selected: None,
        });
        let bad_gen2 = h.n(HirNode::GenericSelection {
            controlling: one,
            associations: vec![GenericAssociation {
                ty: Some(f64_t),
                expr: h.un(UnaryOp::Deref, h.cast(ptr_void, zero)),
            }],
            selected: None,
        });
        let bad_gen3 = h.n(HirNode::GenericSelection {
            controlling: one,
            associations: vec![GenericAssociation {
                ty: Some(f64_t),
                expr: zero,
            }],
            selected: None,
        });

        let reg_arr = h.var(
            "ra18",
            h.arr(i32_t, Some(2)),
            flags_storage(StorageClass::Register),
            None,
        );
        let f = h.func(
            "f_cyc18",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                reg_arr,
                // is_lvalue on cyclic Member + failed GenericSelection
                h.expr_stmt(h.assign(None, cyc_mem, one)),
                h.expr_stmt(h.assign(None, bad_gen1, one)),
                // is_register_lvalue_object on cyclic Member (via AddressOf!)
                h.expr_stmt(h.un(UnaryOp::AddressOf, cyc_mem)),
                // is_void_deref on failed GenericSelection (via AddressOf!)
                h.expr_stmt(h.un(UnaryOp::AddressOf, bad_gen2)),
                // is_integer_null_const_guarded on failed GenericSelection (via Ternary with ptr!)
                h.expr_stmt(h.ternary(one, h.cast(ptr_i32, zero), bad_gen3)),
            ])),
        );
        // is_const_int_via_ptr_cast_guarded on self-cyclic Cast(ptr_void, self)
        let st_cyc_cast = h.var(
            "st_cc18",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(cyc_cast)),
        );
        let _ = h.resolve_items(vec![f, st_cyc_cast]);
    }

    // 2) 255 nested Blocks -> recursion_depth == 255 when entering StaticAssert / static Var!
    //    Causes resolve_expr on child expressions to bail out at MAX_SEMA_DEPTH (leaving node_type / target_type None)
    //    while const-eval runs with a fresh ConstEvalCtx at depth 0!
    //    Hits: L5174, L7559, L7614, L7876, L13280, L13376, L13498, L13527, L13856!
    for depth in 250_usize..=255_usize {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let sz = h.n(HirNode::SizeofType(i32_t));

        let inner_stmts = vec![
            // eval_const_unary_neg with node_type == None (L13498) & cast_to_node_type None (L13856)
            h.var(
                "d_neg",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.un(UnaryOp::Neg, one))),
            ),
            // eval_const_int_binop_values with const_binary_operand_type == None (L13527)
            h.var(
                "d_add",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.bin(BinaryOp::Add, one, two))),
            ),
            // is_const_expr_mode_inner Cast with target_type == None (L7614)
            h.var(
                "d_cast",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.cast(i32_t, one))),
            ),
            // is_const_expr_mode_inner Shl with const_binary_operand_type == None (L7559)
            h.var(
                "d_shl",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.bin(BinaryOp::Shl, sz, h.int(40)))),
            ),
            // is_const_int_via_ptr_cast_guarded Cast with target_type == None (L5174)
            h.var(
                "d_ipc",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.cast(ptr_void, h.cast(i32_t, zero)))),
            ),
            // eval_layout_free_ice Cast with target_type == None (L13280) & Shl (L13376)
            h.n(HirNode::StaticAssert {
                cond: h.bin(BinaryOp::Add, sz, h.cast(i32_t, one)),
                message: None,
            }),
            h.n(HirNode::StaticAssert {
                cond: h.bin(BinaryOp::Shl, sz, h.int(40)),
                message: None,
            }),
            // is_structural_const_int_guarded steps cutoff via 16-level balanced binary tree (L13023, L13105)
        ];
        let mut blk = h.block(inner_stmts);
        for _ in 0..depth {
            blk = h.block(vec![blk]);
        }
        let f = h.func(
            "f_deep_blk",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(blk),
        );
        let _ = h.resolve_items(vec![f]);
    }

    // 3) is_structural_const_int_guarded steps cutoff (L13023 & L13105) via 16-level balanced binary tree
    //    in untaken ternary branch of StaticAssert!
    {
        let h = H::new();
        let big = build_add_tree(&h, 16);
        let sa = h.n(HirNode::StaticAssert {
            cond: h.ternary(h.int(1), h.int(1), big),
            message: None,
        });
        let _ = h.resolve_items(vec![sa]);
    }

    // 4) is_const_expr_mode_inner: `CompoundLiteral` with node_type == None inside file-scope `static` (L7876)
    //    via 255-deep decl_hoisted chain at file scope so self.func.is_none() AND recursion_depth == 255!
    for depth in [253_usize, 254_usize, 255_usize] {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let cl = h.clit(i32_t, HirInit::Expr(h.int(1)));
        let v_cl = h.var(
            "fs_deep_cl",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, cl))),
        );
        let mut cur = v_cl;
        for i in 0..depth {
            let next = h.var(&format!("dh_{i}"), i32_t, DeclFlags::default(), None);
            h.cx().set_decl_hoisted(next, vec![cur]);
            cur = next;
        }
        let _ = h.resolve_items(vec![cur]);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers every remaining genuinely reachable branch identified in Phase 2 audit"
)]
fn region19_final_reachable_targets() {
    // 1) Visit budget exhaustion right inside:
    //    - resolve_block_items (L3756) via For-init DAG
    //    - resolve_expr (L8827) via For { init: Some(dag), cond: Some(1) }
    //    - resolve_type (L10741) via Var with decl_hoisted = [dag_fn]
    //    - resolve_init_list_into (L8299) via 100_005 nested empty lists
    {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let leaf = h.var("b_lv", i32_t, DeclFlags::default(), None);
        let mut dag = h.block(vec![leaf]);
        for _ in 0..16 {
            dag = h.block(vec![dag, dag]);
        }
        // For { init: Some(dag), cond: Some(1) } -> dag exhausts budget, then cond calls resolve_expr (L8827)!
        let for_expr = h.n(HirNode::For {
            init: Some(dag),
            cond: Some(h.int(1)),
            step: None,
            body: h.block(vec![]),
        });
        // A second For in a For::init DAG -> hits resolve_block_items L3756!
        let mut fdag = h.block(vec![h.var("fv", i32_t, DeclFlags::default(), None)]);
        for _ in 0..16 {
            let f_inner = h.n(HirNode::For {
                init: Some(fdag),
                cond: None,
                step: None,
                body: h.block(vec![]),
            });
            fdag = h.block(vec![f_inner, f_inner]);
        }
        let f_fn = h.func(
            "f_vb19",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![for_expr])),
        );
        let f_fn2 = h.func(
            "f_vb19b",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(fdag),
        );
        // Var with decl_hoisted = [f_fn] -> f_fn exhausts budget, then resolve_var calls resolve_type (L10741)!
        let v_ty_budget = h.var("v_tb", i32_t, DeclFlags::default(), None);
        h.cx().set_decl_hoisted(v_ty_budget, vec![f_fn]);
        let _ = h.resolve_items(vec![v_ty_budget]);
        let _ = h.resolve_items(vec![f_fn2]);
    }
    {
        // resolve_init_list_into visit budget (L8299): 50_005 empty-list elements in an array!
        let h = H::new();
        let i32_t = h.i32();
        let arr_t = h.arr(h.arr(i32_t, Some(1)), Some(100_005));
        let entries: Vec<InitEntry> = core::iter::repeat_with(|| InitEntry {
            designators: vec![],
            value: HirInit::List(vec![]),
        })
        .take(100_005)
        .collect();
        let v = h.var(
            "v_big_init",
            arr_t,
            DeclFlags::default(),
            Some(HirInit::List(entries)),
        );
        let res = h.resolve_items(vec![v]);
        assert!(has_err(&res, "visit budget exceeded"));
    }

    // 2) Depth-256 designated init-lists hitting *pos == before at L8381 (array), L8568 (anon), L8612 (record)
    {
        let h = H::new();
        let i32_t = h.i32();
        let mut items = Vec::new();
        items.push(h.record(
            RecordKind::Struct,
            Some("Z0"),
            vec![h.field(Some("x"), i32_t, None)],
        ));
        let mut cur_t = h.tag(TagKind::Struct, Some("Z0"));
        for i in 1..260 {
            let nm = format!("Z{i}");
            items.push(h.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h.field(Some("x"), cur_t, None)],
            ));
            cur_t = h.tag(TagKind::Struct, Some(&nm));
        }
        // 255 `.x` designators into Z259 -> depth 255 designated entry recurses to depth 256 -> hits L8612!
        let des_x: Vec<Designator> =
            core::iter::repeat_n(Designator::Field(h.sym("x")), 255).collect();
        items.push(h.var(
            "dz_rec",
            cur_t,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: des_x,
                value: HirInit::Expr(h.int(1)),
            }])),
        ));
        // 255 `[0]` designators on an array of Z259 (outer struct alternating with 1-elem array so resolve_type stays shallow!)
        let mut cur_a = h.tag(TagKind::Struct, Some("Z0"));
        for i in 1..260 {
            let nm = format!("ZA{i}");
            items.push(h.record(
                RecordKind::Struct,
                Some(&nm),
                vec![h.field(Some("a"), h.arr(cur_a, Some(1)), None)],
            ));
            cur_a = h.tag(TagKind::Struct, Some(&nm));
        }
        // Alternating `.a` and `[0]` 255 times so the 255th designator is `[0]` at depth 255 -> hits L8381!
        let mut des_alt = Vec::new();
        for _ in 0..128 {
            des_alt.push(Designator::Field(h.sym("a")));
            des_alt.push(Designator::Index(h.int(0)));
        }
        items.push(h.var(
            "dz_arr",
            cur_a,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: des_alt,
                value: HirInit::Expr(h.int(1)),
            }])),
        ));
        let _ = h.resolve_items(items);
    }

    // 3) All remaining precision targets in one module!
    {
        let h = H::new();
        let i32_t = h.i32();
        let f64_t = h.f64();
        let bool_t = h.bool_t();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let ptr_i32 = h.ptr(i32_t);
        let arr4 = h.arr(i32_t, Some(4));
        let arr0 = h.arr(i32_t, Some(0));
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let sz = h.n(HirNode::SizeofType(i32_t));
        let mut items = Vec::new();

        // Structs for L3433, L7904, L8240 (unnamed scalar field), L4214 & L9219 (two fields of same sub-struct),
        // L5226 (constexpr struct with bool), L5564 (designated int[2][0]), L5900 (constexpr struct .a[0] = 1)
        let s_bad_un = h.record(
            RecordKind::Struct,
            Some("BadUn19"),
            vec![h.field(None, i32_t, None), h.field(Some("x"), i32_t, None)],
        );
        let s_bad_un_t = h.tag(TagKind::Struct, Some("BadUn19"));
        let s_wrap_bad_un = h.record(
            RecordKind::Struct,
            Some("WrapBadUn19"),
            vec![
                h.field(None, s_bad_un_t, None),
                h.field(Some("y"), i32_t, None),
            ],
        );
        let s_wrap_bad_un_t = h.tag(TagKind::Struct, Some("WrapBadUn19"));
        let s_sub = h.record(
            RecordKind::Struct,
            Some("Sub19"),
            vec![h.field(Some("k"), i32_t, None)],
        );
        let s_sub_t = h.tag(TagKind::Struct, Some("Sub19"));
        let s_two_sub = h.record(
            RecordKind::Struct,
            Some("TwoSub19"),
            vec![
                h.field(Some("a"), s_sub_t, None),
                h.field(Some("b"), s_sub_t, None),
            ],
        );
        let s_two_sub_t = h.tag(TagKind::Struct, Some("TwoSub19"));
        let s_bool = h.record(
            RecordKind::Struct,
            Some("SBool19"),
            vec![h.field(Some("b"), bool_t, None)],
        );
        let s_bool_t = h.tag(TagKind::Struct, Some("SBool19"));
        let s_z20 = h.record(
            RecordKind::Struct,
            Some("SZ20_19"),
            vec![h.field(Some("z"), h.arr(arr0, Some(2)), None)],
        );
        let s_z20_t = h.tag(TagKind::Struct, Some("SZ20_19"));
        let inc19_t = h.tag(TagKind::Struct, Some("Inc19"));
        let e19 = h.enum_def(Some("E19"), vec![("E19A", None)]);
        let e19_t = h.tag(TagKind::Enum, Some("E19"));
        items.extend([
            s_bad_un,
            s_wrap_bad_un,
            s_sub,
            s_two_sub,
            s_bool,
            s_z20,
            e19,
        ]);

        let g1 = h.var("g1", i32_t, DeclFlags::default(), None);
        let g2 = h.var("g2", i32_t, DeclFlags::default(), None);
        let garr = h.var("garr", arr4, DeclFlags::default(), None);
        let g_ts = h.var("g_ts", s_two_sub_t, DeclFlags::default(), None);
        let g_wbu = h.var("g_wbu", s_wrap_bad_un_t, DeclFlags::default(), None);
        items.extend([g1, g2, garr, g_ts, g_wbu]);

        let g1_r = h.name("g1");
        let g2_r = h.name("g2");
        let garr_r = h.name("garr");
        let addr_g1 = h.un(UnaryOp::AddressOf, g1_r);
        let addr_g2 = h.un(UnaryOp::AddressOf, g2_r);
        let p_one = h.cast(ptr_void, one);

        let add_st = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_storage(StorageClass::Static), Some(init)));
        };
        let add_ce = |items: &mut Vec<HirNodeId>, name: &str, ty: HirTypeId, init: HirInit| {
            items.push(h.var(name, ty, flags_constexpr(), Some(init)));
        };

        // L4214: constexpr TwoSub19 -> visited_records.insert(Sub19) false on second field!
        add_ce(
            &mut items,
            "ce_two_sub",
            s_two_sub_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(one),
                    }]),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(two),
                    }]),
                },
            ]),
        );
        // L4351 & L4354: constexpr void *p = (sizeof(int) ? (void*)&g1 : (void*)&g2) without layout!
        add_ce(
            &mut items,
            "ce_ptr_sz",
            ptr_void,
            HirInit::Expr(h.ternary(sz, h.cast(ptr_void, addr_g1), h.cast(ptr_void, addr_g2))),
        );
        // L4805: eval_const_float_mode CompoundLiteral NonScalar via Ternary cond!
        let cl_f_ns = h.clit(
            f64_t,
            HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.flt("1.0")),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(h.flt("2.0")),
                },
            ]),
        );
        add_st(
            &mut items,
            "f_cl_ns_c",
            i32_t,
            HirInit::Expr(h.ternary(cl_f_ns, one, zero)),
        );
        // L4878: eval_const_float_cmp with lhs int, rhs double (`1 == 1.0`)!
        add_st(
            &mut items,
            "f_cmp_ir",
            i32_t,
            HirInit::Expr(h.ternary(h.bin(BinaryOp::Eq, one, h.flt("1.0")), one, zero)),
        );
        // L5032: addr_carry_guarded Name with unresolved identifier!
        add_st(
            &mut items,
            "ac_unres",
            i32_t,
            HirInit::Expr(h.name("no_such_19")),
        );
        // L5108: is_const_int_via_ptr_cast_guarded CompoundLiteral of non-ptr type inside `(void*)(int){0}`!
        add_st(
            &mut items,
            "ipc_cl_i",
            i32_t,
            HirInit::Expr(h.cast(ptr_void, h.clit(i32_t, HirInit::Expr(zero)))),
        );
        // L5144: is_const_int_via_ptr_cast_guarded Ternary with taken `(void*)1` (`addr_carry == NONE`, `static_base != Null`)!
        add_st(
            &mut items,
            "ipc_t_p1",
            i32_t,
            HirInit::Expr(h.ternary(one, p_one, h.cast(ptr_void, zero))),
        );
        // L5226: constexpr struct with non-const bool field!
        add_ce(
            &mut items,
            "ce_sbool_bad",
            s_bool_t,
            HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(g1_r),
            }]),
        );
        // L5281: `static int x = (void*)1;` without layout!
        add_st(&mut items, "st_i_p1", i32_t, HirInit::Expr(p_one));
        // L5285: Int target with `evaluated == false` via untaken CompoundLiteral!
        add_st(
            &mut items,
            "st_i_unev",
            ptr_i32,
            HirInit::Expr(h.ternary(
                one,
                addr_g1,
                h.clit(
                    h.arr(i32_t, Some(1)),
                    HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(h.flt("1.5")),
                    }]),
                ),
            )),
        );
        // L5295: Float target initialized with `(void*)0` (`addr_carry == NONE`, `is_const_ptr_like_expr == true`)!
        add_st(
            &mut items,
            "st_f_p0",
            f64_t,
            HirInit::Expr(h.cast(ptr_void, zero)),
        );
        // L5417: is_const_ptr_init_expr with `cond = sizeof(int)`, `then = (void*)1` (fails!)
        add_st(
            &mut items,
            "st_p_sz_bad",
            ptr_void,
            HirInit::Expr(h.ternary(sz, p_one, addr_g1)),
        );
        // L5457: `static int a[] = { [0] = 1, [u64::MAX] = 2 };` (unsized array with val < u64::MAX!)
        add_st(
            &mut items,
            "st_u_des",
            h.arr(i32_t, None),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![Designator::Index(zero)],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Index(h.int_typed(
                        i128::from(u64::MAX),
                        false,
                        IntWidth::W64,
                        IntRank::LongLong,
                    ))],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        // L5564: designated `int[2][0]` field with scalar init -> had_empty_lead == true!
        add_st(
            &mut items,
            "st_sz20",
            s_z20_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("z"))],
                value: HirInit::Expr(one),
            }]),
        );
        // L5674: incomplete record inside array with `[0].x = 1, [1] = 2`!
        add_st(
            &mut items,
            "st_inc_des2",
            h.arr(inc19_t, Some(2)),
            HirInit::List(vec![
                InitEntry {
                    designators: vec![Designator::Index(zero), Designator::Field(h.sym("x"))],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![Designator::Index(one)],
                    value: HirInit::Expr(two),
                },
            ]),
        );
        // L5900: constexpr struct with scalar field sub-designator `.k[0] = 1`!
        add_ce(
            &mut items,
            "ce_sc_subdes",
            s_sub_t,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("k")), Designator::Index(zero)],
                value: HirInit::Expr(one),
            }]),
        );
        // L6441, L6474, L6802: `(void*)(1 ? &g1 : 1)` and `(1 ? &g1 : 1) + 0`!
        let err_tern = h.ternary(one, addr_g1, one);
        add_st(
            &mut items,
            "demote_err",
            i32_t,
            HirInit::Expr(h.ternary(
                h.un(
                    UnaryOp::AddressOf,
                    h.member(h.cast(ptr_void, err_tern), "k", true),
                ),
                one,
                zero,
            )),
        );
        add_st(
            &mut items,
            "idx_err_p",
            i32_t,
            HirInit::Expr(h.ternary(
                h.un(
                    UnaryOp::AddressOf,
                    h.member(h.bin(BinaryOp::Add, err_tern, zero), "k", true),
                ),
                one,
                zero,
            )),
        );
        // L6745 & L7013: `&((1 + 2)->k)` (Add where NEITHER side is ptr-like!)
        add_st(
            &mut items,
            "sa_add_ii",
            i32_t,
            HirInit::Expr(h.ternary(
                h.un(
                    UnaryOp::AddressOf,
                    h.member(h.bin(BinaryOp::Add, one, two), "k", true),
                ),
                one,
                zero,
            )),
        );
        // L6829 & L8106/L8129: 16-level balanced binary tree causing steps cutoff inside
        // eval_const_static_addr_guarded & is_nullptr_expr_guarded!
        let big_idx = build_add_tree(&h, 16);
        add_st(
            &mut items,
            "sa_cutoff",
            i32_t,
            HirInit::Expr(h.ternary(h.un(UnaryOp::AddressOf, h.idx(garr_r, big_idx)), one, zero)),
        );
        let big_np = build_null_tree(&h, 16);
        add_st(
            &mut items,
            "np_cutoff",
            i32_t,
            HirInit::Expr(h.cast(i32_t, big_np)),
        );

        // L7313, L7344, L7351, L7402-7403, L7538, L7566, L7588, L7691, L7718, L7756, L9088, L9111:
        add_st(
            &mut items,
            "ce_noa_idx",
            i32_t,
            HirInit::Expr(h.un(UnaryOp::Plus, h.idx(garr_r, zero))),
        );
        add_st(
            &mut items,
            "ce_noa_drf",
            i32_t,
            HirInit::Expr(h.un(
                UnaryOp::Plus,
                h.un(UnaryOp::Deref, h.un(UnaryOp::AddressOf, garr_r)),
            )),
        );
        add_st(
            &mut items,
            "ce_unev_and",
            i32_t,
            HirInit::Expr(h.ternary(one, zero, h.bin(BinaryOp::LogicalAnd, one, two))),
        );
        add_st(
            &mut items,
            "ce_flt_al",
            f64_t,
            HirInit::Expr(h.bin(BinaryOp::Add, h.cast(h.i64(), addr_g1), h.flt("1.0"))),
        );
        add_st(
            &mut items,
            "ce_flt_ar",
            f64_t,
            HirInit::Expr(h.bin(BinaryOp::Add, h.flt("1.0"), h.cast(h.i64(), addr_g1))),
        );
        add_st(
            &mut items,
            "ce_div_nz",
            i32_t,
            HirInit::Expr(h.bin(BinaryOp::Div, sz, one)),
        );
        add_st(
            &mut items,
            "ce_unev_badl",
            i32_t,
            HirInit::Expr(h.ternary(one, zero, h.bin(BinaryOp::Add, g1_r, one))),
        );
        add_st(
            &mut items,
            "ce_tern_badt",
            i32_t,
            HirInit::Expr(h.ternary(one, g1_r, zero)),
        );
        add_st(
            &mut items,
            "ce_cast_e_nv",
            e19_t,
            HirInit::Expr(h.cast(e19_t, g1_r)),
        );
        add_st(
            &mut items,
            "ce_plus_cli",
            i32_t,
            HirInit::Expr(h.un(UnaryOp::Plus, h.clit(i32_t, HirInit::Expr(one)))),
        );
        add_st(
            &mut items,
            "ce_unev_drfa",
            ptr_i32,
            HirInit::Expr(h.ternary(
                one,
                addr_g1,
                h.un(UnaryOp::Deref, h.un(UnaryOp::AddressOf, garr_r)),
            )),
        );
        // L9088: CompoundLiteral `(int[]) {}` (infer_array_length returns None!)
        items.push(h.var(
            "cl_emp_arr",
            ptr_i32,
            DeclFlags::default(),
            Some(HirInit::Expr(
                h.clit(h.arr(i32_t, None), HirInit::List(vec![])),
            )),
        ));
        // L9111: File-scope VLA compound literal `(int[g1]){ 1 }`!
        items.push(h.var(
            "cl_fs_vla",
            ptr_i32,
            DeclFlags::default(),
            Some(HirInit::Expr(h.clit(
                h.arr_expr(i32_t, g1_r),
                HirInit::List(vec![InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                }]),
            ))),
        ));
        // L11977: typedef double d1; typedef _Decimal64 d1; vs typedef double (unranked) d2; typedef double (ranked Double) d2;
        let td_f_unr = h.ty(HirType::Float { bits: 64 });
        let td_f_rnk = h.float_ranked(64, FloatRank::Double);
        let td_f_dec = h.float_ranked(64, FloatRank::Decimal64);
        items.push(h.typedef("td_d_ok", td_f_unr));
        items.push(h.typedef("td_d_ok", td_f_rnk));
        items.push(h.typedef("td_d_bad", td_f_rnk));
        items.push(h.typedef("td_d_bad", td_f_dec));

        // Block-scope hits:
        // - L1188 & L1503: local var redeclared as function / extern var in SAME block scope!
        // - L5107: block-scope CompoundLiteral in is_const_int_via_ptr_cast_guarded!
        // - L7277: sizeof(int[n]) in static init!
        // - L7904, L8240: member lookup & init of BadUn19 / WrapBadUn19!
        // - L9219: assign TwoSub19 (hits visited.insert(Sub19) == false in record_has_const_member!)
        // - L9993: `int *p = (const void*)0;` (qualified void* in is_null_pointer_constant!)
        // - L10098: `1 ? 0 : (void*)0` (a_null && b_ptr && b_null && !a_ptr in ternary_type!)
        let loc_n = h.var("n19", i32_t, DeclFlags::default(), Some(HirInit::Expr(one)));
        let loc_ts = h.var("l_ts", s_two_sub_t, DeclFlags::default(), None);
        let loc_wbu_i = h.var(
            "l_wbu",
            s_bad_un_t,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        );
        let loc_p = h.var(
            "l_p",
            ptr_i32,
            DeclFlags::default(),
            Some(HirInit::Expr(h.cast(h.ptr(h.const_ty(void_t)), zero))),
        );
        let f19 = h.func(
            "f19",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                // L1188 & L1503
                h.var("dup_fn19", i32_t, DeclFlags::default(), None),
                h.func(
                    "dup_fn19",
                    vec![],
                    void_t,
                    false,
                    DeclFlags::default(),
                    None,
                ),
                h.var("dup_v19", i32_t, DeclFlags::default(), None),
                h.var("dup_v19", i32_t, flags_storage(StorageClass::Extern), None),
                // L5107
                h.var(
                    "l_ipc_cl",
                    i32_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(h.clit(ptr_void, HirInit::Expr(zero)))),
                ),
                // L7277
                loc_n,
                h.var(
                    "l_vla_sz",
                    i32_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(
                        h.n(HirNode::SizeofType(h.arr_expr(i32_t, h.name("n19")))),
                    )),
                ),
                // L7904, L8240
                loc_wbu_i,
                h.expr_stmt(h.member(h.name("g_wbu"), "x", false)),
                // L9219
                loc_ts,
                h.expr_stmt(h.assign(None, h.name("l_ts"), h.name("g_ts"))),
                // L9993
                loc_p,
                // L10098
                h.expr_stmt(h.ternary(one, zero, h.cast(ptr_void, zero))),
            ])),
        );
        items.push(f19);

        let _ = h.resolve_items(items);
    }

    // 4) Depth-251 blocks for L5151/L5167 (inner Cast target_type == None) AND L12893/L12985 (array len eval_layout_free_ice)
    for depth in 249_usize..=254_usize {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let zero = h.int(0);
        let one = h.int(1);
        let sz = h.n(HirNode::SizeofType(i32_t));
        let inner = vec![
            // L5151/L5167: outer Cast(ptr_void) resolves, inner Cast(i32_t) hits depth 256 -> target_type == None!
            h.var(
                "d_ipc2",
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.cast(ptr_void, h.cast(i32_t, zero)))),
            ),
            // L12893 & L12985: array length calls eval_layout_free_ice even when sub-expr hits depth 256!
            h.var(
                "d_arr_c",
                h.arr_expr(i32_t, h.bin(BinaryOp::Add, sz, h.cast(i32_t, one))),
                DeclFlags::default(),
                None,
            ),
            h.var(
                "d_arr_s",
                h.arr_expr(i32_t, h.bin(BinaryOp::Shl, sz, h.int(40))),
                DeclFlags::default(),
                None,
            ),
        ];
        let mut blk = h.block(inner);
        for _ in 0..depth {
            blk = h.block(vec![blk]);
        }
        let f = h.func(
            "f_d19",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(blk),
        );
        let _ = h.resolve_items(vec![f]);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers final targeted lines and branches to reach 100.00% coverage in sema_analyzer.rs"
)]
fn region20_to_100_percent() {
    // 1) Main batch without layout (covers L4137, L4288, L5150, L5308, L5546, L5747,
    //    L6274, L6307, L6595, L6622-6624, L7073-7074, L7115, L7132, L7175-7176,
    //    L7186/7188/7190/7206/7211/7214, L7355, L7451, L7557-7558, L7568, L7574,
    //    L7608, L7663, L7983, L8875-8876, L9098, L10051-10052, L11462/11468).
    {
        let h = H::new();
        let i32_t = h.i32();
        let i64_t = h.i64();
        let f64_t = h.f64();
        let void_t = h.void();
        let ptr_i32 = h.ptr(i32_t);
        let ptr_void = h.ptr(void_t);
        let arr2_i32 = h.arr(i32_t, Some(2));
        let zero = h.int(0);
        let one = h.int(1);
        let two = h.int(2);
        let neg_one = h.int(-1);
        let flt_one = h.flt("1.0");
        let null_i32 = h.cast(ptr_i32, zero);
        let null_void = h.cast(ptr_void, zero);

        let mut items = Vec::new();

        // L4137: visited_records.insert(*rec_id) == false via different ResolvedTypeIds (`Sub20` vs `const Sub20`)
        let s_sub = h.record(
            RecordKind::Struct,
            Some("Sub20"),
            vec![h.field(Some("k"), i32_t, None)],
        );
        let s_sub_t = h.tag(TagKind::Struct, Some("Sub20"));
        let s_two_q = h.record(
            RecordKind::Struct,
            Some("TwoSubQ20"),
            vec![
                h.field(Some("a"), s_sub_t, None),
                h.field(Some("b"), h.const_ty(s_sub_t), None),
            ],
        );
        let s_two_q_t = h.tag(TagKind::Struct, Some("TwoSubQ20"));
        items.push(s_sub);
        items.push(s_two_q);
        items.push(h.var(
            "ce_two_q",
            s_two_q_t,
            flags_constexpr(),
            Some(HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(one),
                    }]),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(two),
                    }]),
                },
            ])),
        ));

        // L4288: constexpr pointer with designated scalar list -> ScalarInit::NonScalar
        items.push(h.var(
            "ce_ptr_ns",
            ptr_i32,
            flags_constexpr(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(zero),
            }])),
        ));

        // L5150: named bit-field with invalid width -> bit_width == Some(0) in constexpr struct init
        let s_bad_bf = h.record(
            RecordKind::Struct,
            Some("BadBf20"),
            vec![h.field(Some("a"), i32_t, Some(neg_one))],
        );
        let s_bad_bf_t = h.tag(TagKind::Struct, Some("BadBf20"));
        items.push(s_bad_bf);
        items.push(h.var(
            "ce_bad_bf",
            s_bad_bf_t,
            flags_constexpr(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![],
                value: HirInit::Expr(one),
            }])),
        ));

        // Master key: `1 ? &g20 : 1.0` -> node_type == Error, addr_carry == Object, eval_const_bool == Some(true)
        items.push(h.var(
            "g20",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(one)),
        ));
        items.push(h.var(
            "g20_b",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(two)),
        ));
        items.push(h.var(
            "gp20",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("g20")))),
        ));
        let err_tern_1 = h.ternary(one, h.un(UnaryOp::AddressOf, h.name("g20")), flt_one);
        let err_tern_2 = h.ternary(one, h.un(UnaryOp::AddressOf, h.name("g20")), flt_one);
        let err_tern_3 = h.ternary(one, h.un(UnaryOp::AddressOf, h.name("g20")), flt_one);
        let err_tern_4 = h.ternary(one, h.un(UnaryOp::AddressOf, h.name("g20")), flt_one);
        let err_tern_5 = h.ternary(one, h.un(UnaryOp::AddressOf, h.name("g20")), flt_one);

        // L6595 (`_ => addr`) + L6274 (`demote_static_addr_on_ptr_conv` `_ => None`)
        items.push(h.var(
            "ce_err_t",
            ptr_void,
            flags_constexpr(),
            Some(HirInit::Expr(err_tern_1)),
        ));
        // L6307 (`apply_static_ptr_index_offset` `_ => return None`)
        items.push(h.var(
            "ce_err_idx",
            ptr_void,
            flags_constexpr(),
            Some(HirInit::Expr(
                h.un(UnaryOp::AddressOf, h.idx(err_tern_2, one)),
            )),
        ));
        // L5308 (`is_const_ptr_init_expr` `is_const_bool_operand_ok == false`)
        items.push(h.var(
            "st_ptr_t",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(
                err_tern_3,
                h.un(UnaryOp::AddressOf, h.name("g20")),
                h.un(UnaryOp::AddressOf, h.name("g20")),
            ))),
        ));
        // L7132 (`LogicalAnd` `is_const_bool_operand_ok(*lhs) == false`)
        items.push(h.var(
            "st_and_t",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(BinaryOp::LogicalAnd, err_tern_4, one))),
        ));
        // L7355 (`Ternary` `is_const_bool_operand_ok(*cond) == false`)
        items.push(h.var(
            "st_tern_t",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(err_tern_5, one, two))),
        ));

        // L5546 (`2:5`): incomplete record in array with `{ [0].x = 1, 2 }`
        let inc20_t = h.tag(TagKind::Struct, Some("Inc20"));
        items.push(h.var(
            "st_inc_arr",
            h.arr(inc20_t, Some(2)),
            flags_storage(StorageClass::Static),
            Some(HirInit::List(vec![
                InitEntry {
                    designators: vec![Designator::Index(zero), Designator::Field(h.sym("x"))],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ])),
        ));

        // L5747 (`0:1`): static unknown/error type with designator
        items.push(h.var(
            "st_err_desig",
            h.named("NoSuchTy20"),
            flags_storage(StorageClass::Static),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(one),
            }])),
        ));

        // L6619-6621: cyclic Ternary in eval_const_static_addr_guarded -> visited.leave == false
        // `(&(*cyc_t)) ? 1 : 2` calls `eval_const_bool_guarded(&(*cyc_t))` directly ->
        // `eval_const_static_lvalue_addr_guarded(*cyc_t)` -> `eval_const_static_addr_guarded(cyc_t)`!
        let cyc_t_id = h.next_node_id();
        let cyc_t = h.ternary(one, cyc_t_id, null_void);
        assert_eq!(cyc_t, cyc_t_id);
        let addr_deref_cyc = h.un(UnaryOp::AddressOf, h.un(UnaryOp::Deref, cyc_t));
        items.push(h.var(
            "st_cyc_leave",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.ternary(addr_deref_cyc, one, two))),
        ));

        // L7073: constexpr + _Thread_local GlobalVar
        let flags_ce_tls = DeclFlags {
            constexpr: true,
            thread_local: true,
            ..DeclFlags::default()
        };
        items.push(h.var("cg_tls20", i32_t, flags_ce_tls, Some(HirInit::Expr(one))));
        items.push(h.var(
            "u_cg_tls20",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.name("cg_tls20"))),
        ));

        // L7074: constexpr array GlobalVar decayed to pointer
        items.push(h.var(
            "cg_arr20",
            arr2_i32,
            flags_constexpr(),
            Some(HirInit::List(vec![
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(one),
                },
                InitEntry {
                    designators: vec![],
                    value: HirInit::Expr(two),
                },
            ])),
        ));
        items.push(h.var(
            "u_cg_arr20",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.name("cg_arr20"))),
        ));

        // L7115: UnaryOp::Deref with allow_addr == false (untaken branch of constexpr int(float ternary))
        items.push(h.var(
            "ce_i_deref",
            i32_t,
            flags_constexpr(),
            Some(HirInit::Expr(h.cast(
                i32_t,
                h.ternary(one, flt_one, h.un(UnaryOp::Deref, h.name("gp20"))),
            ))),
        ));

        // L7175-7176: float binary with !lhs_addr / !rhs_addr false
        let addr_i64_l = h.cast(i64_t, h.un(UnaryOp::AddressOf, h.name("g20")));
        let addr_i64_r = h.cast(i64_t, h.un(UnaryOp::AddressOf, h.name("g20")));
        items.push(h.var(
            "st_df_l",
            f64_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(BinaryOp::Add, addr_i64_l, flt_one))),
        ));
        items.push(h.var(
            "st_df_r",
            f64_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(BinaryOp::Add, flt_one, addr_i64_r))),
        ));

        // L7188 (2:5), L7190 (0:1 & 2:5), L7211 (0:1)
        items.push(h.var(
            "st_add_pn",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(
                BinaryOp::Add,
                h.un(UnaryOp::AddressOf, h.name("g20")),
                null_i32,
            ))),
        ));
        items.push(h.var(
            "st_add_np",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(
                BinaryOp::Add,
                null_i32,
                h.un(UnaryOp::AddressOf, h.name("g20")),
            ))),
        ));
        items.push(h.var(
            "st_add_in",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(BinaryOp::Add, one, null_i32))),
        ));
        items.push(h.var(
            "st_sub_pp",
            i64_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.bin(
                BinaryOp::Sub,
                h.un(UnaryOp::AddressOf, h.name("g20")),
                h.un(UnaryOp::AddressOf, h.name("g20_b")),
            ))),
        ));

        // Enum + L7568 (`&E20_A`) + L7608 (`&(((int*)0)[0])`)
        items.push(h.enum_def(Some("E20"), vec![("E20_A", None)]));
        let e20_t = h.tag(TagKind::Enum, Some("E20"));
        // Symmetric `(Enum, Int)` and `(Int, Enum)` rank match & mismatch for both
        // `rank_shapes_compatible` (extern decls) and `rank_shapes_generic_compat` (`_Generic`).
        let i32_int_t = h.int_ranked(true, IntWidth::W32, IntRank::Int);
        let i32_long_t = h.int_ranked(true, IntWidth::W32, IntRank::Long);
        items.push(h.var("re_ei1", e20_t, flags_storage(StorageClass::Extern), None));
        items.push(h.var(
            "re_ei1",
            i32_int_t,
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var("re_ei2", e20_t, flags_storage(StorageClass::Extern), None));
        items.push(h.var(
            "re_ei2",
            i32_long_t,
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var(
            "re_ie1",
            i32_int_t,
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var("re_ie1", e20_t, flags_storage(StorageClass::Extern), None));
        items.push(h.var(
            "re_ie2",
            i32_long_t,
            flags_storage(StorageClass::Extern),
            None,
        ));
        items.push(h.var("re_ie2", e20_t, flags_storage(StorageClass::Extern), None));
        items.push(h.var("g_e20", e20_t, DeclFlags::default(), None));
        items.push(h.var("g_i32_int", i32_int_t, DeclFlags::default(), None));
        items.push(h.var("g_i32_long", i32_long_t, DeclFlags::default(), None));
        items.push(h.var(
            "st_p_enum",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, h.name("E20_A")))),
        ));
        items.push(h.var(
            "st_p_null_idx",
            ptr_i32,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(
                h.un(UnaryOp::AddressOf, h.idx(null_i32, zero)),
            )),
        ));

        // L7557-7558: cyclic Member inside `&cyc_mem`
        let x_sym = h.sym("x");
        let cyc_m_id = h.next_node_id();
        let cyc_m = h.n(HirNode::Member {
            base: cyc_m_id,
            field: x_sym,
            arrow: false,
        });
        assert_eq!(cyc_m, cyc_m_id);
        items.push(h.var(
            "st_p_cm",
            ptr_void,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.un(UnaryOp::AddressOf, cyc_m))),
        ));
        // Excess elements in separate static arrays (`sub_ty = Error`) each invoke
        // `is_const_expr_mode(..., true)` directly without `addr_carry` pre-filtering:
        // covers L7175, L7176, L7211, L7557-7558, L7568, L7608!
        let ex_arr_t = h.arr(i32_t, Some(1));
        for (vname, expr) in [
            // L7175 (`!lhs_addr`)
            (
                "st_ex_fl",
                h.bin(
                    BinaryOp::Add,
                    h.cast(i64_t, h.un(UnaryOp::AddressOf, h.name("g20"))),
                    flt_one,
                ),
            ),
            // L7176 (`!rhs_addr`)
            (
                "st_ex_fr",
                h.bin(
                    BinaryOp::Add,
                    flt_one,
                    h.cast(i64_t, h.un(UnaryOp::AddressOf, h.name("g20"))),
                ),
            ),
            // L7211 (`Sub` `!rhs_cand`)
            (
                "st_ex_sub",
                h.bin(
                    BinaryOp::Sub,
                    h.un(UnaryOp::AddressOf, h.name("g20")),
                    h.un(UnaryOp::AddressOf, h.name("g20_b")),
                ),
            ),
            // L7557-7558 (`is_static_address_expr_mode` cycle cutoff)
            ("st_ex_cm", h.un(UnaryOp::AddressOf, cyc_m)),
            // L7568 (`is_static_address_expr_mode` `Name` `_ => false`)
            ("st_ex_en", h.un(UnaryOp::AddressOf, h.name("E20_A"))),
            // L7608 (`is_static_address_expr_mode` `Index` `base_ok == false`)
            ("st_ex_ni", h.un(UnaryOp::AddressOf, h.idx(null_i32, zero))),
        ] {
            items.push(h.var(
                vname,
                ex_arr_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::List(vec![
                    InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(zero),
                    },
                    InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(expr),
                    },
                ])),
            ));
        }

        // L7663 & L7983: unnamed non-record field in `BadUn20` wrapped anonymously in `WrapBadUn20`
        let s_bad_un = h.record(
            RecordKind::Struct,
            Some("BadUn20"),
            vec![h.field(None, i32_t, None), h.field(Some("x"), i32_t, None)],
        );
        let s_bad_un_t = h.tag(TagKind::Struct, Some("BadUn20"));
        let s_wrap_bad_un = h.record(
            RecordKind::Struct,
            Some("WrapBadUn20"),
            vec![
                h.field(None, s_bad_un_t, None),
                h.field(Some("y"), i32_t, None),
            ],
        );
        let s_wrap_bad_un_t = h.tag(TagKind::Struct, Some("WrapBadUn20"));
        items.push(s_bad_un);
        items.push(s_wrap_bad_un);
        items.push(h.var("g_bad_un20", s_bad_un_t, DeclFlags::default(), None));

        // L9098: function returning array type called inside function -> `is_complete_object_type(Array)`
        items.push(h.func(
            "f_ret_arr20",
            vec![],
            arr2_i32,
            false,
            DeclFlags::default(),
            None,
        ));

        // L10051-10052: `_Atomic struct SA20 { int arr[2]; }; sa20.arr`
        let s_sa20 = h.record(
            RecordKind::Struct,
            Some("SA20"),
            vec![h.field(Some("arr"), arr2_i32, None)],
        );
        let s_sa20_t = h.tag(TagKind::Struct, Some("SA20"));
        items.push(s_sa20);
        items.push(h.var("g_sa20", h.atomic_ty(s_sa20_t), DeclFlags::default(), None));

        // L8875-8876: `is_lvalue` cycle via Assign(target = cyc_lv, value = sizeof(int (*)(int x20, int[g_sel])))
        let s_lv = h.record(
            RecordKind::Struct,
            Some("SLv20"),
            vec![h.field(Some("x"), i32_t, None)],
        );
        let s_lv_t = h.tag(TagKind::Struct, Some("SLv20"));
        items.push(s_lv);
        items.push(h.var("g_lv_s", s_lv_t, DeclFlags::default(), None));
        items.push(h.var("x20", s_lv_t, DeclFlags::default(), None));
        let g_sel_ctrl = h.name("x20");
        let g_sel_hit = h.name("g_lv_s");
        // Allocate `g_sel` and `cyc_lv` pointing to each other:
        let g_sel_id = h.next_node_id();
        let cyc_lv_id = h.next_node_id_offset(1);
        let g_sel = h.generic(
            g_sel_ctrl,
            vec![
                GenericAssociation {
                    ty: Some(s_lv_t),
                    expr: g_sel_hit,
                },
                GenericAssociation {
                    ty: None,
                    expr: cyc_lv_id,
                },
            ],
        );
        assert_eq!(g_sel, g_sel_id);
        let cyc_lv = h.n(HirNode::Member {
            base: g_sel_id,
            field: x_sym,
            arrow: false,
        });
        assert_eq!(cyc_lv, cyc_lv_id);
        let arr_gsel = h.arr_expr(i32_t, g_sel);
        let proto_fn_ty = h.fn_ty(vec![i32_t, arr_gsel], i32_t, false);
        let x20_sym = h.sym("x20");
        h.cx.borrow_mut()
            .set_func_type_param_name(proto_fn_ty, 0, x20_sym);
        let sz_proto = h.n(HirNode::SizeofType(h.ptr(proto_fn_ty)));

        // Function body for local-scope tests:
        // L7186 (1:2), L7206 (1:2), L7214 (0:1), L7451 (0:1), L7574 (0:1),
        // L7663 (0:1), L7983 (0:1), L8875-8876, L9098, L10051-10052, L11462/11468
        let f20 = h.func(
            "f20",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(h.block(vec![
                h.var("lp20", ptr_i32, DeclFlags::default(), None),
                h.var("n20", i32_t, DeclFlags::default(), Some(HirInit::Expr(one))),
                h.var("ls20", s_lv_t, DeclFlags::default(), None),
                // L7186 (1:2): unevaluated `1 + lp20`
                h.var(
                    "st_a1",
                    i32_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(h.ternary(
                        one,
                        zero,
                        h.bin(BinaryOp::Add, one, h.name("lp20")),
                    ))),
                ),
                // L7206 (1:2): unevaluated `lp20 - 1`
                h.var(
                    "st_s1",
                    i32_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(h.ternary(
                        one,
                        zero,
                        h.bin(BinaryOp::Sub, h.name("lp20"), one),
                    ))),
                ),
                // L7214 (0:1): `(&g20 + n20) - 1`
                h.var(
                    "st_s3",
                    ptr_i32,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(h.bin(
                        BinaryOp::Sub,
                        h.bin(
                            BinaryOp::Add,
                            h.un(UnaryOp::AddressOf, h.name("g20")),
                            h.name("n20"),
                        ),
                        one,
                    ))),
                ),
                // L7451 (0:1): `(enum E20)lp20`
                h.var(
                    "st_ce20",
                    e20_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::Expr(h.cast(e20_t, h.name("lp20")))),
                ),
                // L7574 (0:1): `&ls20.x` where `ls20` is non-static local (via excess elem -> direct is_const_expr_mode)
                h.var(
                    "st_p_ls",
                    ex_arr_t,
                    flags_storage(StorageClass::Static),
                    Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![],
                            value: HirInit::Expr(zero),
                        },
                        InitEntry {
                            designators: vec![],
                            value: HirInit::Expr(
                                h.un(UnaryOp::AddressOf, h.member(h.name("ls20"), "x", false)),
                            ),
                        },
                    ])),
                ),
                // L7663 (0:1): look up nonexistent field in `BadUn20`
                h.expr_stmt(h.member(h.name("g_bad_un20"), "nonexistent", false)),
                // L7983 (0:1): init `WrapBadUn20` -> `record_has_initable_field_inner(BadUn20)`
                h.var(
                    "l_wbu20",
                    s_wrap_bad_un_t,
                    DeclFlags::default(),
                    Some(HirInit::List(vec![InitEntry {
                        designators: vec![],
                        value: HirInit::Expr(one),
                    }])),
                ),
                // L8875-8876: `cyc_lv = sizeof(proto_fn_ptr)`
                h.expr_stmt(h.assign(None, cyc_lv, sz_proto)),
                // L9098: call function returning array type
                h.expr_stmt(h.call(h.name("f_ret_arr20"), vec![])),
                // L10051-10052: `_Atomic struct SA20` array member access
                h.expr_stmt(h.member(h.name("g_sa20"), "arr", false)),
                // L11462/11468 + symmetric `(Enum, Int)` / `(Int, Enum)` `_Generic` checks
                h.expr_stmt(h.generic(
                    h.name("undeclared20"),
                    vec![
                        GenericAssociation {
                            ty: Some(i32_t),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                )),
                h.expr_stmt(h.generic(
                    h.name("g_e20"),
                    vec![
                        GenericAssociation {
                            ty: Some(i32_int_t),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                )),
                h.expr_stmt(h.generic(
                    h.name("g_e20"),
                    vec![
                        GenericAssociation {
                            ty: Some(i32_long_t),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                )),
                h.expr_stmt(h.generic(
                    h.name("g_i32_int"),
                    vec![
                        GenericAssociation {
                            ty: Some(e20_t),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                )),
                h.expr_stmt(h.generic(
                    h.name("g_i32_long"),
                    vec![
                        GenericAssociation {
                            ty: Some(e20_t),
                            expr: one,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: two,
                        },
                    ],
                )),
            ])),
        );
        items.push(f20);
        let _ = h.resolve_items(items);
    }

    // 2) With LP64 layout: L5025 (CompoundLiteral Pointer ScalarInit::NonScalar)
    //    AND L5054/L5069-5070 (inner Cast target_type == None at depth 255).
    {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let zero = h.int(0);
        // L5025: `static int x = (int)(void*){ [0] = 0 };`
        let cl_ns = h.clit(
            ptr_void,
            HirInit::List(vec![InitEntry {
                designators: vec![Designator::Index(zero)],
                value: HirInit::Expr(zero),
            }]),
        );
        let v_ns = h.var(
            "st_cl_ns",
            i32_t,
            flags_storage(StorageClass::Static),
            Some(HirInit::Expr(h.cast(i32_t, cl_ns))),
        );
        let _ = h.resolve_items_layout(vec![v_ns], LP64);
    }

    // L5052/L5067-5068: warm `i32_t` in `type_resolve_cache` inside the SAME `env_epoch` via
    // `cond = (int)0`, then exhaust `max_sema_visits == 16_384` on `inner_cast` `(void*)0` while
    // `outer_cast` `(int)` hits the `i32_t` cache -> `target_type(outer_cast) == Some(i32_t)`
    // and `target_type(inner_cast) == None`!
    for pad_len in 16_350_usize..=16_375_usize {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let ptr_void = h.ptr(void_t);
        let zero = h.int(0);
        let arr_1 = h.arr(i32_t, Some(1));
        let arr_pad = h.arr(arr_1, Some(pad_len as u64));
        let entries: Vec<InitEntry> = core::iter::repeat_with(|| InitEntry {
            designators: vec![],
            value: HirInit::Expr(zero),
        })
        .take(pad_len)
        .collect();
        let mut items = vec![h.var(
            "pad_arr",
            arr_pad,
            DeclFlags::default(),
            Some(HirInit::List(entries)),
        )];
        for k in 0..4_usize {
            let cond_warm = h.cast(i32_t, zero);
            let outer_cast = h.cast(i32_t, h.cast(ptr_void, zero));
            items.push(h.var(
                &format!("c_none_{k}"),
                i32_t,
                flags_storage(StorageClass::Static),
                Some(HirInit::Expr(h.ternary(cond_warm, zero, outer_cast))),
            ));
        }
        let _ = h.resolve_items_layout(items, LP64);
    }

    // 3) L8041-8042: `resolve_init_list_into` visit budget exhaustion using 20_000 brace-elided
    //    `int[20_000][1]` entries reusing a single `zero` node (`max_sema_visits == 16_384`),
    //    calling `resolve_init_list_into` directly without `resolve_init` in between!
    {
        let h = H::new();
        let i32_t = h.i32();
        let arr_1 = h.arr(i32_t, Some(1));
        let arr_big = h.arr(arr_1, Some(20_000));
        let zero = h.int(0);
        let entries: Vec<InitEntry> = core::iter::repeat_with(|| InitEntry {
            designators: vec![],
            value: HirInit::Expr(zero),
        })
        .take(20_000)
        .collect();
        let v = h.var(
            "big_init",
            arr_big,
            DeclFlags::default(),
            Some(HirInit::List(entries)),
        );
        let _ = h.resolve_items(vec![v]);
    }

    // 4) L8120-8122: array designated brace-elided `*pos == before` via 254 `[0]` designators into `int[1]...[1]`
    for depth in 248_usize..=254_usize {
        let h = H::new();
        let i32_t = h.i32();
        let one = h.int(1);
        let zero = h.int(0);
        let mut ty = h.arr(i32_t, Some(1));
        for _ in 0..depth {
            ty = h.arr(ty, Some(1));
        }
        let desigs: Vec<Designator> =
            core::iter::repeat_n(Designator::Index(zero), depth).collect();
        let v = h.var(
            "arr_desig_depth",
            ty,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: desigs,
                value: HirInit::Expr(one),
            }])),
        );
        let _ = h.resolve_items(vec![v]);
    }

    // 5) L8300-8301: anonymous struct chain with `.z = 1` hitting `recursion_depth >= MAX_SEMA_DEPTH`
    //    so `*pos == before` triggers in `resolve_init_list_into_inner` Record anonymous-path arm.
    {
        let h = H::new();
        let i32_t = h.i32();
        let void_t = h.void();
        let one = h.int(1);
        let mut items = Vec::new();
        let leaf = h.record(
            RecordKind::Struct,
            Some("ALeaf20"),
            vec![h.field(Some("z"), i32_t, None)],
        );
        items.push(leaf);
        let mut cur_t = h.tag(TagKind::Struct, Some("ALeaf20"));
        for i in 0..253_usize {
            let name = format!("AnonW20_{i}");
            let r = h.record(
                RecordKind::Struct,
                Some(&name),
                vec![h.field(None, cur_t, None)],
            );
            items.push(r);
            cur_t = h.tag(TagKind::Struct, Some(&name));
        }
        // Put the initialized var inside a 4-deep nested block so `resolve_init_list_into`
        // reaches depth 256 while `find_record_field_path` (depth 254 < 256) succeeds!
        let v = h.var(
            "anon_depth_var",
            cur_t,
            DeclFlags::default(),
            Some(HirInit::List(vec![InitEntry {
                designators: vec![Designator::Field(h.sym("z"))],
                value: HirInit::Expr(one),
            }])),
        );
        let mut blk = h.block(vec![v]);
        for _ in 0..4 {
            blk = h.block(vec![blk]);
        }
        let f = h.func(
            "f_anon_depth",
            vec![],
            void_t,
            false,
            DeclFlags::default(),
            Some(blk),
        );
        items.push(f);
        let _ = h.resolve_items(items);
    }
}

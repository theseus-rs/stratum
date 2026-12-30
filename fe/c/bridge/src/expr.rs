//! Expression lowering: C expressions into HIR expression nodes.
//!
//! Core C expressions map to structured HIR nodes; casts keep their target type, `sizeof` and
//! `alignof` keep their original operator, compound assignment and increment/decrement stay
//! first-class rather than being desugared, and the comma, conditional, and generic-selection
//! operators survive intact.
//!
//! # Hoisted Inline Tag Completeness Ordering (Intentional Invariant)
//!
//! Because inline `struct`/`union`/`enum` definitions inside expressions are hoisted ahead of
//! the enclosing statement/initializer in HIR, `CLowering` tracks incomplete-tag completeness
//! requirements lexically during lowering. For multi-operand operators (`Binary`, `Assign`,
//! `Conditional`, `Call`, `Index`), we intentionally follow **bottom-up AST / Clang 20–21
//! checking order**:
//! 1. Lower every child operand first, capturing each operand's `CGenericType` (with its lexical
//!    `tag_id`) immediately after lowering that operand so later inner-scope shadowing cannot
//!    alter earlier operand bindings.
//! 2. Run the enclosing operator's `record_incomplete_*` checks only after all child operands
//!    have been lowered.
//!
//! This matches Clang's bottom-up `ActOnBinOp` / `ActOnArraySubscriptExpr` / `ActOnCallExpr` /
//! `ActOnConditionalOp` semantics: valid ISO C11/C23 expressions whose later operand completes
//! the tag in the same scope before the outer operator is type-checked (e.g.
//! `p + sizeof(struct S { int x; })`, `&p[sizeof(struct S { int x; })]`,
//! `*p = (struct S { int x; }){ 1 }`, `g(sizeof(struct S { int x; })).x`,
//! `h(*p, sizeof(struct S { int x; }))`, `(c ? *p : *(struct S { int x; } *)0).x`, and
//! `*p + sizeof(enum E { A = 1 })`) are accepted, while any earlier subexpression that
//! *internally* requires completeness (e.g. `((p + 1) != p) + sizeof(struct S { int x; })`,
//! `p->x + sizeof(struct S { int x; })`, `sizeof(*p) + sizeof(struct S { int x; })`) already
//! finishes lowering and records its requirement before the later operand executes, and is
//! rejected. By contrast, `CNode::Comma` evaluates and discards `lhs` before `rhs`, so
//! `lower_comma_expr` checks `lhs` before lowering `rhs`.

use crate::alloc_prelude::*;
use crate::lower::CLowering;
use stratum_c_ast::{
    AssignOp, BinaryOp as CBinaryOp, CNode, CNodeId, GenericAssociation as CGenericAssociation,
    PostfixOp as CPostfixOp, UnaryOp as CUnaryOp,
};
use stratum_diagnostics::Span;
use stratum_hir::{
    BinaryOp, GenericAssociation as HirGenericAssociation, HirContext, HirNode, HirNodeId,
    PostfixOp, UnaryOp,
};

impl CLowering<'_> {
    /// Lowers a C expression node into a HIR expression node.
    #[expect(
        clippy::too_many_lines,
        reason = "dispatches across all C expression node variants"
    )]
    pub(crate) fn lower_expr(
        &mut self,
        cx: &mut HirContext,
        id: CNodeId,
    ) -> crate::error::Result<HirNodeId> {
        let span = self.ast.span(id);
        self.current_span = span;
        match self.ast.node(id) {
            CNode::Ident(sym) => {
                let sym = *sym;
                let name = self.resolve_value_ref(cx, sym)?;
                cx.alloc(HirNode::Name(name), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::IntLiteral(sym) => {
                let (value, (signed, width), rank) =
                    self.parse_int_literal_with_rank(*sym, span)?;
                let node = cx
                    .alloc(HirNode::IntLiteral(value), span)
                    .map_err(crate::error::Error::from)?;
                cx.set_int_literal_type(node, signed, width);
                cx.set_int_literal_rank(node, rank);
                Ok(node)
            }
            CNode::CharLiteral { value, encoding } => {
                let decoded = self.parse_char_literal(*value, *encoding, span)?;
                let hir_enc = match encoding {
                    stratum_c_ast::CharEncoding::Narrow => stratum_hir::CharEncoding::Narrow,
                    stratum_c_ast::CharEncoding::Utf8 => stratum_hir::CharEncoding::Utf8,
                    stratum_c_ast::CharEncoding::Wide => stratum_hir::CharEncoding::Wide,
                    stratum_c_ast::CharEncoding::Utf16 => stratum_hir::CharEncoding::Utf16,
                    stratum_c_ast::CharEncoding::Utf32 => stratum_hir::CharEncoding::Utf32,
                };
                cx.alloc(
                    HirNode::CharLiteral {
                        value: decoded,
                        encoding: hir_enc,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::BoolLiteral(value) => cx
                .alloc(HirNode::BoolLiteral(*value), span)
                .map_err(crate::error::Error::from),
            CNode::Nullptr => cx
                .alloc(HirNode::Nullptr, span)
                .map_err(crate::error::Error::from),
            CNode::FloatLiteral(sym) => {
                let sym = *sym;
                let raw = self.ast.resolve(sym)?;
                if stratum_c_ast::parse_float_literal(raw).is_none() {
                    let msg = format!("invalid floating constant `{raw}`");
                    self.error(span, &msg);
                }
                let interned = self.lower_symbol(cx, sym)?;
                cx.alloc(HirNode::FloatLiteral(interned), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::StringLiteral(sym) => {
                let sym = *sym;
                let interned = self.lower_symbol(cx, sym)?;
                let node = cx
                    .alloc(HirNode::StringLiteral(interned), span)
                    .map_err(crate::error::Error::from)?;
                let enc = match self.ast.string_literal_encoding(id) {
                    stratum_c_ast::StringEncoding::Narrow => stratum_hir::StringEncoding::Narrow,
                    stratum_c_ast::StringEncoding::Utf8 => stratum_hir::StringEncoding::Utf8,
                    stratum_c_ast::StringEncoding::Wide => stratum_hir::StringEncoding::Wide,
                    stratum_c_ast::StringEncoding::Utf16 => stratum_hir::StringEncoding::Utf16,
                    stratum_c_ast::StringEncoding::Utf32 => stratum_hir::StringEncoding::Utf32,
                };
                cx.set_string_literal_encoding(node, enc);
                if let Some(bytes) = self.ast.string_literal_bytes(id) {
                    cx.set_string_literal_bytes(node, bytes.to_vec());
                }
                if let Some(units) = self.ast.string_literal_units(id) {
                    cx.set_string_literal_units(node, units.to_vec());
                }
                if let Some(escapes) = self.ast.string_literal_unit_escapes(id) {
                    cx.set_string_literal_unit_escapes(node, escapes.to_vec());
                }
                Ok(node)
            }
            CNode::Binary { op, lhs, rhs } => {
                let (op, lhs_c, rhs_c) = (*op, *lhs, *rhs);
                // Intentional bottom-up AST / Clang-matching order (see module doc):
                // lower both operands before checking the outer binary operator's completeness
                // requirements; inner subexpressions already checked themselves while lowering.
                let lhs = self.lower_expr(cx, lhs_c)?;
                let lhs_ty = self.expr_type_for_incomplete_check(lhs_c);
                let rhs = self.lower_expr(cx, rhs_c)?;
                let rhs_ty = self.expr_type_for_incomplete_check(rhs_c);
                if matches!(op, CBinaryOp::Add | CBinaryOp::Sub) {
                    if let Some(ty) = &lhs_ty {
                        self.record_incomplete_pointee_type_if_needed(
                            ty,
                            span,
                            "arithmetic on pointer to incomplete type",
                        );
                    }
                    if let Some(ty) = &rhs_ty {
                        self.record_incomplete_pointee_type_if_needed(
                            ty,
                            span,
                            "arithmetic on pointer to incomplete type",
                        );
                    }
                }
                if let Some(ty) = &lhs_ty {
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "invalid operand of incomplete type",
                    );
                }
                if let Some(ty) = &rhs_ty {
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "invalid operand of incomplete type",
                    );
                }
                cx.alloc(
                    HirNode::Binary {
                        op: map_binary_op(op),
                        lhs,
                        rhs,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::Unary { op, operand } => {
                let (op, operand_c) = (*op, *operand);
                let operand = self.lower_expr(cx, operand_c)?;
                match op {
                    CUnaryOp::PreInc | CUnaryOp::PreDec => {
                        self.record_incomplete_pointee_expr_if_needed(
                            operand_c,
                            span,
                            "arithmetic on pointer to incomplete type",
                        );
                        self.record_incomplete_object_expr_if_needed(
                            operand_c,
                            true,
                            span,
                            "invalid operand of incomplete type",
                        );
                    }
                    CUnaryOp::Plus | CUnaryOp::Neg | CUnaryOp::Not | CUnaryOp::BitNot => {
                        self.record_incomplete_object_expr_if_needed(
                            operand_c,
                            true,
                            span,
                            "invalid operand of incomplete type",
                        );
                    }
                    CUnaryOp::AddressOf | CUnaryOp::Deref => {}
                }
                cx.alloc(
                    HirNode::Unary {
                        op: map_unary_op(op),
                        operand,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::Postfix { op, operand } => {
                let (op, operand_c) = (*op, *operand);
                let operand = self.lower_expr(cx, operand_c)?;
                self.record_incomplete_pointee_expr_if_needed(
                    operand_c,
                    span,
                    "arithmetic on pointer to incomplete type",
                );
                self.record_incomplete_object_expr_if_needed(
                    operand_c,
                    true,
                    span,
                    "invalid operand of incomplete type",
                );
                cx.alloc(
                    HirNode::Postfix {
                        op: map_postfix_op(op),
                        operand,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::Assign { op, target, value } => {
                let (op, target_c, value_c) = (*op, *target, *value);
                // Intentional bottom-up AST / Clang-matching order (see module doc):
                // lower both `target` and `value` before checking assignment completeness.
                let target = self.lower_expr(cx, target_c)?;
                let target_ty = self.expr_type_for_incomplete_check(target_c);
                let value = self.lower_expr(cx, value_c)?;
                let value_ty = self.expr_type_for_incomplete_check(value_c);
                if matches!(op, AssignOp::Add | AssignOp::Sub)
                    && let Some(ty) = &target_ty
                {
                    self.record_incomplete_pointee_type_if_needed(
                        ty,
                        span,
                        "arithmetic on pointer to incomplete type",
                    );
                }
                if let Some(ty) = &target_ty {
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "assignment involving incomplete type",
                    );
                }
                if let Some(ty) = &value_ty {
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "assignment involving incomplete type",
                    );
                }
                cx.alloc(
                    HirNode::Assign {
                        op: compound_op(op),
                        target,
                        value,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::Conditional {
                cond,
                then_expr,
                else_expr,
            } => self.lower_conditional_expr(cx, *cond, *then_expr, *else_expr, span),
            CNode::Comma { lhs, rhs } => self.lower_comma_expr(cx, *lhs, *rhs, span),
            _ => self.lower_postfix_expr(cx, id, span),
        }
    }

    fn lower_conditional_expr(
        &mut self,
        cx: &mut HirContext,
        cond_c: CNodeId,
        then_c: CNodeId,
        else_c: CNodeId,
        span: Span,
    ) -> crate::error::Result<HirNodeId> {
        // Intentional bottom-up AST / Clang-matching order (see module doc):
        // lower all three operands before checking the conditional operator's completeness.
        let cond = self.lower_expr(cx, cond_c)?;
        let cond_ty = self.expr_type_for_incomplete_check(cond_c);
        let then_expr = self.lower_expr(cx, then_c)?;
        let then_ty = self.expr_type_for_incomplete_check(then_c);
        let else_expr = self.lower_expr(cx, else_c)?;
        let else_ty = self.expr_type_for_incomplete_check(else_c);
        if let Some(ty) = &cond_ty {
            self.record_incomplete_type_if_needed(
                ty,
                self.ast.span(cond_c),
                "controlling expression has incomplete type",
            );
        }
        if let Some(ty) = &then_ty {
            self.record_incomplete_type_if_needed(
                ty,
                self.ast.span(then_c),
                "invalid operand of incomplete type",
            );
        }
        if let Some(ty) = &else_ty {
            self.record_incomplete_type_if_needed(
                ty,
                self.ast.span(else_c),
                "invalid operand of incomplete type",
            );
        }
        cx.alloc(
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            },
            span,
        )
        .map_err(crate::error::Error::from)
    }

    fn lower_comma_expr(
        &mut self,
        cx: &mut HirContext,
        lhs_c: CNodeId,
        rhs_c: CNodeId,
        span: Span,
    ) -> crate::error::Result<HirNodeId> {
        let lhs = self.lower_expr(cx, lhs_c)?;
        self.record_incomplete_object_expr_if_needed(
            lhs_c,
            true,
            self.ast.span(lhs_c),
            "invalid operand of incomplete type",
        );
        let rhs = self.lower_expr(cx, rhs_c)?;
        self.record_incomplete_object_expr_if_needed(
            rhs_c,
            true,
            self.ast.span(rhs_c),
            "invalid operand of incomplete type",
        );
        cx.alloc(HirNode::Comma { lhs, rhs }, span)
            .map_err(crate::error::Error::from)
    }

    /// Lowers the call/access/type-operator family of expressions (calls, member access,
    /// subscripting, casts, and `sizeof`), keeping [`lower_expr`](Self::lower_expr) short.
    #[expect(
        clippy::too_many_lines,
        reason = "dispatches postfix and type-operator expression variants with incomplete-tag checks"
    )]
    fn lower_postfix_expr(
        &mut self,
        cx: &mut HirContext,
        id: CNodeId,
        span: Span,
    ) -> crate::error::Result<HirNodeId> {
        match self.ast.node(id) {
            CNode::Call { callee, args } => {
                let callee_c = *callee;
                let args_c = args.clone();
                // Intentional bottom-up AST / Clang-matching order (see module doc):
                // lower `callee` and all `args` before checking call return/argument completeness.
                let callee = self.lower_expr(cx, callee_c)?;
                let callee_ty = self.expr_type_for_incomplete_check(callee_c);
                let mut lowered_args = Vec::with_capacity(args_c.len());
                let mut arg_tys = Vec::with_capacity(args_c.len());
                for &arg in &args_c {
                    lowered_args.push(self.lower_expr(cx, arg)?);
                    arg_tys.push((arg, self.expr_type_for_incomplete_check(arg)));
                }
                if let Some(ty) = &callee_ty {
                    self.record_incomplete_call_return_type_if_needed(ty, span);
                }
                for (arg, ty) in &arg_tys {
                    if let Some(ty) = ty {
                        self.record_incomplete_type_if_needed(
                            ty,
                            self.ast.span(*arg),
                            "argument has incomplete type",
                        );
                    }
                }
                cx.alloc(
                    HirNode::Call {
                        callee,
                        args: lowered_args,
                    },
                    span,
                )
                .map_err(crate::error::Error::from)
            }
            CNode::Member { base, field, arrow } => {
                let (base_c, field, arrow) = (*base, *field, *arrow);
                let base = self.lower_expr(cx, base_c)?;
                if arrow {
                    self.record_incomplete_pointee_expr_if_needed(
                        base_c,
                        span,
                        "member access into incomplete type",
                    );
                } else {
                    self.record_incomplete_object_expr_if_needed(
                        base_c,
                        false,
                        span,
                        "member access into incomplete type",
                    );
                }
                let field = self.lower_symbol(cx, field)?;
                cx.alloc(HirNode::Member { base, field, arrow }, span)
                    .map_err(crate::error::Error::from)
            }
            CNode::Index { base, index } => {
                let (base_c, index_c) = (*base, *index);
                // Intentional bottom-up AST / Clang-matching order (see module doc):
                // lower both `base` and `index` before checking subscript completeness.
                let base = self.lower_expr(cx, base_c)?;
                let base_ty = self.expr_type_for_incomplete_check(base_c);
                let index = self.lower_expr(cx, index_c)?;
                let index_ty = self.expr_type_for_incomplete_check(index_c);
                if let Some(ty) = &base_ty {
                    self.record_incomplete_pointee_type_if_needed(
                        ty,
                        span,
                        "subscript of pointer to incomplete type",
                    );
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "invalid operand of incomplete type",
                    );
                }
                if let Some(ty) = &index_ty {
                    self.record_incomplete_pointee_type_if_needed(
                        ty,
                        span,
                        "subscript of pointer to incomplete type",
                    );
                    self.record_incomplete_type_if_needed(
                        ty,
                        span,
                        "invalid operand of incomplete type",
                    );
                }
                cx.alloc(HirNode::Index { base, index }, span)
                    .map_err(crate::error::Error::from)
            }
            CNode::Cast { type_name, expr } => {
                let type_name = type_name.clone();
                let expr_c = *expr;
                self.validate_specifier_qualifier_list(&type_name.specifiers, span, "type name");
                let pre = self.incomplete_tag_before_type_name(&type_name);
                let ty =
                    self.lower_type(cx, &type_name.specifiers, &type_name.declarator.derivations)?;
                self.record_incomplete_type_name_after_lower(pre, span, "cast to incomplete type");
                let cast_ty = self.generic_type_from_decl(
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                );
                self.record_incomplete_type_if_needed(&cast_ty, span, "cast to incomplete type");
                let operand = self.lower_expr(cx, expr_c)?;
                self.record_incomplete_object_expr_if_needed(
                    expr_c,
                    true,
                    span,
                    "conversion of incomplete type",
                );
                cx.alloc(HirNode::Cast { ty, operand }, span)
                    .map_err(crate::error::Error::from)
            }
            CNode::SizeofExpr(operand) => {
                let operand_c = *operand;
                let operand = self.lower_expr(cx, operand_c)?;
                self.record_incomplete_object_expr_if_needed(
                    operand_c,
                    false,
                    span,
                    "invalid application of `sizeof`/`alignof` to incomplete type",
                );
                cx.alloc(HirNode::SizeofExpr(operand), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::SizeofType(type_name) => {
                let type_name = type_name.clone();
                self.validate_specifier_qualifier_list(&type_name.specifiers, span, "type name");
                let pre = self.incomplete_tag_before_type_name(&type_name);
                let ty =
                    self.lower_type(cx, &type_name.specifiers, &type_name.declarator.derivations)?;
                self.record_incomplete_type_name_after_lower(
                    pre,
                    span,
                    "invalid application of `sizeof`/`alignof` to incomplete type",
                );
                cx.alloc(HirNode::SizeofType(ty), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::AlignofExpr(operand) => {
                let operand_c = *operand;
                let operand = self.lower_expr(cx, operand_c)?;
                self.record_incomplete_object_expr_if_needed(
                    operand_c,
                    false,
                    span,
                    "invalid application of `sizeof`/`alignof` to incomplete type",
                );
                cx.alloc(HirNode::AlignofExpr(operand), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::AlignofType(type_name) => {
                let type_name = type_name.clone();
                self.validate_specifier_qualifier_list(&type_name.specifiers, span, "type name");
                let pre = self.incomplete_tag_before_type_name(&type_name);
                let ty =
                    self.lower_type(cx, &type_name.specifiers, &type_name.declarator.derivations)?;
                self.record_incomplete_type_name_after_lower(
                    pre,
                    span,
                    "invalid application of `sizeof`/`alignof` to incomplete type",
                );
                cx.alloc(HirNode::AlignofType(ty), span)
                    .map_err(crate::error::Error::from)
            }
            CNode::GenericSelection {
                controlling,
                associations,
            } => self.lower_generic_selection(cx, *controlling, associations, span),
            CNode::CompoundLiteral { type_name, init } => {
                let type_name = type_name.clone();
                let init = *init;
                self.validate_specifier_qualifier_list(&type_name.specifiers, span, "type name");
                let pre = self.incomplete_tag_before_type_name(&type_name);
                let ty =
                    self.lower_type(cx, &type_name.specifiers, &type_name.declarator.derivations)?;
                self.record_incomplete_type_name_after_lower(
                    pre,
                    span,
                    "compound literal has incomplete type",
                );
                let cl_ty = self.generic_type_from_decl(
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                );
                self.record_incomplete_type_if_needed(
                    &cl_ty,
                    span,
                    "compound literal has incomplete type",
                );
                let init = self.lower_init(cx, init)?;
                cx.alloc(HirNode::CompoundLiteral { ty, init }, span)
                    .map_err(crate::error::Error::from)
            }
            CNode::InitList(_) => Err(crate::error::Error::UnexpectedAstNode(
                "initializer list expression",
            )),
            _ => Err(crate::error::Error::UnexpectedAstNode("expression")),
        }
    }

    fn lower_generic_selection(
        &mut self,
        cx: &mut HirContext,
        controlling: CNodeId,
        associations: &[CGenericAssociation],
        span: Span,
    ) -> crate::error::Result<HirNodeId> {
        let epoch_before = self.inline_decl_epoch;
        let controlling_hir = self.lower_expr(cx, controlling)?;
        let mut lowered = Vec::with_capacity(associations.len());
        for association in associations {
            let ty = match &association.type_name {
                Some(type_name) => {
                    self.validate_specifier_qualifier_list(
                        &type_name.specifiers,
                        span,
                        "type name",
                    );
                    let pre = self.incomplete_tag_before_type_name(type_name);
                    let derivations = &type_name.declarator.derivations;
                    let lowered_ty = self.lower_type(cx, &type_name.specifiers, derivations)?;
                    self.record_incomplete_type_name_after_lower(
                        pre,
                        span,
                        "type in `_Generic` association is incomplete",
                    );
                    Some(lowered_ty)
                }
                None => None,
            };
            let expr = self.lower_expr(cx, association.expr)?;
            lowered.push(HirGenericAssociation { ty, expr });
        }
        let (selected, tentative) = if self.inline_decl_epoch == epoch_before {
            self.select_generic_association_index(controlling, associations, span)
        } else {
            // Lowering `controlling` or an association hoisted inline definitions or introduced
            // tags/enumerators into lexical scope; defer selection to `stratum_hir::resolve` so
            // matching uses exact post-mangling lexical scopes.
            (None, true)
        };
        let node = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: controlling_hir,
                    associations: lowered,
                    selected,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        if tentative {
            cx.mark_generic_tentative(node);
        }
        Ok(node)
    }

    fn select_generic_association_index(
        &mut self,
        controlling: CNodeId,
        associations: &[CGenericAssociation],
        span: Span,
    ) -> (Option<usize>, bool) {
        let (selected, tentative, unmatched) =
            self.resolve_generic_association_index(controlling, associations);
        if unmatched {
            self.error(span, "no matching `_Generic` association");
        }
        (selected, tentative)
    }

    pub(crate) fn resolve_generic_association_index(
        &self,
        controlling: CNodeId,
        associations: &[CGenericAssociation],
    ) -> (Option<usize>, bool, bool) {
        let default = associations
            .iter()
            .position(|association| association.type_name.is_none());
        let sole_default = default.filter(|_| associations.len() == 1);
        if let Some(controlling_ty) = self.generic_expr_type(controlling) {
            if self.generic_type_is_uncertain(&controlling_ty) {
                return if let Some(idx) = sole_default {
                    (Some(idx), false, false)
                } else {
                    (None, true, false)
                };
            }
            let mut matched = None;
            for (index, association) in associations.iter().enumerate() {
                let Some(type_name) = &association.type_name else {
                    continue;
                };
                let association_ty = self.generic_type_from_decl(
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                );
                if self.generic_type_is_uncertain(&association_ty) {
                    return (None, true, false);
                }
                if matched.is_none()
                    && self.generic_types_compatible(&association_ty, &controlling_ty)
                {
                    matched = Some(index);
                }
            }
            if let Some(index) = matched {
                return (Some(index), false, false);
            }
            if let Some(default) = default {
                return (Some(default), false, false);
            }
            return (None, false, true);
        }
        if let Some(idx) = sole_default {
            return (Some(idx), false, false);
        }
        // Defer unknown controlling-expression types to HIR semantic resolution without
        // publishing a tentative placeholder index as a resolved match.
        (None, true, false)
    }
}

fn map_binary_op(op: CBinaryOp) -> BinaryOp {
    match op {
        CBinaryOp::Mul => BinaryOp::Mul,
        CBinaryOp::Div => BinaryOp::Div,
        CBinaryOp::Rem => BinaryOp::Rem,
        CBinaryOp::Add => BinaryOp::Add,
        CBinaryOp::Sub => BinaryOp::Sub,
        CBinaryOp::Shl => BinaryOp::Shl,
        CBinaryOp::Shr => BinaryOp::Shr,
        CBinaryOp::Lt => BinaryOp::Lt,
        CBinaryOp::Gt => BinaryOp::Gt,
        CBinaryOp::Le => BinaryOp::Le,
        CBinaryOp::Ge => BinaryOp::Ge,
        CBinaryOp::Eq => BinaryOp::Eq,
        CBinaryOp::Ne => BinaryOp::Ne,
        CBinaryOp::BitAnd => BinaryOp::BitAnd,
        CBinaryOp::BitXor => BinaryOp::BitXor,
        CBinaryOp::BitOr => BinaryOp::BitOr,
        CBinaryOp::LogicalAnd => BinaryOp::LogicalAnd,
        CBinaryOp::LogicalOr => BinaryOp::LogicalOr,
    }
}

fn map_unary_op(op: CUnaryOp) -> UnaryOp {
    match op {
        CUnaryOp::Plus => UnaryOp::Plus,
        CUnaryOp::Neg => UnaryOp::Neg,
        CUnaryOp::Not => UnaryOp::Not,
        CUnaryOp::BitNot => UnaryOp::BitNot,
        CUnaryOp::AddressOf => UnaryOp::AddressOf,
        CUnaryOp::Deref => UnaryOp::Deref,
        CUnaryOp::PreInc => UnaryOp::PreInc,
        CUnaryOp::PreDec => UnaryOp::PreDec,
    }
}

fn map_postfix_op(op: CPostfixOp) -> PostfixOp {
    match op {
        CPostfixOp::PostInc => PostfixOp::Inc,
        CPostfixOp::PostDec => PostfixOp::Dec,
    }
}

/// Maps an assignment operator to the underlying binary operator, or `None` for plain `=`.
fn compound_op(op: AssignOp) -> Option<BinaryOp> {
    Some(match op {
        AssignOp::Assign => return None,
        AssignOp::Mul => BinaryOp::Mul,
        AssignOp::Div => BinaryOp::Div,
        AssignOp::Rem => BinaryOp::Rem,
        AssignOp::Add => BinaryOp::Add,
        AssignOp::Sub => BinaryOp::Sub,
        AssignOp::Shl => BinaryOp::Shl,
        AssignOp::Shr => BinaryOp::Shr,
        AssignOp::And => BinaryOp::BitAnd,
        AssignOp::Xor => BinaryOp::BitXor,
        AssignOp::Or => BinaryOp::BitOr,
    })
}

#[cfg(test)]
mod tests {
    use super::{CLowering, compound_op, map_binary_op, map_unary_op};
    use crate::alloc_prelude::*;
    use crate::test_utils::dump;
    use stratum_arena::Symbol;
    use stratum_c_ast::{
        AssignOp, BinaryOp as CBinaryOp, CAst, CNode, CNodeId, DeclSpecifiers, Declarator,
        GenericAssociation, InitItem, PostfixOp as CPostfixOp, TypeName, TypeSpecifier,
        UnaryOp as CUnaryOp,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_hir::{BinaryOp, HirContext, UnaryOp};

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn valid_expr(ast: &mut CAst) -> CNodeId {
        ast.alloc(CNode::BoolLiteral(true), span()).unwrap()
    }

    fn invalid_expr(ast: &mut CAst) -> CNodeId {
        ast.alloc(CNode::Ident(Symbol::default()), span()).unwrap()
    }

    fn int_type_name() -> TypeName {
        TypeName {
            specifiers: DeclSpecifiers {
                type_specifiers: vec![TypeSpecifier::Int],
                ..DeclSpecifiers::default()
            },
            declarator: Declarator::default(),
        }
    }

    fn invalid_type_name() -> TypeName {
        TypeName {
            specifiers: DeclSpecifiers {
                type_specifiers: vec![TypeSpecifier::TypedefName(Symbol::default())],
                ..DeclSpecifiers::default()
            },
            declarator: Declarator::default(),
        }
    }

    fn assert_lower_expr_err(build: impl FnOnce(&mut CAst) -> CNodeId) {
        let mut ast = CAst::new();
        let id = build(&mut ast);
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        assert!(lowering.lower_expr(&mut hir, id).is_err());
    }

    #[test]
    fn index_is_first_class() {
        let out = dump("void f(int *p) { p[2]; }");
        assert!(out.contains("index"), "got: {out}");
        assert!(!out.contains("binary `+`"), "index must not desugar: {out}");
    }

    #[test]
    fn compound_assignment_is_first_class() {
        let out = dump("void f(int x) { x += 5; }");
        assert!(out.contains("assign `+=`"), "got: {out}");
    }

    #[test]
    fn operator_mapping_tables_cover_every_arm() {
        for (c, hir) in [
            (CBinaryOp::Mul, BinaryOp::Mul),
            (CBinaryOp::Div, BinaryOp::Div),
            (CBinaryOp::Rem, BinaryOp::Rem),
            (CBinaryOp::Add, BinaryOp::Add),
            (CBinaryOp::Sub, BinaryOp::Sub),
            (CBinaryOp::Shl, BinaryOp::Shl),
            (CBinaryOp::Shr, BinaryOp::Shr),
            (CBinaryOp::Lt, BinaryOp::Lt),
            (CBinaryOp::Gt, BinaryOp::Gt),
            (CBinaryOp::Le, BinaryOp::Le),
            (CBinaryOp::Ge, BinaryOp::Ge),
            (CBinaryOp::Eq, BinaryOp::Eq),
            (CBinaryOp::Ne, BinaryOp::Ne),
            (CBinaryOp::BitAnd, BinaryOp::BitAnd),
            (CBinaryOp::BitXor, BinaryOp::BitXor),
            (CBinaryOp::BitOr, BinaryOp::BitOr),
            (CBinaryOp::LogicalAnd, BinaryOp::LogicalAnd),
            (CBinaryOp::LogicalOr, BinaryOp::LogicalOr),
        ] {
            assert_eq!(map_binary_op(c), hir);
        }

        for (c, hir) in [
            (CUnaryOp::Plus, UnaryOp::Plus),
            (CUnaryOp::Neg, UnaryOp::Neg),
            (CUnaryOp::Not, UnaryOp::Not),
            (CUnaryOp::BitNot, UnaryOp::BitNot),
            (CUnaryOp::AddressOf, UnaryOp::AddressOf),
            (CUnaryOp::Deref, UnaryOp::Deref),
            (CUnaryOp::PreInc, UnaryOp::PreInc),
            (CUnaryOp::PreDec, UnaryOp::PreDec),
        ] {
            assert_eq!(map_unary_op(c), hir);
        }

        assert_eq!(compound_op(AssignOp::Assign), None);
        for (c, hir) in [
            (AssignOp::Mul, BinaryOp::Mul),
            (AssignOp::Div, BinaryOp::Div),
            (AssignOp::Rem, BinaryOp::Rem),
            (AssignOp::Add, BinaryOp::Add),
            (AssignOp::Sub, BinaryOp::Sub),
            (AssignOp::Shl, BinaryOp::Shl),
            (AssignOp::Shr, BinaryOp::Shr),
            (AssignOp::And, BinaryOp::BitAnd),
            (AssignOp::Xor, BinaryOp::BitXor),
            (AssignOp::Or, BinaryOp::BitOr),
        ] {
            assert_eq!(compound_op(c), Some(hir));
        }
    }

    #[test]
    fn post_increment_is_first_class() {
        let out = dump("void f(int x) { x++; }");
        assert!(out.contains("postfix `++`"), "got: {out}");
    }

    #[test]
    fn char_float_and_string_literals_lower_as_first_class_nodes() {
        let out = dump("void f(void) { char c = 'x'; double d = 1.5; char *s = \"hi\"; }");
        assert!(out.contains("char 120"), "got: {out}");
        assert!(out.contains("float 1.5"), "got: {out}");
        assert!(out.contains("string \"hi\""), "got: {out}");
    }

    #[test]
    fn pre_increment_is_first_class() {
        let out = dump("void f(int x) { ++x; }");
        assert!(out.contains("unary `++`"), "got: {out}");
    }

    #[test]
    fn sizeof_type_lowers_without_error() {
        let out = dump("void f(void) { int x; x = sizeof(int); }");
        assert!(out.contains("sizeof-type i32"), "got: {out}");
    }

    #[test]
    fn sizeof_expr_lowers_without_error() {
        let out = dump("void f(int x) { x = sizeof x; }");
        assert!(out.contains("sizeof-expr"), "got: {out}");
    }

    #[test]
    fn c23_constants_alignof_and_generic_lower() {
        let out = dump(
            "int f(int c) { int a = true; int b = false; void *p = nullptr; \
             return alignof c + _Alignof(int) + _Generic(c, int: a, default: b); }",
        );
        assert!(out.contains("var a: i32"), "got: {out}");
        assert!(out.contains("bool true"), "got: {out}");
        assert!(out.contains("var b: i32"), "got: {out}");
        assert!(out.contains("bool false"), "got: {out}");
        assert!(out.contains("var p: *void"), "got: {out}");
        assert!(out.contains("nullptr"), "got: {out}");
        assert!(out.contains("alignof-expr"), "got: {out}");
        assert!(out.contains("alignof-type i32"), "got: {out}");
        assert!(out.contains("generic-selection selected 0"), "got: {out}");
    }

    #[test]
    fn generic_selection_uses_controlling_expression_type() {
        let out = dump("int x = _Generic(0, default: 2, int: 1);");
        assert!(out.contains("generic-selection selected 1"), "got: {out}");
        assert!(out.contains("association 0 default"), "got: {out}");
        assert!(out.contains("association 1 i32"), "got: {out}");
    }

    #[test]
    fn generic_selection_uses_parameter_type_context() {
        let out =
            dump("int f(int c) { int a = 1; int b = 2; return _Generic(c, int: a, default: b); }");
        assert!(out.contains("name `a`"), "got: {out}");
    }

    #[test]
    fn generic_selection_distinguishes_pointer_targets() {
        let out = dump(
            "int f(int *ip, float *fp) { return _Generic(fp, int *: 1, float *: 2, default: 3); }",
        );
        assert!(out.contains("generic-selection selected 1"), "got: {out}");
        assert!(out.contains("association 0 *i32"), "got: {out}");
        assert!(out.contains("association 1 *f32"), "got: {out}");
    }

    #[test]
    fn generic_selection_preserves_address_of_array_type() {
        let out = dump(
            "int f(void) { int a[3]; return _Generic(&a, int (*)[3]: 1, int **: 2, default: 3); }",
        );
        assert!(out.contains("generic-selection selected 0"), "got: {out}");
        assert!(out.contains("association 0 *[i32; 3]"), "got: {out}");
        assert!(out.contains("association 1 **i32"), "got: {out}");
    }

    #[test]
    fn generic_selection_preserves_address_of_function_type() {
        let out =
            dump("int g(void); int f(void) { return _Generic(&g, int (*)(void): 1, default: 2); }");
        assert!(out.contains("generic-selection selected 0"), "got: {out}");
        assert!(out.contains("association 0 *fn() -> i32"), "got: {out}");
    }

    #[test]
    fn generic_selection_uses_arithmetic_conversions_and_typedef_compatibility() {
        let out = dump(
            "typedef int I; int f(I x) { return _Generic(1.0 + 2.0, double: 1, int: 2, default: 3) + _Generic(x, int: 4, default: 5); }",
        );
        assert_eq!(
            out.matches("generic-selection selected 0").count(),
            2,
            "got: {out}"
        );
        assert!(out.contains("association 0 f64"), "got: {out}");
        assert!(out.contains("association 0 i32"), "got: {out}");
    }

    #[test]
    fn generic_selection_reports_unmatched_and_unknown_controlling_types() {
        fn float_type_name() -> TypeName {
            TypeName {
                specifiers: DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Float],
                    ..DeclSpecifiers::default()
                },
                declarator: Declarator::default(),
            }
        }

        let mut ast = CAst::new();
        let zero = ast.intern("0").unwrap();
        let one = ast.intern("1").unwrap();
        let two = ast.intern("2").unwrap();
        let controlling = ast.alloc(CNode::IntLiteral(zero), span()).unwrap();
        let selected = ast.alloc(CNode::IntLiteral(one), span()).unwrap();
        let default = ast.alloc(CNode::IntLiteral(two), span()).unwrap();
        let empty_init = ast.alloc(CNode::InitList(Vec::new()), span()).unwrap();
        let unknown = ast
            .alloc(
                CNode::CompoundLiteral {
                    type_name: int_type_name(),
                    init: empty_init,
                },
                span(),
            )
            .unwrap();

        let known_default = ast
            .alloc(
                CNode::GenericSelection {
                    controlling,
                    associations: vec![
                        GenericAssociation {
                            type_name: Some(float_type_name()),
                            expr: selected,
                        },
                        GenericAssociation {
                            type_name: None,
                            expr: default,
                        },
                    ],
                },
                span(),
            )
            .unwrap();
        let known_missing = ast
            .alloc(
                CNode::GenericSelection {
                    controlling,
                    associations: vec![GenericAssociation {
                        type_name: Some(float_type_name()),
                        expr: selected,
                    }],
                },
                span(),
            )
            .unwrap();
        let unknown_default = ast
            .alloc(
                CNode::GenericSelection {
                    controlling: unknown,
                    associations: vec![GenericAssociation {
                        type_name: None,
                        expr: default,
                    }],
                },
                span(),
            )
            .unwrap();
        let unknown_missing = ast
            .alloc(
                CNode::GenericSelection {
                    controlling: unknown,
                    associations: vec![GenericAssociation {
                        type_name: Some(float_type_name()),
                        expr: selected,
                    }],
                },
                span(),
            )
            .unwrap();

        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let lowered = lowering.lower_expr(&mut hir, known_default).unwrap();
        assert_eq!(
            hir.dump(lowered).lines().next(),
            Some("generic-selection selected 1")
        );

        let lowered = lowering.lower_expr(&mut hir, known_missing).unwrap();
        assert_eq!(hir.dump(lowered).lines().next(), Some("generic-selection"));
        assert_eq!(lowering.diagnostics.len(), 1);

        let lowered = lowering.lower_expr(&mut hir, unknown_default).unwrap();
        assert_eq!(
            hir.dump(lowered).lines().next(),
            Some("generic-selection selected 0")
        );

        let lowered = lowering.lower_expr(&mut hir, unknown_missing).unwrap();
        assert_eq!(hir.dump(lowered).lines().next(), Some("generic-selection"));
        assert!(hir.is_generic_tentative(lowered));
        assert_eq!(lowering.diagnostics.len(), 1);
    }

    #[test]
    fn ternary_lowers_faithfully() {
        let out = dump("void f(int x) { x = x ? 1 : 2; }");
        assert!(out.contains("ternary"), "got: {out}");
    }

    #[test]
    fn comma_lowers_faithfully() {
        let out = dump("void f(int x) { x = (1, 2); }");
        assert!(out.contains("comma"), "got: {out}");
    }

    #[test]
    fn member_access_lowers_faithfully() {
        let out = dump("struct S { int a; }; void f(struct S *s) { s->a; (*s).a; }");
        assert!(out.contains("member ->a"), "got: {out}");
        assert!(out.contains("member .a"), "got: {out}");
    }

    #[test]
    fn cast_lowers_faithfully() {
        let out = dump("void f(int x) { x = (int)3; }");
        assert!(out.contains("cast i32"), "got: {out}");
    }

    #[test]
    fn compound_literal_lowers() {
        let out = dump("struct P { int x; }; void f(void) { struct P q; q = (struct P){ 7 }; }");
        assert!(out.contains("compound-literal struct P"), "got: {out}");
        assert!(out.contains("init-list"), "got: {out}");
    }

    #[test]
    fn brace_initializer_expression_is_rejected() {
        let mut ast = CAst::new();
        let value_sym = ast.intern("7").unwrap();
        let value = ast.alloc(CNode::IntLiteral(value_sym), span()).unwrap();
        let non_empty = ast
            .alloc(
                CNode::InitList(vec![InitItem {
                    designators: Vec::new(),
                    value,
                }]),
                span(),
            )
            .unwrap();
        let empty = ast.alloc(CNode::InitList(Vec::new()), span()).unwrap();
        let fallback = ast
            .alloc(CNode::TranslationUnit(Vec::new()), span())
            .unwrap();

        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        assert!(lowering.lower_expr(&mut hir, non_empty).is_err());
        assert!(lowering.lower_expr(&mut hir, empty).is_err());
        assert!(lowering.lower_expr(&mut hir, fallback).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table covers expression lowering error propagation arms"
    )]
    fn expression_lowering_propagates_child_errors() {
        assert_lower_expr_err(|ast| ast.alloc(CNode::Ident(Symbol::default()), span()).unwrap());
        assert_lower_expr_err(|ast| {
            ast.alloc(CNode::IntLiteral(Symbol::default()), span())
                .unwrap()
        });
        assert_lower_expr_err(|ast| {
            ast.alloc(
                CNode::CharLiteral {
                    value: Symbol::default(),
                    encoding: stratum_c_ast::CharEncoding::Narrow,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            ast.alloc(CNode::FloatLiteral(Symbol::default()), span())
                .unwrap()
        });
        assert_lower_expr_err(|ast| {
            ast.alloc(CNode::StringLiteral(Symbol::default()), span())
                .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let lhs = invalid_expr(ast);
            let rhs = valid_expr(ast);
            ast.alloc(
                CNode::Binary {
                    op: CBinaryOp::Add,
                    lhs,
                    rhs,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let lhs = valid_expr(ast);
            let rhs = invalid_expr(ast);
            ast.alloc(
                CNode::Binary {
                    op: CBinaryOp::Add,
                    lhs,
                    rhs,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let operand = invalid_expr(ast);
            ast.alloc(
                CNode::Unary {
                    op: CUnaryOp::Neg,
                    operand,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let operand = invalid_expr(ast);
            ast.alloc(
                CNode::Postfix {
                    op: CPostfixOp::PostInc,
                    operand,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let target = invalid_expr(ast);
            let value = valid_expr(ast);
            ast.alloc(
                CNode::Assign {
                    op: AssignOp::Assign,
                    target,
                    value,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let target = valid_expr(ast);
            let value = invalid_expr(ast);
            ast.alloc(
                CNode::Assign {
                    op: AssignOp::Assign,
                    target,
                    value,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let cond = invalid_expr(ast);
            let then_expr = valid_expr(ast);
            let else_expr = valid_expr(ast);
            ast.alloc(
                CNode::Conditional {
                    cond,
                    then_expr,
                    else_expr,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let cond = valid_expr(ast);
            let then_expr = invalid_expr(ast);
            let else_expr = valid_expr(ast);
            ast.alloc(
                CNode::Conditional {
                    cond,
                    then_expr,
                    else_expr,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let cond = valid_expr(ast);
            let then_expr = valid_expr(ast);
            let else_expr = invalid_expr(ast);
            ast.alloc(
                CNode::Conditional {
                    cond,
                    then_expr,
                    else_expr,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let lhs = invalid_expr(ast);
            let rhs = valid_expr(ast);
            ast.alloc(CNode::Comma { lhs, rhs }, span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            let lhs = valid_expr(ast);
            let rhs = invalid_expr(ast);
            ast.alloc(CNode::Comma { lhs, rhs }, span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            let callee = invalid_expr(ast);
            ast.alloc(
                CNode::Call {
                    callee,
                    args: Vec::new(),
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let callee = valid_expr(ast);
            let arg = invalid_expr(ast);
            ast.alloc(
                CNode::Call {
                    callee,
                    args: vec![arg],
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let base = invalid_expr(ast);
            ast.alloc(
                CNode::Member {
                    base,
                    field: Symbol::default(),
                    arrow: false,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let base = valid_expr(ast);
            ast.alloc(
                CNode::Member {
                    base,
                    field: Symbol::default(),
                    arrow: false,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let base = invalid_expr(ast);
            let index = valid_expr(ast);
            ast.alloc(CNode::Index { base, index }, span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            let base = valid_expr(ast);
            let index = invalid_expr(ast);
            ast.alloc(CNode::Index { base, index }, span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            let expr = valid_expr(ast);
            ast.alloc(
                CNode::Cast {
                    type_name: invalid_type_name(),
                    expr,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let expr = invalid_expr(ast);
            ast.alloc(
                CNode::Cast {
                    type_name: int_type_name(),
                    expr,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let operand = invalid_expr(ast);
            ast.alloc(CNode::SizeofExpr(operand), span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            ast.alloc(CNode::SizeofType(invalid_type_name()), span())
                .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let operand = invalid_expr(ast);
            ast.alloc(CNode::AlignofExpr(operand), span()).unwrap()
        });
        assert_lower_expr_err(|ast| {
            ast.alloc(CNode::AlignofType(invalid_type_name()), span())
                .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let controlling = invalid_expr(ast);
            let expr = valid_expr(ast);
            ast.alloc(
                CNode::GenericSelection {
                    controlling,
                    associations: vec![GenericAssociation {
                        type_name: None,
                        expr,
                    }],
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let controlling = valid_expr(ast);
            let expr = valid_expr(ast);
            ast.alloc(
                CNode::GenericSelection {
                    controlling,
                    associations: vec![GenericAssociation {
                        type_name: Some(invalid_type_name()),
                        expr,
                    }],
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let controlling = valid_expr(ast);
            let expr = invalid_expr(ast);
            ast.alloc(
                CNode::GenericSelection {
                    controlling,
                    associations: vec![GenericAssociation {
                        type_name: None,
                        expr,
                    }],
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let init = valid_expr(ast);
            ast.alloc(
                CNode::CompoundLiteral {
                    type_name: invalid_type_name(),
                    init,
                },
                span(),
            )
            .unwrap()
        });
        assert_lower_expr_err(|ast| {
            let init = invalid_expr(ast);
            ast.alloc(
                CNode::CompoundLiteral {
                    type_name: int_type_name(),
                    init,
                },
                span(),
            )
            .unwrap()
        });
    }

    #[test]
    fn generic_ptrdiff_and_size_rank_follow_data_model() {
        use crate::lower::{CDataModel, lower_with_data_model};
        use crate::test_utils::build;

        // LLP64: ptrdiff_t is long long, size_t is unsigned long long.
        let llp64_default =
            build("int f(int *p) { return _Generic(p - p, long long: 1, default: 2); }");
        let res = lower_with_data_model(&llp64_default, CDataModel::llp64()).unwrap();
        assert!(!res.has_errors(), "{:?}", res.diagnostics);
        assert!(
            res.hir.dump_root().contains("generic-selection selected 0"),
            "LLP64 p-p must select long long (0), got:\n{}",
            res.hir.dump_root()
        );
        assert_eq!(
            res.hir.size_type_rank(),
            Some(stratum_hir::IntRank::LongLong)
        );

        let llp64_no_default = build("int f(int *p) { return _Generic(p - p, long long: 1); }");
        let res_nd = lower_with_data_model(&llp64_no_default, CDataModel::llp64()).unwrap();
        assert!(!res_nd.has_errors(), "{:?}", res_nd.diagnostics);
        assert!(
            res_nd
                .hir
                .dump_root()
                .contains("generic-selection selected 0"),
            "LLP64 p-p without default must select long long (0), got:\n{}",
            res_nd.hir.dump_root()
        );

        // LP64: size_t is unsigned long, ptrdiff_t is long (independent of association order).
        let lp64_sz = build(
            "int f(void) { return _Generic(sizeof(int), unsigned long long: 1, unsigned long: 2, default: 3); }",
        );
        let res_lp64 = lower_with_data_model(&lp64_sz, CDataModel::lp64()).unwrap();
        assert!(!res_lp64.has_errors(), "{:?}", res_lp64.diagnostics);
        assert!(
            res_lp64
                .hir
                .dump_root()
                .contains("generic-selection selected 1"),
            "LP64 sizeof must select unsigned long (1), got:\n{}",
            res_lp64.hir.dump_root()
        );
        assert_eq!(
            res_lp64.hir.size_type_rank(),
            Some(stratum_hir::IntRank::Long)
        );

        // ILP32 & AVR16: ptrdiff_t is int.
        for dm in [CDataModel::ilp32(), CDataModel::avr16()] {
            let ast = build("int f(int *p) { return _Generic(p - p, int: 1, default: 2); }");
            let r = lower_with_data_model(&ast, dm).unwrap();
            assert!(!r.has_errors(), "{:?}", r.diagnostics);
            assert!(
                r.hir.dump_root().contains("generic-selection selected 0"),
                "{dm:?} p-p must select int (0), got:\n{}",
                r.hir.dump_root()
            );
            assert_eq!(r.hir.size_type_rank(), Some(stratum_hir::IntRank::Int));
        }
    }

    #[test]
    fn generic_selection_handles_typedefs_deref_quals_array_len_promotions_and_uncertain_assocs() {
        use crate::lower::{CDataModel, lower_with_data_model};
        use crate::test_utils::build;

        // 1. Typedef aliases with qualifiers & array/function adjustment.
        let ast1 = build(
            "typedef const int CInt; \
             typedef int Arr[4]; \
             typedef int Fn(int); \
             int f(const Arr a, Fn *fp) { \
                 CInt x = 0; \
                 return _Generic(x, int: 1, default: 2) \
                      + _Generic(a, const int *: 1, int *: 2, default: 3) \
                      + _Generic(&*a, const int *: 1, default: 2) \
                      + _Generic(fp, int (*)(const int): 1, default: 2); \
             }",
        );
        let r1 = lower_with_data_model(&ast1, CDataModel::lp64()).unwrap();
        assert!(!r1.has_errors(), "{:?}", r1.diagnostics);
        let dump1 = r1.hir.dump_root();
        assert_eq!(
            dump1.matches("generic-selection selected 0").count(),
            4,
            "expected all 4 generic selections to pick index 0:\n{dump1}"
        );

        // 2. &*p preserves pointee qualifiers and does not decay arrays.
        let ast2 = build(
            "int f(const int *p, int (*pa)[3]) { \
                 return _Generic(&*p, const int *: 1, int *: 2, default: 3) \
                      + _Generic(&*pa, int (*)[3]: 1, int **: 2, default: 3); \
             }",
        );
        let r2 = lower_with_data_model(&ast2, CDataModel::lp64()).unwrap();
        assert!(!r2.has_errors(), "{:?}", r2.diagnostics);
        let dump2 = r2.hir.dump_root();
        assert_eq!(
            dump2.matches("generic-selection selected 0").count(),
            2,
            "expected &*p and &*pa to select 0:\n{dump2}"
        );

        // 3. Unary + / - / ~ promote narrow integers to int.
        let ast3 = build(
            "int f(signed char c, unsigned short s) { \
                 return _Generic(+c, int: 1, signed char: 2, default: 3) \
                      + _Generic(-c, int: 1, signed char: 2, default: 3) \
                      + _Generic(~s, int: 1, unsigned short: 2, default: 3); \
             }",
        );
        let r3 = lower_with_data_model(&ast3, CDataModel::lp64()).unwrap();
        assert!(!r3.has_errors(), "{:?}", r3.diagnostics);
        let dump3 = r3.hir.dump_root();
        assert_eq!(
            dump3.matches("generic-selection selected 0").count(),
            3,
            "expected unary + / - / ~ to promote to int:\n{dump3}"
        );

        // 4. Pointer-to-array distinguishes array lengths & defers non-literal bounds / uncertain assocs.
        let ast4 = build(
            "int f(int (*p)[3]) { \
                 return _Generic(p, int (*)[2]: 1, int (*)[3]: 2, default: 3); \
             }",
        );
        let r4 = lower_with_data_model(&ast4, CDataModel::lp64()).unwrap();
        assert!(!r4.has_errors(), "{:?}", r4.diagnostics);
        assert!(
            r4.hir.dump_root().contains("generic-selection selected 1"),
            "expected int(*)[3] to match index 1, got:\n{}",
            r4.hir.dump_root()
        );

        // 5. Uncertain association type (e.g. non-literal constant array bound) defers
        //    rather than falsely falling back to default, while unsupported C23/C99 types
        //    (`typeof`, `_BitInt`, `_Complex`) emit explicit diagnostics instead of silently
        //    mislowering.
        let ast5 = build(
            "int f(int (*p)[2]) { \
                 return _Generic(p, int (*)[1 + 1]: 1, default: 2); \
             }",
        );
        let r5 = lower_with_data_model(&ast5, CDataModel::lp64()).unwrap();
        assert!(!r5.has_errors(), "{:?}", r5.diagnostics);
        let dump5 = r5.hir.dump_root();
        assert!(
            !dump5.contains("generic-selection selected 1"),
            "must defer uncertain associations rather than prematurely choosing default:\n{dump5}"
        );
        for unsupported in [
            "int f(int x) { return _Generic(x, typeof(x): 1, default: 2); }",
            "int f(int x) { return _Generic(x, _BitInt(8): 1, default: 2); }",
            "int f(int x) { return _Generic(x, double _Complex: 1, default: 2); }",
        ] {
            let ast_u = build(unsupported);
            let r_u = lower_with_data_model(&ast_u, CDataModel::lp64()).unwrap();
            assert!(
                r_u.has_errors(),
                "unsupported type specifier must emit diagnostic: {unsupported}"
            );
        }
    }

    #[test]
    fn char_encodings_invalid_float_unknown_operands_and_uncertain_sole_default() {
        use crate::lower::lower;
        use crate::test_utils::build;

        let out = dump(
            "int f(void) { \
                int a = u8'a'; \
                int b = u'b'; \
                int c = U'c'; \
                return a + b + c; \
            }",
        );
        assert!(out.contains("char u897"), "got: {out}");
        assert!(out.contains("char u98"), "got: {out}");
        assert!(out.contains("char U99"), "got: {out}");

        // Invalid floating literal emits a diagnostic.
        let mut ast = CAst::new();
        let bad_float = ast.intern("1.0e").unwrap();
        let float_node = ast.alloc(CNode::FloatLiteral(bad_float), span()).unwrap();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let _ = lowering.lower_expr(&mut hir, float_node).unwrap();
        assert_eq!(lowering.diagnostics.len(), 1);

        // Expressions with undeclared operands exercise `None` type paths in incomplete checks.
        let ast_unk = build(
            "void f(int x, int *p) { \
                undecl += 1; \
                x = undecl; \
                (void)(undecl ? 1 : 2); \
                (void)(1 ? undecl : 2); \
                (void)(1 ? 2 : undecl); \
                undecl(1); \
                f(undecl, p); \
                (void)undecl[0]; \
                (void)p[undecl]; \
            }",
        );
        let res_unk = lower(&ast_unk).unwrap();
        assert!(!res_unk.has_errors(), "{:?}", res_unk.diagnostics);

        // Uncertain controlling type with sole `default` association selects index 0.
        let out_gen =
            dump("struct S { int x; }; int f(struct S s) { return _Generic(s, default: 7); }");
        assert!(
            out_gen.contains("generic-selection selected 0"),
            "got: {out_gen}"
        );
    }
}

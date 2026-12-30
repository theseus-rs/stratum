//! Type lowering: C declaration specifiers and declarators into [`HirType`]s.

use crate::alloc_prelude::*;
use crate::lower::CLowering;
use stratum_c_ast::{
    AlignmentSpecifier, DeclSpecifiers, Derivation, TypeQualifier, TypeSpecifier, TypeofOperand,
};
use stratum_diagnostics::Span;
use stratum_hir::{
    FloatRank, HirContext, HirNodeId, HirType, HirTypeId, IntRank, IntWidth, Qualifiers, TagKind,
};

enum LoweredDerivation {
    Pointer(Qualifiers),
    Array {
        length: Option<u64>,
        len_expr: Option<HirNodeId>,
    },
    Function {
        params: Vec<HirTypeId>,
        param_hoisted: Vec<(usize, Vec<HirNodeId>)>,
        param_names: Vec<(usize, stratum_arena::Symbol)>,
        variadic: bool,
        has_prototype: bool,
    },
}

impl CLowering<'_> {
    /// Lowers a base specifier set plus a derivation chain into a HIR type id.
    ///
    /// Derivations are stored innermost-first, so they are folded in reverse to wrap the base
    /// type from the inside out (e.g. `int *a[3]` becomes `Array(Pointer(Int))`).
    pub(crate) fn lower_type(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        derivations: &[Derivation],
    ) -> crate::error::Result<HirTypeId> {
        let base = self.lower_base_type(cx, specifiers, true)?;
        self.apply_derivations(cx, base, derivations)
    }

    pub(crate) fn lower_tag_base_type(
        cx: &mut HirContext,
        kind: TagKind,
        name: stratum_arena::Symbol,
        qualifiers: &[TypeQualifier],
    ) -> crate::error::Result<HirTypeId> {
        let raw = cx.alloc_type(HirType::Tag {
            kind,
            name: Some(name),
        })?;
        Self::wrap_qualifiers(cx, raw, qualifiers_from(qualifiers))
    }

    pub(crate) fn lower_base_type_after_aggregate_defs(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
    ) -> crate::error::Result<HirTypeId> {
        self.lower_base_type(cx, specifiers, false)
    }

    pub(crate) fn apply_derivations(
        &mut self,
        cx: &mut HirContext,
        mut current: HirTypeId,
        derivations: &[Derivation],
    ) -> crate::error::Result<HirTypeId> {
        let array_directly_wraps_base = derivations
            .iter()
            .rev()
            .take_while(|d| !matches!(d, Derivation::Pointer { .. } | Derivation::Function { .. }))
            .any(|d| matches!(d, Derivation::Array { .. }));
        if array_directly_wraps_base {
            self.record_incomplete_hir_array_element_if_needed(cx, current, self.current_span);
        }
        // Lower side-effecting derivation payloads (`Array::size` expressions and
        // `Function::params` lists) in left-to-right lexical source order before folding
        // `HirType` wrappers inside-out (ISO C11 §6.2.1p7).
        let mut lowered = Vec::with_capacity(derivations.len());
        for derivation in derivations {
            lowered.push(self.lower_derivation_payload(cx, derivation)?);
        }
        for payload in lowered.into_iter().rev() {
            current = Self::wrap_lowered_derivation(cx, current, payload)?;
        }
        Ok(current)
    }

    fn lower_derivation_payload(
        &mut self,
        cx: &mut HirContext,
        derivation: &Derivation,
    ) -> crate::error::Result<LoweredDerivation> {
        match derivation {
            Derivation::Pointer { qualifiers } => {
                Ok(LoweredDerivation::Pointer(qualifiers_from(qualifiers)))
            }
            Derivation::Array { size } => {
                let (length, len_expr) = match size {
                    Some(s) => match self.const_array_len(*s)? {
                        Some(n) => (Some(n), None),
                        None => (None, Some(self.lower_expr(cx, *s)?)),
                    },
                    None => (None, None),
                };
                Ok(LoweredDerivation::Array { length, len_expr })
            }
            Derivation::Function {
                params,
                variadic,
                has_prototype,
            } => {
                let params = params.clone();
                self.push_scope();
                self.param_scope_depth += 1;
                let lowered_params = (|| {
                    let mut param_types = Vec::with_capacity(params.len());
                    let mut param_hoisted = Vec::new();
                    let mut param_names = Vec::new();
                    for (idx, param) in params.iter().enumerate() {
                        self.validate_param_specifiers(&param.specifiers, self.current_span);
                        self.push_hoist_frame();
                        let param_ty_res =
                            self.lower_type(cx, &param.specifiers, &param.declarator.derivations);
                        let hoisted = self.pop_hoist_frame_preserving_reqs();
                        let param_ty = param_ty_res?;
                        if !hoisted.is_empty() {
                            param_hoisted.push((idx, hoisted));
                        }
                        if let Some(n) = param.declarator.name {
                            let hir_name = self.declare_in_place_value(cx, n)?;
                            param_names.push((idx, hir_name));
                        }
                        self.define_param_generic_type(param);
                        param_types.push(param_ty);
                    }
                    Ok::<_, crate::error::Error>((param_types, param_hoisted, param_names))
                })();
                self.param_scope_depth -= 1;
                self.pop_scope();
                let (params, param_hoisted, param_names) = lowered_params?;
                Ok(LoweredDerivation::Function {
                    params,
                    param_hoisted,
                    param_names,
                    variadic: *variadic,
                    has_prototype: *has_prototype,
                })
            }
        }
    }

    fn wrap_lowered_derivation(
        cx: &mut HirContext,
        inner: HirTypeId,
        payload: LoweredDerivation,
    ) -> crate::error::Result<HirTypeId> {
        match payload {
            LoweredDerivation::Pointer(qualifiers) => {
                let pointer = cx.alloc_type(HirType::Pointer(inner))?;
                Self::wrap_qualifiers(cx, pointer, qualifiers)
            }
            LoweredDerivation::Array { length, len_expr } => {
                let arr_id = cx
                    .alloc_type(HirType::Array {
                        element: inner,
                        length,
                    })
                    .map_err(crate::error::Error::from)?;
                if let Some(expr) = len_expr {
                    cx.set_array_length_expr(arr_id, expr);
                }
                Ok(arr_id)
            }
            LoweredDerivation::Function {
                params,
                param_hoisted,
                param_names,
                variadic,
                has_prototype,
            } => {
                let fn_id = cx
                    .alloc_type(HirType::Function {
                        params,
                        ret: inner,
                        variadic,
                    })
                    .map_err(crate::error::Error::from)?;
                for (idx, hoisted) in param_hoisted {
                    cx.set_func_type_param_hoisted(fn_id, idx, hoisted);
                }
                for (idx, hir_name) in param_names {
                    cx.set_func_type_param_name(fn_id, idx, hir_name);
                }
                if !has_prototype {
                    cx.mark_unprototyped_func_type(fn_id);
                }
                Ok(fn_id)
            }
        }
    }

    /// Validates `specifiers.type_specifiers` against ISO C §6.7.2p2 (plus Annex G `_Imaginary`),
    /// validates any nested `_Alignas(type-name)` specifier-qualifier lists, and rejects
    /// `_Alignas`/`alignas` alignment specifiers until HIR represents explicit alignments.
    ///
    /// Returns `true` iff `specifiers.type_specifiers` is a valid non-empty ISO C multiset.
    pub(crate) fn validate_type_specifiers(
        &mut self,
        specifiers: &DeclSpecifiers,
        span: Span,
    ) -> bool {
        if !specifiers.alignments.is_empty() {
            for align in &specifiers.alignments {
                if let AlignmentSpecifier::Type(type_name) = align {
                    self.validate_specifier_qualifier_list(
                        &type_name.specifiers,
                        span,
                        "type name",
                    );
                    let _ = self.validate_type_specifiers(&type_name.specifiers, span);
                }
            }
            self.error(
                span,
                "lowering `_Alignas`/`alignas` to HIR is not yet supported",
            );
        }
        if let Err(msg) = check_type_specifier_combination(&specifiers.type_specifiers) {
            self.error(span, msg);
            false
        } else {
            true
        }
    }

    pub(crate) fn validate_atomic_type_name(
        &mut self,
        cx: &HirContext,
        inner: HirTypeId,
        span: Span,
    ) {
        match *cx.ty(inner) {
            HirType::Array { .. } => {
                self.error(
                    span,
                    "`_Atomic` type specifier cannot be applied to an array type",
                );
            }
            HirType::Function { .. } => {
                self.error(
                    span,
                    "`_Atomic` type specifier cannot be applied to a function type",
                );
            }
            HirType::Qualified { qualifiers, .. } => {
                if qualifiers.is_atomic {
                    self.error(
                        span,
                        "`_Atomic` type specifier cannot be applied to an atomic type",
                    );
                } else if !qualifiers.is_empty() {
                    self.error(
                        span,
                        "`_Atomic` type specifier cannot be applied to a qualified type",
                    );
                }
            }
            _ => {}
        }
    }

    fn lower_base_type(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        hoist_inline: bool,
    ) -> crate::error::Result<HirTypeId> {
        let specs_valid = self.validate_type_specifiers(specifiers, self.current_span);
        // `_Atomic(type-name)` preserves the inner type's recorded integer rank and derivations,
        // validates ISO C11/C23 §6.7.2.4p3 constraints, and marks the atomic specifier node for
        // HIR semantic checking through typedefs/`typeof`.
        for spec in &specifiers.type_specifiers {
            if let TypeSpecifier::Atomic(type_name) = spec {
                self.validate_specifier_qualifier_list(
                    &type_name.specifiers,
                    self.current_span,
                    "type name",
                );
                let inner =
                    self.lower_type(cx, &type_name.specifiers, &type_name.declarator.derivations)?;
                self.validate_atomic_type_name(cx, inner, self.current_span);
                let atomic_id = cx.alloc_type(HirType::Qualified {
                    inner,
                    qualifiers: Qualifiers {
                        is_atomic: true,
                        ..Qualifiers::default()
                    },
                })?;
                cx.mark_atomic_specifier_type(atomic_id);
                let outer_quals = qualifiers_from(&specifiers.qualifiers);
                if outer_quals.is_empty() {
                    return Ok(atomic_id);
                }
                return cx
                    .alloc_type(HirType::Qualified {
                        inner: atomic_id,
                        qualifiers: outer_quals,
                    })
                    .map_err(crate::error::Error::from);
            }
        }
        let (ty, inline_def) = self.base_hir_type(cx, specifiers, hoist_inline, specs_valid)?;
        let int_rank = matches!(ty, HirType::Int { .. })
            .then(|| Self::integer_rank_for_specs(&specifiers.type_specifiers));
        let float_rank = matches!(ty, HirType::Float { .. })
            .then(|| Self::float_rank_for_specs(&specifiers.type_specifiers));
        let id = cx.alloc_type(ty)?;
        if let Some(def_node) = inline_def {
            cx.set_inline_type_def(id, def_node);
        }
        if let Some(rank) = int_rank {
            cx.set_int_type_rank(id, rank);
        }
        if let Some(rank) = float_rank {
            cx.set_float_type_rank(id, rank);
        }
        Self::wrap_qualifiers(cx, id, qualifiers_from(&specifiers.qualifiers))
    }

    fn float_rank_for_specs(specs: &[TypeSpecifier]) -> FloatRank {
        if specs.contains(&TypeSpecifier::Decimal128) {
            FloatRank::Decimal128
        } else if specs.contains(&TypeSpecifier::Decimal64) {
            FloatRank::Decimal64
        } else if specs.contains(&TypeSpecifier::Decimal32) {
            FloatRank::Decimal32
        } else if specs.contains(&TypeSpecifier::Double) {
            if specs.contains(&TypeSpecifier::Long) {
                FloatRank::LongDouble
            } else {
                FloatRank::Double
            }
        } else {
            FloatRank::Float
        }
    }

    fn integer_rank_for_specs(specs: &[TypeSpecifier]) -> IntRank {
        if specs.contains(&TypeSpecifier::Char) {
            return if specs.contains(&TypeSpecifier::Signed)
                || specs.contains(&TypeSpecifier::Unsigned)
            {
                IntRank::Char
            } else {
                IntRank::PlainChar
            };
        }
        let longs = specs
            .iter()
            .filter(|s| matches!(s, TypeSpecifier::Long))
            .count();
        if longs >= 2 {
            IntRank::LongLong
        } else if longs == 1 {
            IntRank::Long
        } else if specs.contains(&TypeSpecifier::Short) {
            IntRank::Short
        } else {
            IntRank::Int
        }
    }

    pub(crate) fn check_unsupported_type_specifiers(
        &mut self,
        specifiers: &DeclSpecifiers,
        span: Span,
    ) {
        for spec in &specifiers.type_specifiers {
            match spec {
                TypeSpecifier::Complex => {
                    self.error(
                        span,
                        "lowering `_Complex` types to HIR is not yet supported",
                    );
                }
                TypeSpecifier::Imaginary => {
                    self.error(
                        span,
                        "lowering `_Imaginary` types to HIR is not yet supported",
                    );
                }
                TypeSpecifier::BitInt(_) => {
                    self.error(span, "lowering `_BitInt` types to HIR is not yet supported");
                }
                TypeSpecifier::Typeof { unqualified, .. } => {
                    self.error(
                        span,
                        if *unqualified {
                            "lowering `typeof_unqual` to HIR is not yet supported"
                        } else {
                            "lowering `typeof` to HIR is not yet supported"
                        },
                    );
                }
                _ => {}
            }
        }
    }

    fn base_hir_type(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        hoist_inline: bool,
        specs_valid: bool,
    ) -> crate::error::Result<(HirType, Option<HirNodeId>)> {
        let specs = &specifiers.type_specifiers;
        if specs_valid {
            self.check_unsupported_type_specifiers(specifiers, self.current_span);
        }
        if let Some(tagged) = self.tagged_type(cx, specs, hoist_inline)? {
            return Ok(tagged);
        }
        let unsigned = specs.contains(&TypeSpecifier::Unsigned);
        let signed = !unsigned;
        if specs.contains(&TypeSpecifier::Void) {
            return Ok((HirType::Void, None));
        }
        if specs.contains(&TypeSpecifier::Bool) {
            return Ok((HirType::Bool, None));
        }
        if specs.contains(&TypeSpecifier::Decimal128) {
            return Ok((HirType::Float { bits: 128 }, None));
        }
        if specs.contains(&TypeSpecifier::Decimal64) {
            return Ok((HirType::Float { bits: 64 }, None));
        }
        if specs.contains(&TypeSpecifier::Decimal32) {
            return Ok((HirType::Float { bits: 32 }, None));
        }
        if specs.contains(&TypeSpecifier::Double) {
            return Ok((HirType::Float { bits: 64 }, None));
        }
        if specs.contains(&TypeSpecifier::Float) {
            return Ok((HirType::Float { bits: 32 }, None));
        }
        if specs.contains(&TypeSpecifier::Char) {
            let signed = if specs.contains(&TypeSpecifier::Signed) {
                true
            } else if unsigned {
                false
            } else {
                self.data_model.plain_char_signed
            };
            return Ok((
                HirType::Int {
                    signed,
                    width: IntWidth::W8,
                },
                None,
            ));
        }
        let width = self.integer_width(specs);
        Ok((HirType::Int { signed, width }, None))
    }

    /// Resolves a `struct`/`union`/`enum` tag to a [`HirType::Tag`] or a `typedef` name to a
    /// [`HirType::Named`]. When `hoist_inline` is `true`, any inline definition body is emitted
    /// into the enclosing item list with a unique synthesized tag when anonymous, and the
    /// hoisted definition node id is returned so raising pins the body to this exact type site.
    fn tagged_type(
        &mut self,
        cx: &mut HirContext,
        specs: &[TypeSpecifier],
        hoist_inline: bool,
    ) -> crate::error::Result<Option<(HirType, Option<HirNodeId>)>> {
        for spec in specs {
            match spec {
                TypeSpecifier::TypedefName(sym) => {
                    let interned = cx.intern(self.ast.resolve(*sym)?)?;
                    return Ok(Some((HirType::Named(interned), None)));
                }
                TypeSpecifier::Struct {
                    tag,
                    fields: Some(fields),
                } if hoist_inline => {
                    let (hir_tag, def_node) = self.hoist_inline_record(
                        cx,
                        stratum_hir::RecordKind::Struct,
                        *tag,
                        fields,
                    )?;
                    return Ok(Some((
                        HirType::Tag {
                            kind: TagKind::Struct,
                            name: Some(hir_tag),
                        },
                        Some(def_node),
                    )));
                }
                TypeSpecifier::Union {
                    tag,
                    fields: Some(fields),
                } if hoist_inline => {
                    let (hir_tag, def_node) =
                        self.hoist_inline_record(cx, stratum_hir::RecordKind::Union, *tag, fields)?;
                    return Ok(Some((
                        HirType::Tag {
                            kind: TagKind::Union,
                            name: Some(hir_tag),
                        },
                        Some(def_node),
                    )));
                }
                TypeSpecifier::Enum {
                    tag,
                    enumerators: Some(enumerators),
                } if hoist_inline => {
                    let (hir_tag, def_node) = self.hoist_inline_enum(cx, *tag, enumerators)?;
                    return Ok(Some((
                        HirType::Tag {
                            kind: TagKind::Enum,
                            name: Some(hir_tag),
                        },
                        Some(def_node),
                    )));
                }
                TypeSpecifier::Struct {
                    tag: None,
                    fields: None,
                } => {
                    self.error(
                        self.current_span,
                        "expected tag name or definition for `struct`",
                    );
                    return Ok(Some((self.tag_type(cx, TagKind::Struct, None)?, None)));
                }
                TypeSpecifier::Union {
                    tag: None,
                    fields: None,
                } => {
                    self.error(
                        self.current_span,
                        "expected tag name or definition for `union`",
                    );
                    return Ok(Some((self.tag_type(cx, TagKind::Union, None)?, None)));
                }
                TypeSpecifier::Enum {
                    tag: None,
                    enumerators: None,
                } => {
                    self.error(
                        self.current_span,
                        "expected tag name or definition for `enum`",
                    );
                    return Ok(Some((self.tag_type(cx, TagKind::Enum, None)?, None)));
                }
                TypeSpecifier::Struct { tag, .. } => {
                    return Ok(Some((self.tag_type(cx, TagKind::Struct, *tag)?, None)));
                }
                TypeSpecifier::Union { tag, .. } => {
                    return Ok(Some((self.tag_type(cx, TagKind::Union, *tag)?, None)));
                }
                TypeSpecifier::Enum { tag, .. } => {
                    return Ok(Some((self.tag_type(cx, TagKind::Enum, *tag)?, None)));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn tag_type(
        &mut self,
        cx: &mut HirContext,
        kind: TagKind,
        tag: Option<stratum_arena::Symbol>,
    ) -> crate::error::Result<HirType> {
        let name = match tag {
            Some(t) => Some(self.resolve_tag_ref(cx, t, kind)?),
            None => None,
        };
        Ok(HirType::Tag { kind, name })
    }

    fn wrap_qualifiers(
        cx: &mut HirContext,
        inner: HirTypeId,
        qualifiers: Qualifiers,
    ) -> crate::error::Result<HirTypeId> {
        if qualifiers.is_empty() {
            return Ok(inner);
        }
        cx.alloc_type(HirType::Qualified { inner, qualifiers })
            .map_err(crate::error::Error::from)
    }

    fn integer_width(&self, specs: &[TypeSpecifier]) -> IntWidth {
        let longs = specs
            .iter()
            .filter(|s| matches!(s, TypeSpecifier::Long))
            .count();
        if longs >= 2 {
            self.data_model.long_long_width
        } else if longs == 1 {
            self.data_model.long_width
        } else if specs.contains(&TypeSpecifier::Short) {
            self.data_model.short_width
        } else {
            self.data_model.int_width
        }
    }
}

/// Validates a type-specifier list against the exact ISO C §6.7.2p2 (and Annex G `_Imaginary`)
/// allowed multisets.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively validates every ISO C §6.7.2p2 type-specifier multiset"
)]
fn check_type_specifier_combination(specs: &[TypeSpecifier]) -> Result<(), &'static str> {
    if specs.is_empty() {
        return Err("missing type specifier in declaration");
    }
    let mut void_n: usize = 0;
    let mut char_n: usize = 0;
    let mut short_n: usize = 0;
    let mut int_n: usize = 0;
    let mut long_n: usize = 0;
    let mut float_n: usize = 0;
    let mut double_n: usize = 0;
    let mut signed_n: usize = 0;
    let mut unsigned_n: usize = 0;
    let mut bool_n: usize = 0;
    let mut complex_n: usize = 0;
    let mut imaginary_n: usize = 0;
    let mut bitint_n: usize = 0;
    let mut decimal_n: usize = 0;
    let mut standalone_n: usize = 0;

    for spec in specs {
        match spec {
            TypeSpecifier::Void => void_n += 1,
            TypeSpecifier::Char => char_n += 1,
            TypeSpecifier::Short => short_n += 1,
            TypeSpecifier::Int => int_n += 1,
            TypeSpecifier::Long => long_n += 1,
            TypeSpecifier::Float => float_n += 1,
            TypeSpecifier::Double => double_n += 1,
            TypeSpecifier::Signed => signed_n += 1,
            TypeSpecifier::Unsigned => unsigned_n += 1,
            TypeSpecifier::Bool => bool_n += 1,
            TypeSpecifier::Complex => complex_n += 1,
            TypeSpecifier::Imaginary => imaginary_n += 1,
            TypeSpecifier::BitInt(_) => bitint_n += 1,
            TypeSpecifier::Decimal32 | TypeSpecifier::Decimal64 | TypeSpecifier::Decimal128 => {
                decimal_n += 1;
            }
            TypeSpecifier::Atomic(_)
            | TypeSpecifier::Typeof { .. }
            | TypeSpecifier::Struct { .. }
            | TypeSpecifier::Union { .. }
            | TypeSpecifier::Enum { .. }
            | TypeSpecifier::TypedefName(_) => standalone_n += 1,
        }
    }

    if void_n > 1
        || char_n > 1
        || short_n > 1
        || int_n > 1
        || long_n > 2
        || float_n > 1
        || double_n > 1
        || signed_n > 1
        || unsigned_n > 1
        || bool_n > 1
        || complex_n > 1
        || imaginary_n > 1
        || bitint_n > 1
        || decimal_n > 1
    {
        return Err("duplicate type specifier in declaration");
    }

    if signed_n > 0 && unsigned_n > 0 {
        return Err("cannot combine `signed` and `unsigned` type specifiers");
    }

    let total = specs.len();

    if void_n + bool_n + decimal_n + standalone_n > 0 {
        return if total == 1 {
            Ok(())
        } else {
            Err("conflicting type specifiers in declaration")
        };
    }

    if bitint_n > 0 {
        return if total == 1 + signed_n + unsigned_n {
            Ok(())
        } else {
            Err("conflicting type specifiers in declaration")
        };
    }

    if float_n + double_n + complex_n + imaginary_n > 0 {
        if complex_n > 0 && imaginary_n > 0 {
            return Err("conflicting type specifiers in declaration");
        }
        let valid_fp =
            (float_n == 1 && double_n == 0 && long_n == 0 && total == 1 + complex_n + imaginary_n)
                || (double_n == 1
                    && float_n == 0
                    && long_n <= 1
                    && total == 1 + long_n + complex_n + imaginary_n);
        return if valid_fp {
            Ok(())
        } else {
            Err("conflicting type specifiers in declaration")
        };
    }

    if char_n > 0 {
        return if total == 1 + signed_n + unsigned_n {
            Ok(())
        } else {
            Err("conflicting type specifiers in declaration")
        };
    }

    if short_n > 0 && long_n > 0 {
        return Err("conflicting type specifiers in declaration");
    }

    debug_assert_eq!(total, short_n + int_n + long_n + signed_n + unsigned_n);
    Ok(())
}

/// Returns `true` if `specifiers` declares a `struct`/`union`/`enum` tag or enumerators
/// (satisfying ISO C §6.7p2 for a declaratorless declaration).
pub(crate) fn allows_declaratorless_declaration(specifiers: &DeclSpecifiers) -> bool {
    specifiers.type_specifiers.iter().any(|spec| match spec {
        TypeSpecifier::Struct { tag: Some(_), .. }
        | TypeSpecifier::Union { tag: Some(_), .. }
        | TypeSpecifier::Enum { tag: Some(_), .. }
        | TypeSpecifier::Enum {
            enumerators: Some(_),
            ..
        } => true,
        TypeSpecifier::Struct {
            tag: None,
            fields: Some(fields),
        }
        | TypeSpecifier::Union {
            tag: None,
            fields: Some(fields),
        } => fields
            .iter()
            .any(|field| allows_declaratorless_declaration(&field.specifiers)),
        // Inside `_Atomic(type-name);` and `typeof(type-name);`, a bare tag reference such as
        // `struct S` or `enum E` is NOT a §6.7.2.3p7 tag forward-declaration form; only an
        // inline tag or enumerator definition actually declares a new tag/enumerator (§6.7p2).
        TypeSpecifier::Atomic(type_name) => {
            specifiers_define_tag_or_enumerator(&type_name.specifiers)
        }
        TypeSpecifier::Typeof {
            operand: TypeofOperand::Type(type_name),
            ..
        } => specifiers_define_tag_or_enumerator(&type_name.specifiers),
        _ => false,
    })
}

/// Returns `true` if `specifiers` contains a tag or enumerator *definition* (not a bare tag
/// reference), used for declaratorless `_Atomic(type-name);` and `typeof(type-name);`.
pub(crate) fn specifiers_define_tag_or_enumerator(specifiers: &DeclSpecifiers) -> bool {
    specifiers.type_specifiers.iter().any(|spec| match spec {
        TypeSpecifier::Struct {
            tag: Some(_),
            fields: Some(_),
        }
        | TypeSpecifier::Union {
            tag: Some(_),
            fields: Some(_),
        }
        | TypeSpecifier::Enum {
            enumerators: Some(_),
            ..
        } => true,
        TypeSpecifier::Struct {
            tag: None,
            fields: Some(fields),
        }
        | TypeSpecifier::Union {
            tag: None,
            fields: Some(fields),
        } => fields
            .iter()
            .any(|field| specifiers_define_tag_or_enumerator(&field.specifiers)),
        TypeSpecifier::Atomic(type_name) => {
            specifiers_define_tag_or_enumerator(&type_name.specifiers)
        }
        TypeSpecifier::Typeof {
            operand: TypeofOperand::Type(type_name),
            ..
        } => specifiers_define_tag_or_enumerator(&type_name.specifiers),
        _ => false,
    })
}

/// Builds a [`Qualifiers`] set from a list of C type qualifiers.
fn qualifiers_from(quals: &[TypeQualifier]) -> Qualifiers {
    let mut result = Qualifiers::default();
    for qual in quals {
        match qual {
            TypeQualifier::Const => result.is_const = true,
            TypeQualifier::Volatile => result.is_volatile = true,
            TypeQualifier::Restrict => result.is_restrict = true,
            TypeQualifier::Atomic => result.is_atomic = true,
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{CLowering, qualifiers_from};
    use crate::alloc_prelude::*;
    use crate::lower::{CDataModel, lower_with_data_model};
    use crate::test_utils::build;
    use crate::test_utils::dump;
    use stratum_c_ast::{
        CAst, DeclSpecifiers, Declarator, Derivation, ParamDecl, TypeQualifier, TypeSpecifier,
    };
    use stratum_hir::{HirContext, HirType, IntWidth, TagKind};

    fn int_specs() -> DeclSpecifiers {
        DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        }
    }

    #[test]
    fn pointer_and_array_types() {
        let out = dump("void f(void) { int *p; int a[3]; }");
        assert!(out.contains("var p: *i32"), "got: {out}");
        assert!(out.contains("var a: [i32; 3]"), "got: {out}");
    }

    #[test]
    fn array_of_pointers_type() {
        let out = dump("void f(void) { int *a[3]; }");
        assert!(out.contains("var a: [*i32; 3]"), "got: {out}");
    }

    #[test]
    fn qualified_types_are_preserved() {
        let out = dump("void f(void) { const int x; volatile int y; _Atomic int z; }");
        assert!(out.contains("var x: const i32"), "got: {out}");
        assert!(out.contains("var y: volatile i32"), "got: {out}");
        assert!(out.contains("var z: _Atomic i32"), "got: {out}");
    }

    #[test]
    fn c23_decimal_types_lower_to_float_widths() {
        let out = dump("void f(void) { _Decimal32 d32; _Decimal64 d64; _Decimal128 d128; }");
        assert!(out.contains("var d32: f32"), "got: {out}");
        assert!(out.contains("var d64: f64"), "got: {out}");
        assert!(out.contains("var d128: f128"), "got: {out}");
    }

    #[test]
    fn function_returning_pointer_type() {
        let out = dump("int *f(void) { return 0; }");
        assert!(out.contains("-> *i32"), "got: {out}");
    }

    #[test]
    fn unsigned_and_long_widths() {
        let out = dump(
            "void f(void) { unsigned int u; long l; long long ll; short s; char c; signed char sc; unsigned char uc; }",
        );
        assert!(out.contains("var u: u32"), "got: {out}");
        assert!(out.contains("var l: i64"), "got: {out}");
        assert!(out.contains("var ll: i64"), "got: {out}");
        assert!(out.contains("var s: i16"), "got: {out}");
        assert!(out.contains("var c: i8"), "got: {out}");
        assert!(out.contains("var sc: i8"), "got: {out}");
        assert!(out.contains("var uc: u8"), "got: {out}");
    }

    #[test]
    fn explicit_data_model_controls_c_integer_layout() {
        let ast = build("void f(void) { long l; long long ll; char c; }");
        let mut data_model = CDataModel::llp64();
        data_model.plain_char_signed = false;

        let lowered = lower_with_data_model(&ast, data_model).unwrap();
        let out = lowered.hir.dump_root();

        assert!(out.contains("var l: i32"), "got: {out}");
        assert!(out.contains("var ll: i64"), "got: {out}");
        assert!(out.contains("var c: u8"), "got: {out}");
    }

    #[test]
    fn function_and_unsized_array_derivations_lower() {
        let ast = CAst::new();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let fn_ty = lowering
            .lower_type(
                &mut hir,
                &int_specs(),
                &[Derivation::Function {
                    params: vec![ParamDecl {
                        specifiers: int_specs(),
                        declarator: Declarator::default(),
                    }],
                    variadic: true,
                    has_prototype: true,
                }],
            )
            .unwrap();
        assert!(matches!(
            hir.ty(fn_ty),
            HirType::Function { variadic: true, .. }
        ));

        let array_ty = lowering
            .lower_type(&mut hir, &int_specs(), &[Derivation::Array { size: None }])
            .unwrap();
        assert!(matches!(
            hir.ty(array_ty),
            HirType::Array { length: None, .. }
        ));
    }

    #[test]
    fn non_literal_array_bound_attaches_length_expression() {
        let ast = build("void f(int n) { int a[2 + 2]; int b[n]; }");
        let lowered = lower_with_data_model(&ast, CDataModel::ilp32()).unwrap();
        let out = lowered.hir.dump_root();
        assert!(out.contains("var a: [i32]"), "got: {out}");
        assert!(out.contains("var b: [i32]"), "got: {out}");
        let avr = lower_with_data_model(&ast, CDataModel::avr16()).unwrap();
        assert!(avr.hir.dump_root().contains("var a: [i16]"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies union, enum, typedef-name, and parenthesized _Atomic type lowering together"
    )]
    fn union_enum_and_typedef_name_types_lower() {
        let mut ast = CAst::new();
        let name = ast.intern("Name").unwrap();
        let alias = ast.intern("Alias").unwrap();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();

        let union_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Union {
                        tag: Some(name),
                        fields: None,
                    }],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert!(matches!(
            hir.ty(union_ty),
            HirType::Tag {
                kind: TagKind::Union,
                ..
            }
        ));

        let struct_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Struct {
                        tag: Some(name),
                        fields: None,
                    }],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert!(matches!(
            hir.ty(struct_ty),
            HirType::Tag {
                kind: TagKind::Struct,
                ..
            }
        ));

        let enum_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Enum {
                        tag: None,
                        enumerators: None,
                    }],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert!(matches!(
            hir.ty(enum_ty),
            HirType::Tag {
                kind: TagKind::Enum,
                name: None
            }
        ));

        let named_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::TypedefName(alias)],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert!(matches!(hir.ty(named_ty), HirType::Named(_)));

        let atomic_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Atomic(Box::new(
                        stratum_c_ast::TypeName {
                            specifiers: DeclSpecifiers {
                                type_specifiers: vec![TypeSpecifier::Long],
                                ..DeclSpecifiers::default()
                            },
                            declarator: Declarator::default(),
                        },
                    ))],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        let inner = stratum_hir::HirTypeId::from_raw(atomic_ty.raw() - 1);
        assert_eq!(
            hir.ty(atomic_ty),
            &HirType::Qualified {
                inner,
                qualifiers: stratum_hir::Qualifiers {
                    is_atomic: true,
                    ..stratum_hir::Qualifiers::default()
                },
            }
        );
        assert!(matches!(hir.ty(inner), HirType::Int { .. }));
        assert_eq!(hir.int_type_rank(inner), Some(stratum_hir::IntRank::Long));
    }

    #[test]
    fn qualifier_conversion_covers_restrict() {
        let quals = qualifiers_from(&[
            TypeQualifier::Const,
            TypeQualifier::Volatile,
            TypeQualifier::Restrict,
            TypeQualifier::Atomic,
        ]);
        assert!(quals.is_const);
        assert!(quals.is_volatile);
        assert!(quals.is_restrict);
        assert!(quals.is_atomic);
    }

    #[test]
    fn void_bool_and_float_base_types_lower() {
        let ast = CAst::new();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();

        let void = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Void],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert_eq!(hir.ty(void), &HirType::Void);

        let bool_ty = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Bool],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert_eq!(hir.ty(bool_ty), &HirType::Bool);

        let double = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Double],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert_eq!(hir.ty(double), &HirType::Float { bits: 64 });

        let float = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Float],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert_eq!(hir.ty(float), &HirType::Float { bits: 32 });

        let signed_char = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    type_specifiers: vec![TypeSpecifier::Char],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert_eq!(
            hir.ty(signed_char),
            &HirType::Int {
                signed: true,
                width: IntWidth::W8
            }
        );
    }

    #[test]
    fn review_batch4_round1_r5_r6_type_specifier_validation() {
        // R-5: Conflicting and duplicate C type-specifier combinations must be diagnosed.
        for bad in [
            "int float x = 1;",
            "signed unsigned int x = 1;",
            "signed unsigned char c = 1;",
            "long long long x = 1;",
            "short long x = 1;",
            "void int x;",
            "int int x;",
            "double float x;",
            "long float x;",
            "long long double x;",
            "unsigned double x;",
            "signed float x;",
            "typedef int T; T double x;",
            "struct S { int a; } int x;",
            "struct S { int a; } int;",
            "_Atomic(int) double x;",
            "int _Atomic(int) x;",
            "struct Outer { struct Inner int; };",
            "struct Outer { struct { int a; } int x; };",
            "_Alignas(int float) int x;",
            "_Complex int z;",
            "_BitInt(8) int b;",
            "int f(void) { return (int)sizeof(int float); }",
        ] {
            let ast = build(bad);
            let lowered = crate::lower::lower(&ast).unwrap();
            assert!(
                lowered.has_errors(),
                "R-5 expected bridge diagnostic for `{bad}`, got ok:\n{}",
                lowered.hir.dump_root()
            );
        }

        // Valid ISO C §6.7.2p2 combinations must still lower with 0 diagnostics.
        let valid = "\
            void v(void);
            char c; signed char sc; unsigned char uc;
            short s; signed short ss; short int si; signed short int ssi;
            unsigned short us; unsigned short int usi;
            int i; signed sn; signed int sni; unsigned u; unsigned int ui;
            long l; signed long sl; long int li; signed long int sli;
            unsigned long ul; unsigned long int uli;
            long long ll; signed long long sll; long long int lli; signed long long int slli;
            unsigned long long ull; unsigned long long int ulli;
            float f; double d; long double ld;
            _Bool b; _Decimal32 d32; _Decimal64 d64; _Decimal128 d128;
            _Atomic(int) ai; _Atomic int qa; const _Atomic(long) cal;
        ";
        let lowered_ok = crate::lower::lower(&build(valid)).unwrap();
        assert!(
            !lowered_ok.has_errors(),
            "R-5 valid ISO C type specifiers must not produce diagnostics: {:?}",
            lowered_ok.diagnostics
        );

        // Valid-but-unsupported forms must still report `"not yet supported"` diagnostics.
        for (src, needle) in [
            ("double _Complex z;", "_Complex"),
            ("float _Imaginary z;", "_Imaginary"),
            ("signed _BitInt(8) b;", "_BitInt"),
            ("unsigned _BitInt(8) b;", "_BitInt"),
            ("typeof(int) x;", "typeof"),
            ("typeof_unqual(int) x;", "typeof_unqual"),
        ] {
            let lowered = crate::lower::lower(&build(src)).unwrap();
            assert!(
                lowered
                    .diagnostics
                    .iter()
                    .any(|d| d.message().contains("not yet supported")),
                "R-5 expected `not yet supported` diagnostic for `{src}`, got: {:?}",
                lowered.diagnostics
            );
            assert!(
                lowered
                    .diagnostics
                    .iter()
                    .any(|d| d.message().contains(needle)),
                "R-5 expected `{needle}` diagnostic for `{src}`, got: {:?}",
                lowered.diagnostics
            );
        }

        // R-6: Hand-constructed AST with empty `type_specifiers` must emit a diagnostic in bridge.
        let ast = CAst::new();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let _ = lowering
            .lower_type(
                &mut hir,
                &DeclSpecifiers {
                    qualifiers: vec![TypeQualifier::Const],
                    ..DeclSpecifiers::default()
                },
                &[],
            )
            .unwrap();
        assert!(
            !lowering.diagnostics.is_empty(),
            "R-6 bridge must diagnose empty type_specifiers instead of fabricating `int`"
        );
    }

    #[test]
    fn review_batch4_round4_alignas_and_bare_tag_rejected() {
        // R-3: `_Alignas`/`alignas` must be diagnosed as unsupported in every declaration form.
        for src in [
            "struct S { _Alignas(16) int x; };",
            "_Alignas(32) int v;",
            "alignas(32) int v;",
            "_Alignas(int) int v;",
            "_Alignas(undeclared_ident) int x;",
            "_Alignas(3) int x;",
            "typedef _Alignas(16) int T;",
            "_Alignas(16) int f(void);",
            "_Alignas(16) int f(void) { return 0; }",
            "struct S { _Alignas(16) struct { int x; }; };",
            "void f(_Alignas(16) int x);",
        ] {
            let lowered = crate::lower::lower(&build(src)).unwrap();
            assert!(
                lowered.diagnostics.iter().any(|d| d
                    .message()
                    .contains("lowering `_Alignas`/`alignas` to HIR is not yet supported")),
                "R-3 expected `_Alignas`/`alignas` unsupported diagnostic for `{src}`, got: {:?}",
                lowered.diagnostics
            );
        }

        // R-2 defense-in-depth: hand-constructed bare `struct`/`union`/`enum` without tag or body
        // must emit a bridge diagnostic rather than silently lowering to an anonymous tag ref.
        for bare in [
            TypeSpecifier::Struct {
                tag: None,
                fields: None,
            },
            TypeSpecifier::Union {
                tag: None,
                fields: None,
            },
            TypeSpecifier::Enum {
                tag: None,
                enumerators: None,
            },
        ] {
            let ast = CAst::new();
            let mut lowering = CLowering::new(&ast);
            let mut hir = HirContext::new();
            let _ = lowering
                .lower_type(
                    &mut hir,
                    &DeclSpecifiers {
                        type_specifiers: vec![bare],
                        ..DeclSpecifiers::default()
                    },
                    &[],
                )
                .unwrap();
            assert!(
                !lowering.diagnostics.is_empty(),
                "R-2 bridge must diagnose bare struct/union/enum without tag or body"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers unprototyped fn, _Atomic errors, duplicate specs, and declaratorless helpers"
    )]
    fn unprototyped_fn_atomic_errors_duplicate_specs_and_declaratorless_helpers() {
        use super::{allows_declaratorless_declaration, specifiers_define_tag_or_enumerator};
        use stratum_c_ast::{FieldDecl, TypeName, TypeofOperand};
        use stratum_diagnostics::{FileId, Span};
        use stratum_hir::Qualifiers;

        // Unprototyped function type derivation marks the HIR function type unprototyped.
        let mut ast = CAst::new();
        let tag = ast.intern("Tag").unwrap();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let unproto_fn = lowering
            .lower_type(
                &mut hir,
                &int_specs(),
                &[Derivation::Function {
                    params: Vec::new(),
                    variadic: false,
                    has_prototype: false,
                }],
            )
            .unwrap();
        assert!(hir.is_unprototyped_func_type(unproto_fn));

        // `_Atomic(type-name)` constraint diagnostics: array, function, and atomic types.
        for bad_atomic in [
            "_Atomic(int[3]) a;",
            "_Atomic(int(void)) f;",
            "_Atomic(_Atomic int) x;",
        ] {
            let res = crate::lower::lower(&build(bad_atomic)).unwrap();
            assert!(
                res.has_errors(),
                "expected _Atomic diagnostic for `{bad_atomic}`"
            );
        }

        // Empty `HirType::Qualified` passed directly to `validate_atomic_type_name` emits no error.
        let int_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let empty_qual = hir
            .alloc_type(HirType::Qualified {
                inner: int_ty,
                qualifiers: Qualifiers::default(),
            })
            .unwrap();
        lowering.validate_atomic_type_name(&hir, empty_qual, Span::point(FileId::from_raw(0), 0));
        assert!(lowering.diagnostics.is_empty());

        // Every duplicate/conflicting type-specifier branch in `check_type_specifier_combination`.
        for bad in [
            "void void x;",
            "char char x;",
            "short short x;",
            "float float x;",
            "double double x;",
            "signed signed x;",
            "unsigned unsigned x;",
            "_Bool _Bool x;",
            "double _Complex _Complex x;",
            "double _Imaginary _Imaginary x;",
            "_BitInt(8) _BitInt(8) x;",
            "_Decimal32 _Decimal32 x;",
            "double _Complex _Imaginary x;",
            "short char x;",
        ] {
            let res = crate::lower::lower(&build(bad)).unwrap();
            assert!(res.has_errors(), "expected diagnostic for `{bad}`");
        }

        // Declaratorless `typeof` and `_Atomic` tag/enumerator definitions.
        let res_typeof = crate::lower::lower(&build("typeof(struct S { int x; });")).unwrap();
        assert!(res_typeof.has_errors());

        let inner_def = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Struct {
                tag: Some(tag),
                fields: Some(Vec::new()),
            }],
            ..DeclSpecifiers::default()
        };
        let anon_with_nested = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Struct {
                tag: None,
                fields: Some(vec![FieldDecl {
                    specifiers: inner_def.clone(),
                    declarator: Declarator::default(),
                    bit_width: None,
                    static_assert: None,
                    continues_declaration: false,
                }]),
            }],
            ..DeclSpecifiers::default()
        };
        let atomic_nested = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Atomic(Box::new(TypeName {
                specifiers: anon_with_nested,
                declarator: Declarator::default(),
            }))],
            ..DeclSpecifiers::default()
        };
        let typeof_nested = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Typeof {
                operand: TypeofOperand::Type(Box::new(TypeName {
                    specifiers: atomic_nested.clone(),
                    declarator: Declarator::default(),
                })),
                unqualified: false,
            }],
            ..DeclSpecifiers::default()
        };
        assert!(specifiers_define_tag_or_enumerator(&inner_def));
        assert!(specifiers_define_tag_or_enumerator(&atomic_nested));
        assert!(specifiers_define_tag_or_enumerator(&typeof_nested));
        assert!(allows_declaratorless_declaration(&typeof_nested));
    }
}
